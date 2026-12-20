//! Outbound WebSocket tunnel client with make-before-break `ServerDrain`, `TunnelDrain`,
//! `15s` Ping/Pong keepalive, `ChunkAck` credit pacing, and jittered reconnect backoff.

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use ring::rand::{SecureRandom, SystemRandom};
use tacive_core::tunnel::{
    CREDIT_WINDOW_CHUNKS, DEAD_TIMEOUT_SECS, HEARTBEAT_SECS, PROTOCOL_VERSION, TunnelFrame,
    TunnelGuardrails, decode_frame, encode_frame,
};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;
use tokio::time::Instant;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::CloseFrame;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;

use super::executor::{StreamItem, TunnelExecutor};

const BACKOFF_MIN_MS: u64 = 200;
const BACKOFF_MAX_MS: u64 = 15_000;
const THROTTLED_BACKOFF_MIN_SECS: u64 = 60;
const THROTTLED_BACKOFF_MAX_SECS: u64 = 300;
const SHUTDOWN_DRAIN_WAIT_SECS: u64 = 20;
const MAX_CONCURRENT_REQUEST_BODY_BUFFER: usize = 260;

#[derive(Clone)]
pub struct TunnelClientConfig {
    pub url: String,
    pub token: String,
    pub replica_id: String,
    pub tunnel_version: String,
    pub guardrails: Arc<TunnelGuardrails>,
}

impl fmt::Debug for TunnelClientConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TunnelClientConfig")
            .field("url", &self.url)
            .field("token", &"[REDACTED]")
            .field("replica_id", &self.replica_id)
            .field("tunnel_version", &self.tunnel_version)
            .finish()
    }
}

enum ConnExit {
    Shutdown,
    ServerDrained {
        handover_spawned: bool,
    },
    AuthFatal {
        status: u16,
        code: Option<String>,
        message: String,
    },
    Throttled {
        status: u16,
        code: Option<String>,
        message: String,
        retry_after_secs: Option<u64>,
    },
    GoingAway,
    ProtocolMismatch(String),
    Disconnected {
        reason: String,
        was_connected: bool,
    },
}

pub async fn run_tunnel_loop(
    cfg: TunnelClientConfig,
    executor: Arc<TunnelExecutor>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> anyhow::Result<()> {
    let mut backoff_ms = BACKOFF_MIN_MS;
    let mut throttled_backoff_secs: u64 = 0;
    let active_tasks = Arc::new(AtomicU32::new(0));
    let mut connections: JoinSet<ConnExit> = JoinSet::new();
    let (handover_tx, mut handover_rx) = mpsc::channel::<u64>(8);

    if !*shutdown_rx.borrow() {
        let cfg_c = cfg.clone();
        let exec_c = Arc::clone(&executor);
        let active_c = Arc::clone(&active_tasks);
        let shut_c = shutdown_rx.clone();
        let tx_c = handover_tx.clone();
        connections.spawn(async move {
            run_single_connection(cfg_c, exec_c, active_c, shut_c, Some(tx_c)).await
        });
    }

    loop {
        if *shutdown_rx.borrow() {
            while connections.join_next().await.is_some() {}
            wait_for_active_zero(&active_tasks, Duration::from_secs(SHUTDOWN_DRAIN_WAIT_SECS))
                .await;
            return Ok(());
        }

        tokio::select! {
            _ = shutdown_rx.changed() => {
                while connections.join_next().await.is_some() {}
                wait_for_active_zero(&active_tasks, Duration::from_secs(SHUTDOWN_DRAIN_WAIT_SECS)).await;
                return Ok(());
            }
            Some(jitter_ms) = handover_rx.recv() => {
                if !*shutdown_rx.borrow() {
                    let cfg_n = cfg.clone();
                    let exec_n = Arc::clone(&executor);
                    let active_n = Arc::clone(&active_tasks);
                    let mut shut_n = shutdown_rx.clone();
                    let tx_n = handover_tx.clone();
                    connections.spawn(async move {
                        sleep_or_shutdown(Duration::from_millis(jitter_ms), &mut shut_n).await;
                        if *shut_n.borrow() {
                            return ConnExit::Shutdown;
                        }
                        run_single_connection(cfg_n, exec_n, active_n, shut_n, Some(tx_n)).await
                    });
                }
            }
            Some(res) = connections.join_next() => {
                let outcome = match res {
                    Ok(exit) => exit,
                    Err(e) => ConnExit::Disconnected {
                        reason: format!("connection task panicked: {e}"),
                        was_connected: false,
                    },
                };

                match outcome {
                    ConnExit::AuthFatal {
                        status,
                        code,
                        message,
                    } => {
                        let code_suffix = format_code_suffix(code.as_deref());
                        eprintln!(
                            "[tacive-tunnel] Fatal authentication error ({status}{code_suffix}): {message}. Check or rotate TACIVE_TUNNEL_TOKEN and restart the tunnel."
                        );
                        connections.abort_all();
                        wait_for_active_zero(
                            &active_tasks,
                            Duration::from_secs(SHUTDOWN_DRAIN_WAIT_SECS),
                        )
                        .await;
                        anyhow::bail!("authentication rejected ({status}{code_suffix}): {message}");
                    }
                    ConnExit::ProtocolMismatch(msg) => {
                        connections.abort_all();
                        wait_for_active_zero(
                            &active_tasks,
                            Duration::from_secs(SHUTDOWN_DRAIN_WAIT_SECS),
                        )
                        .await;
                        anyhow::bail!("tunnel protocol version incompatible with control plane: {msg}");
                    }
                    other => {
                        // If another connection is already running (make-before-break), don't spawn an extra one.
                        if !connections.is_empty() {
                            if matches!(other, ConnExit::ServerDrained { .. }) {
                                backoff_ms = BACKOFF_MIN_MS;
                                throttled_backoff_secs = 0;
                            }
                            continue;
                        }

                        match other {
                            ConnExit::Shutdown => {
                                wait_for_active_zero(
                                    &active_tasks,
                                    Duration::from_secs(SHUTDOWN_DRAIN_WAIT_SECS),
                                )
                                .await;
                                return Ok(());
                            }
                            ConnExit::ServerDrained { handover_spawned } => {
                                backoff_ms = BACKOFF_MIN_MS;
                                throttled_backoff_secs = 0;
                                if !handover_spawned {
                                    sleep_or_shutdown(
                                        Duration::from_millis(jittered_ms(300)),
                                        &mut shutdown_rx,
                                    )
                                    .await;
                                }
                            }
                            ConnExit::GoingAway => {
                                backoff_ms = BACKOFF_MIN_MS;
                                throttled_backoff_secs = 0;
                                let wait = 100 + jittered_ms(400);
                                sleep_or_shutdown(Duration::from_millis(wait), &mut shutdown_rx)
                                    .await;
                            }
                            ConnExit::Throttled {
                                status,
                                code,
                                message,
                                retry_after_secs,
                            } => {
                                let code_suffix = format_code_suffix(code.as_deref());
                                let floor = retry_after_secs
                                    .unwrap_or(THROTTLED_BACKOFF_MIN_SECS)
                                    .max(THROTTLED_BACKOFF_MIN_SECS);
                                let base_secs = throttled_backoff_secs
                                    .max(floor)
                                    .min(THROTTLED_BACKOFF_MAX_SECS);
                                let wait_ms = apply_jitter_pct(base_secs.saturating_mul(1000), 15);
                                let wait_secs = wait_ms.div_ceil(1000);
                                eprintln!(
                                    "[tacive-tunnel] Connection deferred ({status}{code_suffix}: {message}); retrying in {wait_secs}s."
                                );
                                backoff_ms = BACKOFF_MIN_MS;
                                sleep_or_shutdown(
                                    Duration::from_millis(wait_ms),
                                    &mut shutdown_rx,
                                )
                                .await;
                                throttled_backoff_secs =
                                    base_secs.saturating_mul(2).min(THROTTLED_BACKOFF_MAX_SECS);
                            }
                            ConnExit::Disconnected {
                                reason,
                                was_connected,
                            } => {
                                if was_connected {
                                    backoff_ms = BACKOFF_MIN_MS;
                                    throttled_backoff_secs = 0;
                                }
                                let wait = apply_jitter_pct(backoff_ms, 30);
                                eprintln!(
                                    "[tacive-tunnel] Tunnel disconnected ({reason}); reconnecting in {wait}ms..."
                                );
                                sleep_or_shutdown(Duration::from_millis(wait), &mut shutdown_rx)
                                    .await;
                                backoff_ms = (backoff_ms * 2).min(BACKOFF_MAX_MS);
                            }
                            ConnExit::AuthFatal { .. } | ConnExit::ProtocolMismatch(_) => {
                                unreachable!()
                            }
                        }
                    }
                }

                if !*shutdown_rx.borrow() {
                    let cfg_c = cfg.clone();
                    let exec_c = Arc::clone(&executor);
                    let active_c = Arc::clone(&active_tasks);
                    let shut_c = shutdown_rx.clone();
                    let tx_c = handover_tx.clone();
                    connections.spawn(async move {
                        run_single_connection(cfg_c, exec_c, active_c, shut_c, Some(tx_c)).await
                    });
                }
            }
        }
    }
}

async fn run_single_connection(
    cfg: TunnelClientConfig,
    executor: Arc<TunnelExecutor>,
    active_tasks: Arc<AtomicU32>,
    mut shutdown_rx: watch::Receiver<bool>,
    mut handover_tx_opt: Option<mpsc::Sender<u64>>,
) -> ConnExit {
    if *shutdown_rx.borrow() {
        return ConnExit::Shutdown;
    }

    let mut req = match cfg.url.as_str().into_client_request() {
        Ok(r) => r,
        Err(e) => {
            return ConnExit::Disconnected {
                reason: format!("invalid URL: {e}"),
                was_connected: false,
            };
        }
    };
    let bearer = format!("Bearer {}", cfg.token);
    if let Ok(val) = bearer.parse() {
        req.headers_mut().insert("authorization", val);
    }
    if let Ok(ua) = format!("tacive-tunnel/{}", cfg.tunnel_version).parse() {
        req.headers_mut().insert("user-agent", ua);
    }

    let (ws_stream, _) = tokio::select! {
        _ = shutdown_rx.changed() => return ConnExit::Shutdown,
        res = connect_async(req) => match res {
            Ok(pair) => pair,
            Err(tokio_tungstenite::tungstenite::Error::Http(resp)) => {
                return parse_http_rejection(&resp);
            }
            Err(e) => return ConnExit::Disconnected {
                reason: e.to_string(),
                was_connected: false,
            },
        }
    };

    let (mut ws_write, mut ws_read) = ws_stream.split();

    let hello = TunnelFrame::Hello {
        protocol_version: PROTOCOL_VERSION,
        replica_id: cfg.replica_id.clone(),
        tunnel_version: cfg.tunnel_version.clone(),
        capabilities: cfg.guardrails.capabilities.clone(),
        read_only: cfg.guardrails.read_only,
        allow_hosts_summary: cfg.guardrails.allow_hosts_summary(),
        max_in_flight: cfg.guardrails.max_in_flight,
    };
    let Ok(hello_bytes) = encode_frame(&hello) else {
        return ConnExit::Disconnected {
            reason: "failed encoding Hello frame".to_owned(),
            was_connected: false,
        };
    };
    if ws_write.send(Message::Binary(hello_bytes)).await.is_err() {
        return ConnExit::Disconnected {
            reason: "failed sending Hello".to_owned(),
            was_connected: false,
        };
    }

    let welcome = if *shutdown_rx.borrow() {
        let _ = ws_write.close().await;
        return ConnExit::Shutdown;
    } else {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                let _ = ws_write.close().await;
                return ConnExit::Shutdown;
            }
            msg = tokio::time::timeout(Duration::from_secs(15), ws_read.next()) => {
                match msg {
                    Ok(Some(Ok(Message::Binary(bytes)))) => match decode_frame(&bytes) {
                        Ok(TunnelFrame::Welcome {
                            conn_id,
                            heartbeat_secs,
                            latest_version,
                            min_protocol_version,
                            ..
                        }) => (conn_id, heartbeat_secs, latest_version, min_protocol_version),
                        Ok(_) => return ConnExit::Disconnected {
                            reason: "expected Welcome frame".to_owned(),
                            was_connected: false,
                        },
                        Err(e) => return ConnExit::Disconnected {
                            reason: format!("invalid Welcome frame: {e}"),
                            was_connected: false,
                        },
                    },
                    Ok(Some(Ok(Message::Close(cf)))) => {
                        return classify_close_frame(cf, false);
                    }
                    Ok(Some(Err(e))) => return ConnExit::Disconnected {
                        reason: e.to_string(),
                        was_connected: false,
                    },
                    Ok(None) | Ok(Some(_)) => return ConnExit::Disconnected {
                        reason: "closed before Welcome".to_owned(),
                        was_connected: false,
                    },
                    Err(_) => return ConnExit::Disconnected {
                        reason: "Welcome handshake timed out".to_owned(),
                        was_connected: false,
                    },
                }
            }
        }
    };

    let (conn_id, heartbeat_secs, latest_version, min_protocol_version) = welcome;
    if PROTOCOL_VERSION < min_protocol_version {
        return ConnExit::ProtocolMismatch(format!(
            "tunnel protocol v{PROTOCOL_VERSION} is below minimum v{min_protocol_version}; upgrade to v{latest_version}"
        ));
    }
    if !latest_version.is_empty() && latest_version != cfg.tunnel_version {
        eprintln!(
            "[tacive-tunnel] Update available: running v{}, latest is v{latest_version}.",
            cfg.tunnel_version
        );
    }
    if std::io::IsTerminal::is_terminal(&std::io::stderr()) {
        let s = crate::term::TermStyle::for_stderr();
        eprintln!(
            "  {}  {}",
            s.status_on("connected"),
            s.dim(&format!("(conn_id={conn_id})"))
        );
    } else {
        eprintln!("[tacive-tunnel] Connected (conn_id={conn_id})");
    }

    let (out_tx, mut out_rx) = mpsc::channel::<Message>(256);
    let writer_handle = tokio::spawn(async move {
        while let Some(msg) = out_rx.recv().await {
            if ws_write.send(msg).await.is_err() {
                break;
            }
        }
        let _ = ws_write.close().await;
    });

    let ping_interval = Duration::from_secs(heartbeat_secs.clamp(5, HEARTBEAT_SECS));
    let dead_timeout = Duration::from_secs((heartbeat_secs * 2).max(DEAD_TIMEOUT_SECS));
    let mut ping_ticker = tokio::time::interval(ping_interval);
    let mut last_pong = Instant::now();
    let mut draining_deadline: Option<Instant> = None;
    let mut shutdown_deadline: Option<Instant> = None;
    let mut handover_spawned = false;

    let mut req_bodies: HashMap<String, mpsc::Sender<Bytes>> = HashMap::new();
    let mut ack_states: HashMap<String, Arc<AckWindow>> = HashMap::new();
    let (req_done_tx, mut req_done_rx) = mpsc::channel::<String>(256);
    let conn_active = Arc::new(AtomicU32::new(0));

    let exit = loop {
        if shutdown_deadline.is_none() && *shutdown_rx.borrow() {
            if let Ok(drain_bytes) = encode_frame(&TunnelFrame::TunnelDrain) {
                let _ = out_tx.try_send(Message::Binary(drain_bytes));
            }
            shutdown_deadline =
                Some(Instant::now() + Duration::from_secs(SHUTDOWN_DRAIN_WAIT_SECS));
        }
        if let Some(dl) = shutdown_deadline
            && (conn_active.load(Ordering::Acquire) == 0 || Instant::now() >= dl)
        {
            break ConnExit::Shutdown;
        }
        if let Some(dl) = draining_deadline
            && (conn_active.load(Ordering::Acquire) == 0 || Instant::now() >= dl)
        {
            break ConnExit::ServerDrained { handover_spawned };
        }

        tokio::select! {
            _ = shutdown_rx.changed(), if shutdown_deadline.is_none() => {
                if let Ok(drain_bytes) = encode_frame(&TunnelFrame::TunnelDrain) {
                    let _ = out_tx.try_send(Message::Binary(drain_bytes));
                }
                shutdown_deadline =
                    Some(Instant::now() + Duration::from_secs(SHUTDOWN_DRAIN_WAIT_SECS));
            }
            _ = async {
                match (shutdown_deadline, draining_deadline) {
                    (Some(a), Some(b)) => tokio::time::sleep_until(a.min(b)).await,
                    (Some(a), None) | (None, Some(a)) => tokio::time::sleep_until(a).await,
                    (None, None) => std::future::pending::<()>().await,
                }
            } => {}
            Some(done_req_id) = req_done_rx.recv() => {
                req_bodies.remove(&done_req_id);
                if let Some(win) = ack_states.remove(&done_req_id) {
                    win.close();
                }
            }
            _ = ping_ticker.tick() => {
                if last_pong.elapsed() > dead_timeout {
                    break ConnExit::Disconnected {
                        reason: "keepalive pong timeout".to_owned(),
                        was_connected: true,
                    };
                }
                if matches!(
                    out_tx.try_send(Message::Ping(Bytes::from_static(b"hb"))),
                    Err(mpsc::error::TrySendError::Closed(_))
                ) {
                    break ConnExit::Disconnected {
                        reason: "writer task closed".to_owned(),
                        was_connected: true,
                    };
                }
            }
            incoming = ws_read.next() => {
                match incoming {
                    Some(Ok(Message::Pong(_))) => {
                        last_pong = Instant::now();
                    }
                    Some(Ok(Message::Ping(payload))) => {
                        last_pong = Instant::now();
                        if matches!(
                            out_tx.try_send(Message::Pong(payload)),
                            Err(mpsc::error::TrySendError::Closed(_))
                        ) {
                            break ConnExit::Disconnected {
                                reason: "writer task closed".to_owned(),
                                was_connected: true,
                            };
                        }
                    }
                    Some(Ok(Message::Binary(bytes))) => {
                        last_pong = Instant::now();
                        let frame = match decode_frame(&bytes) {
                            Ok(f) => f,
                            Err(e) => {
                                eprintln!("[tacive-tunnel] Ignoring invalid tunnel frame: {e}");
                                continue;
                            }
                        };
                        match frame {
                            TunnelFrame::DispatchHead(head) => {
                                let req_id = head.req_id.clone();
                                if ack_states.contains_key(&req_id) || req_bodies.contains_key(&req_id) {
                                    if let Ok(err_bytes) = encode_frame(&TunnelFrame::TunnelError {
                                        req_id,
                                        status: 409,
                                        code: "duplicate_req_id".to_owned(),
                                        message: "duplicate active request id".to_owned(),
                                        retryable: false,
                                    }) {
                                        let _ = out_tx.try_send(Message::Binary(err_bytes));
                                    }
                                    continue;
                                }
                                if shutdown_deadline.is_some()
                                    || draining_deadline.is_some()
                                    || conn_active.load(Ordering::Acquire) >= cfg.guardrails.max_in_flight
                                {
                                    let reject_handler = sanitize_message(head.handler.trim(), 16);
                                    let reject_op = safe_log_op(&reject_handler, &head);
                                    let reject_target = safe_log_target(&reject_handler, &head);
                                    eprintln!(
                                        "[tacive-tunnel] req={req_id} handler={reject_handler} op={reject_op} target={reject_target} status=503 error=tunnel_overloaded (tunnel replica is busy or draining)"
                                    );
                                    if let Ok(err_bytes) = encode_frame(&TunnelFrame::TunnelError {
                                        req_id,
                                        status: 503,
                                        code: "tunnel_overloaded".to_owned(),
                                        message: "tunnel replica is busy or draining".to_owned(),
                                        retryable: true,
                                    }) {
                                        let _ = out_tx.try_send(Message::Binary(err_bytes));
                                    }
                                    continue;
                                }

                                let cancel_rx = executor.register_active(&head);
                                if let Ok(ack_bytes) = encode_frame(&TunnelFrame::DispatchAck { req_id: req_id.clone() })
                                    && out_tx.try_send(Message::Binary(ack_bytes)).is_err()
                                {
                                    executor.unregister_active(&req_id);
                                    break ConnExit::Disconnected {
                                        reason: "writer channel backpressure".to_owned(),
                                        was_connected: true,
                                    };
                                }

                                let (body_tx, body_rx) = mpsc::channel(MAX_CONCURRENT_REQUEST_BODY_BUFFER);
                                req_bodies.insert(req_id.clone(), body_tx);
                                let ack_win = Arc::new(AckWindow::new());
                                ack_states.insert(req_id.clone(), Arc::clone(&ack_win));

                                let exec = Arc::clone(&executor);
                                let out_ws = out_tx.clone();
                                let active_global = Arc::clone(&active_tasks);
                                let active_conn = Arc::clone(&conn_active);
                                let done_tx = req_done_tx.clone();
                                let done_id = req_id.clone();
                                active_global.fetch_add(1, Ordering::AcqRel);
                                active_conn.fetch_add(1, Ordering::AcqRel);

                                tokio::spawn(async move {
                                    run_dispatched_request(exec, *head, body_rx, out_ws, ack_win, cancel_rx).await;
                                    active_conn.fetch_sub(1, Ordering::AcqRel);
                                    active_global.fetch_sub(1, Ordering::AcqRel);
                                    let _ = done_tx.try_send(done_id);
                                });
                            }
                            TunnelFrame::BodyChunk { req_id, end_stream, payload, .. } => {
                                if !payload.is_empty()
                                    && let Some(tx) = req_bodies.get(&req_id)
                                {
                                    // Avoid HoL-blocking the WS reader loop on one stalled request.
                                    match tx.try_send(payload) {
                                        Ok(()) => {}
                                        Err(mpsc::error::TrySendError::Full(_)) => {
                                            eprintln!(
                                                "[tacive-tunnel] req={req_id} status=413 error=payload_too_large (request body exceeded tunnel buffer limit)"
                                            );
                                            if let Ok(err_bytes) = encode_frame(&TunnelFrame::TunnelError {
                                                req_id: req_id.clone(),
                                                status: 413,
                                                code: "payload_too_large".to_owned(),
                                                message: "request body exceeded tunnel buffer limit".to_owned(),
                                                retryable: false,
                                            }) {
                                                let _ = out_tx.try_send(Message::Binary(err_bytes));
                                            }
                                            req_bodies.remove(&req_id);
                                            if let Some(win) = ack_states.remove(&req_id) {
                                                win.close();
                                            }
                                            let exec = Arc::clone(&executor);
                                            tokio::spawn(async move {
                                                exec.cancel_request(&req_id, None).await;
                                            });
                                            continue;
                                        }
                                        Err(mpsc::error::TrySendError::Closed(_)) => {
                                            req_bodies.remove(&req_id);
                                            continue;
                                        }
                                    }
                                }
                                if end_stream {
                                    req_bodies.remove(&req_id);
                                }
                            }
                            TunnelFrame::ChunkAck { req_id, acked_seq } => {
                                if let Some(win) = ack_states.get(&req_id) {
                                    win.ack(acked_seq);
                                }
                            }
                            TunnelFrame::Cancel { req_id, query_id } => {
                                req_bodies.remove(&req_id);
                                if let Some(win) = ack_states.remove(&req_id) {
                                    win.close();
                                }
                                let exec = Arc::clone(&executor);
                                tokio::spawn(async move {
                                    exec.cancel_request(&req_id, query_id.as_deref()).await;
                                });
                            }
                            TunnelFrame::ServerDrain { deadline_ms, reconnect_jitter_ms } => {
                                let dl_ms = deadline_ms.clamp(500, 60_000);
                                draining_deadline = Some(Instant::now() + Duration::from_millis(dl_ms));
                                if shutdown_deadline.is_none()
                                    && let Some(tx) = handover_tx_opt.take()
                                    && tx.try_send(jittered_ms(reconnect_jitter_ms.min(5_000))).is_ok()
                                {
                                    handover_spawned = true;
                                }
                            }
                            _ => {}
                        }
                    }
                    Some(Ok(Message::Close(cf))) => {
                        break classify_close_frame(cf, true);
                    }
                    None => {
                        break ConnExit::Disconnected {
                            reason: "remote closed connection".to_owned(),
                            was_connected: true,
                        };
                    }
                    Some(Err(e)) => {
                        break ConnExit::Disconnected {
                            reason: e.to_string(),
                            was_connected: true,
                        };
                    }
                    Some(Ok(_)) => {}
                }
            }
        }
    };

    // Cancel any orphaned requests still tied to this connection on exit.
    let orphaned_ids: Vec<String> = ack_states.keys().cloned().collect();
    for (req_id, win) in ack_states.drain() {
        let _ = req_id;
        win.close();
    }
    req_bodies.clear();
    for req_id in orphaned_ids {
        let exec = Arc::clone(&executor);
        tokio::spawn(async move {
            exec.cancel_request(&req_id, None).await;
        });
    }

    drop(out_tx);
    let _ = writer_handle.await;
    exit
}

struct AckWindow {
    tx: watch::Sender<(bool, Option<u32>)>,
}

impl AckWindow {
    fn new() -> Self {
        let (tx, _) = watch::channel((false, None));
        Self { tx }
    }

    fn ack(&self, seq: u32) {
        self.tx.send_modify(|(closed, cur)| {
            if !*closed {
                let next = cur.map_or(seq, |prev| prev.max(seq));
                *cur = Some(next);
            }
        });
    }

    fn close(&self) {
        self.tx.send_modify(|(closed, _)| {
            *closed = true;
        });
    }

    async fn wait_for_credit(&self, next_seq: u32) -> bool {
        if next_seq < CREDIT_WINDOW_CHUNKS {
            return !self.tx.borrow().0;
        }
        let needed_ack = next_seq - CREDIT_WINDOW_CHUNKS;
        let mut rx = self.tx.subscribe();
        loop {
            let (closed, acked) = *rx.borrow_and_update();
            if closed {
                return false;
            }
            if acked.is_some_and(|s| s >= needed_ack) {
                return true;
            }
            if rx.changed().await.is_err() {
                return false;
            }
        }
    }
}

async fn run_dispatched_request(
    executor: Arc<TunnelExecutor>,
    head: tacive_core::tunnel::DispatchHead,
    body_rx: mpsc::Receiver<Bytes>,
    ws_out: mpsc::Sender<Message>,
    ack_win: Arc<AckWindow>,
    cancel_rx: watch::Receiver<bool>,
) {
    let req_id = head.req_id.clone();
    let handler = sanitize_message(head.handler.trim(), 16);
    let op = safe_log_op(&handler, &head);
    let target = safe_log_target(&handler, &head);
    let started = Instant::now();
    let (item_tx, mut item_rx) = mpsc::channel::<StreamItem>(16);
    tokio::spawn(async move {
        executor.execute(head, body_rx, item_tx, cancel_rx).await;
    });

    let mut next_seq: u32 = 0;
    let mut response_status: Option<u16> = None;
    let mut bytes_sent: usize = 0;
    while let Some(item) = item_rx.recv().await {
        match item {
            StreamItem::ResponseHead {
                status,
                headers,
                rate_hint,
                log_attrs,
            } => {
                response_status = Some(status);
                if let Ok(bytes) = encode_frame(&TunnelFrame::ResponseHead {
                    req_id: req_id.clone(),
                    status,
                    headers,
                    rate_hint,
                    log_attrs,
                }) && ws_out.send(Message::Binary(bytes)).await.is_err()
                {
                    eprintln!(
                        "[tacive-tunnel] req={req_id} handler={handler} op={op} target={target} status={status} ws_send_failed ms={}",
                        started.elapsed().as_millis()
                    );
                    return;
                }
            }
            StreamItem::Chunk(payload) => {
                if !ack_win.wait_for_credit(next_seq).await {
                    eprintln!(
                        "[tacive-tunnel] req={req_id} handler={handler} op={op} target={target} cancelled ms={}",
                        started.elapsed().as_millis()
                    );
                    return;
                }
                bytes_sent = bytes_sent.saturating_add(payload.len());
                let seq = next_seq;
                next_seq = next_seq.saturating_add(1);
                if let Ok(bytes) = encode_frame(&TunnelFrame::BodyChunk {
                    req_id: req_id.clone(),
                    seq,
                    end_stream: false,
                    payload,
                }) && ws_out.send(Message::Binary(bytes)).await.is_err()
                {
                    eprintln!(
                        "[tacive-tunnel] req={req_id} handler={handler} op={op} target={target} status={} bytes={bytes_sent} ws_send_failed ms={}",
                        response_status.unwrap_or(0),
                        started.elapsed().as_millis()
                    );
                    return;
                }
            }
            StreamItem::End => {
                let seq = next_seq;
                if let Ok(bytes) = encode_frame(&TunnelFrame::BodyChunk {
                    req_id: req_id.clone(),
                    seq,
                    end_stream: true,
                    payload: Bytes::new(),
                }) {
                    let _ = ws_out.send(Message::Binary(bytes)).await;
                }
                eprintln!(
                    "[tacive-tunnel] req={req_id} handler={handler} op={op} target={target} status={} bytes={bytes_sent} ms={}",
                    response_status.unwrap_or(200),
                    started.elapsed().as_millis()
                );
                return;
            }
            StreamItem::Error {
                status,
                code,
                message,
                retryable,
            } => {
                let safe_code = sanitize_message(&code, 48);
                let safe_msg = sanitize_message(&message, 200);
                eprintln!(
                    "[tacive-tunnel] req={req_id} handler={handler} op={op} target={target} status={status} error={safe_code} ms={} ({safe_msg})",
                    started.elapsed().as_millis()
                );
                if let Ok(bytes) = encode_frame(&TunnelFrame::TunnelError {
                    req_id: req_id.clone(),
                    status,
                    code,
                    message,
                    retryable,
                }) {
                    let _ = ws_out.send(Message::Binary(bytes)).await;
                }
                return;
            }
        }
    }
    eprintln!(
        "[tacive-tunnel] req={req_id} handler={handler} op={op} target={target} cancelled ms={}",
        started.elapsed().as_millis()
    );
}

async fn wait_for_active_zero(active: &AtomicU32, max_wait: Duration) {
    let deadline = Instant::now() + max_wait;
    while active.load(Ordering::Acquire) > 0 && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

async fn sleep_or_shutdown(duration: Duration, shutdown_rx: &mut watch::Receiver<bool>) {
    if *shutdown_rx.borrow() {
        return;
    }
    tokio::select! {
        _ = tokio::time::sleep(duration) => {}
        _ = shutdown_rx.changed() => {}
    }
}

fn random_u64() -> u64 {
    let rng = SystemRandom::new();
    let mut buf = [0u8; 8];
    let _ = rng.fill(&mut buf);
    u64::from_le_bytes(buf)
}

fn jittered_ms(max_ms: u64) -> u64 {
    if max_ms == 0 {
        return 0;
    }
    random_u64() % (max_ms + 1)
}

fn parse_http_rejection(
    resp: &tokio_tungstenite::tungstenite::http::Response<Option<Vec<u8>>>,
) -> ConnExit {
    let status = resp.status().as_u16();
    let code = resp
        .headers()
        .get("x-tacive-error")
        .and_then(|v| v.to_str().ok())
        .map(|s| sanitize_message(s, 64))
        .filter(|s| !s.is_empty());
    let retry_after_secs = resp
        .headers()
        .get("retry-after")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
        .map(|s| s.clamp(1, 3600));
    let raw_body = resp
        .body()
        .as_deref()
        .map(|b| sanitize_message(&String::from_utf8_lossy(b), 200))
        .unwrap_or_default();
    let message = if raw_body.is_empty() {
        resp.status()
            .canonical_reason()
            .unwrap_or("request rejected")
            .to_owned()
    } else {
        raw_body
    };

    if status == 401 || (status == 403 && code.as_deref() != Some("billing_paused")) {
        return ConnExit::AuthFatal {
            status,
            code,
            message,
        };
    }

    if status == 429
        || code.as_deref() == Some("billing_paused")
        || (status == 503 && retry_after_secs.is_some())
    {
        return ConnExit::Throttled {
            status,
            code,
            message,
            retry_after_secs,
        };
    }

    ConnExit::Disconnected {
        reason: format!("HTTP {} ({message})", resp.status()),
        was_connected: false,
    }
}

fn classify_close_frame(cf: Option<CloseFrame>, was_connected: bool) -> ConnExit {
    let Some(cf) = cf else {
        return ConnExit::Disconnected {
            reason: "remote closed connection".to_owned(),
            was_connected,
        };
    };

    let reason = sanitize_message(cf.reason.as_str(), 200);
    match cf.code {
        CloseCode::Library(4001) | CloseCode::Library(4003) => ConnExit::AuthFatal {
            status: u16::from(cf.code),
            code: Some("revoked".to_owned()),
            message: if reason.is_empty() {
                "tunnel credential revoked".to_owned()
            } else {
                reason
            },
        },
        CloseCode::Policy => ConnExit::Throttled {
            status: u16::from(cf.code),
            code: Some("policy".to_owned()),
            message: if reason.is_empty() {
                "connection rejected by policy".to_owned()
            } else {
                reason
            },
            retry_after_secs: Some(THROTTLED_BACKOFF_MIN_SECS),
        },
        CloseCode::Away => ConnExit::GoingAway,
        other => ConnExit::Disconnected {
            reason: if reason.is_empty() {
                format!("remote closed connection ({other})")
            } else {
                format!("remote closed connection ({other}: {reason})")
            },
            was_connected,
        },
    }
}

fn format_code_suffix(code: Option<&str>) -> String {
    match code {
        Some(c) if !c.is_empty() => format!(" ({c})"),
        _ => String::new(),
    }
}

fn sanitize_message(raw: &str, max_len: usize) -> String {
    raw.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(max_len)
        .collect()
}

fn apply_jitter_pct(base_ms: u64, pct: u64) -> u64 {
    let spread = (base_ms * pct) / 100;
    let min = base_ms.saturating_sub(spread);
    let max = base_ms.saturating_add(spread);
    if max <= min {
        return min;
    }
    min + (random_u64() % (max - min + 1))
}

fn safe_log_op(handler: &str, head: &tacive_core::tunnel::DispatchHead) -> String {
    if matches!(handler, "postgres" | "mysql") {
        let raw = head.path.as_deref().unwrap_or("/query");
        let path_only = raw.split('?').next().unwrap_or("/query");
        let cleaned = sanitize_message(path_only, 32);
        if cleaned.is_empty() {
            "/query".to_owned()
        } else {
            cleaned
        }
    } else if handler == "files" {
        let raw = head.path.as_deref().unwrap_or("/list");
        let cleaned = sanitize_message(raw, 24);
        if cleaned.is_empty() {
            "/list".to_owned()
        } else {
            cleaned
        }
    } else {
        head.method
            .as_deref()
            .map(|m| sanitize_message(m, 16))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "GET".to_owned())
    }
}

fn safe_log_target(handler: &str, head: &tacive_core::tunnel::DispatchHead) -> String {
    if matches!(handler, "postgres" | "mysql")
        && let Some(host) = head
            .config
            .get("host")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
    {
        let raw = match head.config.get("port").and_then(|v| v.as_u64()) {
            Some(port) => format!("{host}:{port}"),
            None => host.to_owned(),
        };
        let cleaned = sanitize_message(&raw, 128);
        if !cleaned.is_empty() {
            return cleaned;
        }
    }

    if handler == "files" {
        if let Some(bucket) = head
            .config
            .get("bucket")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return sanitize_message(&format!("s3:{bucket}"), 128);
        }
        if let Some(host) = head
            .config
            .get("host")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let port = head
                .config
                .get("port")
                .and_then(|v| v.as_u64())
                .unwrap_or(22);
            return sanitize_message(&format!("{host}:{port}"), 128);
        }
    }

    if let Ok(parsed) = url::Url::parse(head.origin.trim())
        && let Some(host) = parsed.host_str()
    {
        let raw = match parsed.port() {
            Some(port) => format!("{host}:{port}"),
            None => host.to_owned(),
        };
        let cleaned = sanitize_message(&raw, 128);
        if !cleaned.is_empty() {
            return cleaned;
        }
    }

    "-".to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_head(
        handler: &str,
        origin: &str,
        config: serde_json::Value,
    ) -> tacive_core::tunnel::DispatchHead {
        tacive_core::tunnel::DispatchHead {
            req_id: "req-log-1".to_owned(),
            source_id: "src-1".to_owned(),
            handler: handler.to_owned(),
            origin: origin.to_owned(),
            config,
            secrets_or_refs: None,
            timeout_ms: 5_000,
            max_rows: None,
            max_body_bytes: 64 * 1024,
            read_only: false,
            method: Some("POST".to_owned()),
            path: Some("/v1/chat?secret=topsecret".to_owned()),
            headers: Vec::new(),
            query_id: None,
        }
    }

    #[test]
    fn safe_log_target_extracts_host_port_without_secrets_or_paths() {
        let http_head = test_head(
            "http",
            "https://user:supersecret@api.internal:8443/private/path?api_key=leak",
            serde_json::json!({}),
        );
        assert_eq!(safe_log_target("http", &http_head), "api.internal:8443");
        assert_eq!(safe_log_op("http", &http_head), "POST");

        let pg_head = test_head(
            "postgres",
            "",
            serde_json::json!({ "host": "rds.internal", "port": 5432, "password": "env:PG_PASS" }),
        );
        assert_eq!(safe_log_target("postgres", &pg_head), "rds.internal:5432");
    }
}
