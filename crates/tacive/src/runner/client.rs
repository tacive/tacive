//! Outbound WebSocket tunnel client with make-before-break `ServerDrain`, `RunnerDrain`,
//! `15s` Ping/Pong keepalive, `ChunkAck` credit pacing, and jittered reconnect backoff.

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use ring::rand::{SecureRandom, SystemRandom};
use tacive_core::runner::{
    CREDIT_WINDOW_CHUNKS, DEAD_TIMEOUT_SECS, HEARTBEAT_SECS, PROTOCOL_VERSION, RunnerGuardrails,
    TunnelFrame, decode_frame, encode_frame,
};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;
use tokio::time::Instant;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;

use super::executor::{RunnerExecutor, StreamItem};

const BACKOFF_MIN_MS: u64 = 200;
const BACKOFF_MAX_MS: u64 = 15_000;
const UNAUTHORIZED_BACKOFF_SECS: u64 = 60;
const SHUTDOWN_DRAIN_WAIT_SECS: u64 = 20;
const MAX_CONCURRENT_REQUEST_BODY_BUFFER: usize = 32;

#[derive(Clone)]
pub struct RunnerClientConfig {
    pub url: String,
    pub token: String,
    pub replica_id: String,
    pub runner_version: String,
    pub guardrails: Arc<RunnerGuardrails>,
}

impl fmt::Debug for RunnerClientConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RunnerClientConfig")
            .field("url", &self.url)
            .field("token", &"[REDACTED]")
            .field("replica_id", &self.replica_id)
            .field("runner_version", &self.runner_version)
            .finish()
    }
}

enum ConnExit {
    Shutdown,
    ServerDrained { handover_spawned: bool },
    Unauthorized,
    GoingAway,
    ProtocolMismatch(String),
    Disconnected(String),
}

pub async fn run_tunnel_loop(
    cfg: RunnerClientConfig,
    executor: Arc<RunnerExecutor>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> anyhow::Result<()> {
    let mut backoff_ms = BACKOFF_MIN_MS;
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
                    Err(e) => ConnExit::Disconnected(format!("connection task panicked: {e}")),
                };

                // If another connection is already running (make-before-break), don't spawn an extra one.
                if !connections.is_empty() {
                    if matches!(outcome, ConnExit::ServerDrained { .. }) {
                        backoff_ms = BACKOFF_MIN_MS;
                    }
                    continue;
                }

                match outcome {
                    ConnExit::Shutdown => {
                        wait_for_active_zero(&active_tasks, Duration::from_secs(SHUTDOWN_DRAIN_WAIT_SECS)).await;
                        return Ok(());
                    }
                    ConnExit::ServerDrained { handover_spawned } => {
                        backoff_ms = BACKOFF_MIN_MS;
                        if !handover_spawned {
                            sleep_or_shutdown(Duration::from_millis(jittered_ms(300)), &mut shutdown_rx).await;
                        }
                    }
                    ConnExit::GoingAway => {
                        backoff_ms = BACKOFF_MIN_MS;
                        let wait = 100 + jittered_ms(400);
                        sleep_or_shutdown(Duration::from_millis(wait), &mut shutdown_rx).await;
                    }
                    ConnExit::Unauthorized => {
                        eprintln!(
                            "[tacive-runner] Authentication rejected (401 Unauthorized). Check or rotate TACIVE_RUNNER_TOKEN; retrying in {UNAUTHORIZED_BACKOFF_SECS}s."
                        );
                        backoff_ms = BACKOFF_MIN_MS;
                        sleep_or_shutdown(Duration::from_secs(UNAUTHORIZED_BACKOFF_SECS), &mut shutdown_rx).await;
                    }
                    ConnExit::ProtocolMismatch(msg) => {
                        anyhow::bail!("runner protocol version incompatible with control plane: {msg}");
                    }
                    ConnExit::Disconnected(reason) => {
                        let wait = apply_full_jitter(backoff_ms);
                        eprintln!(
                            "[tacive-runner] Tunnel disconnected ({reason}); reconnecting in {wait}ms..."
                        );
                        sleep_or_shutdown(Duration::from_millis(wait), &mut shutdown_rx).await;
                        backoff_ms = (backoff_ms * 2).min(BACKOFF_MAX_MS);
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
    cfg: RunnerClientConfig,
    executor: Arc<RunnerExecutor>,
    active_tasks: Arc<AtomicU32>,
    mut shutdown_rx: watch::Receiver<bool>,
    mut handover_tx_opt: Option<mpsc::Sender<u64>>,
) -> ConnExit {
    if *shutdown_rx.borrow() {
        return ConnExit::Shutdown;
    }

    let mut req = match cfg.url.as_str().into_client_request() {
        Ok(r) => r,
        Err(e) => return ConnExit::Disconnected(format!("invalid URL: {e}")),
    };
    let bearer = format!("Bearer {}", cfg.token);
    if let Ok(val) = bearer.parse() {
        req.headers_mut().insert("authorization", val);
    }
    if let Ok(ua) = format!("tacive-runner/{}", cfg.runner_version).parse() {
        req.headers_mut().insert("user-agent", ua);
    }

    let (ws_stream, _) = tokio::select! {
        _ = shutdown_rx.changed() => return ConnExit::Shutdown,
        res = connect_async(req) => match res {
            Ok(pair) => pair,
            Err(tokio_tungstenite::tungstenite::Error::Http(resp)) => {
                if resp.status().as_u16() == 401 {
                    return ConnExit::Unauthorized;
                }
                return ConnExit::Disconnected(format!("HTTP {}", resp.status()));
            }
            Err(e) => return ConnExit::Disconnected(e.to_string()),
        }
    };

    let (mut ws_write, mut ws_read) = ws_stream.split();

    let hello = TunnelFrame::Hello {
        protocol_version: PROTOCOL_VERSION,
        replica_id: cfg.replica_id.clone(),
        runner_version: cfg.runner_version.clone(),
        capabilities: cfg.guardrails.capabilities.clone(),
        read_only: cfg.guardrails.read_only,
        allow_hosts_summary: cfg.guardrails.allow_hosts_summary(),
        max_in_flight: cfg.guardrails.max_in_flight,
    };
    let Ok(hello_bytes) = encode_frame(&hello) else {
        return ConnExit::Disconnected("failed encoding Hello frame".to_owned());
    };
    if ws_write.send(Message::Binary(hello_bytes)).await.is_err() {
        return ConnExit::Disconnected("failed sending Hello".to_owned());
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
                        Ok(_) => return ConnExit::Disconnected("expected Welcome frame".to_owned()),
                        Err(e) => return ConnExit::Disconnected(format!("invalid Welcome frame: {e}")),
                    },
                    Ok(Some(Ok(Message::Close(Some(cf))))) if cf.code == CloseCode::Away => {
                        return ConnExit::GoingAway;
                    }
                    Ok(Some(Err(e))) => return ConnExit::Disconnected(e.to_string()),
                    Ok(None) | Ok(Some(_)) => return ConnExit::Disconnected("closed before Welcome".to_owned()),
                    Err(_) => return ConnExit::Disconnected("Welcome handshake timed out".to_owned()),
                }
            }
        }
    };

    let (conn_id, heartbeat_secs, latest_version, min_protocol_version) = welcome;
    if PROTOCOL_VERSION < min_protocol_version {
        return ConnExit::ProtocolMismatch(format!(
            "runner protocol v{PROTOCOL_VERSION} is below minimum v{min_protocol_version}; upgrade to v{latest_version}"
        ));
    }
    if !latest_version.is_empty() && latest_version != cfg.runner_version {
        eprintln!(
            "[tacive-runner] Update available: running v{}, latest is v{latest_version}.",
            cfg.runner_version
        );
    }
    eprintln!("[tacive-runner] Connected (conn_id={conn_id})");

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
            if let Ok(drain_bytes) = encode_frame(&TunnelFrame::RunnerDrain) {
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
                if let Ok(drain_bytes) = encode_frame(&TunnelFrame::RunnerDrain) {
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
                    break ConnExit::Disconnected("keepalive pong timeout".to_owned());
                }
                let _ = out_tx.try_send(Message::Ping(Bytes::from_static(b"hb")));
            }
            incoming = ws_read.next() => {
                match incoming {
                    Some(Ok(Message::Pong(_))) => {
                        last_pong = Instant::now();
                    }
                    Some(Ok(Message::Ping(payload))) => {
                        last_pong = Instant::now();
                        let _ = out_tx.try_send(Message::Pong(payload));
                    }
                    Some(Ok(Message::Binary(bytes))) => {
                        last_pong = Instant::now();
                        let frame = match decode_frame(&bytes) {
                            Ok(f) => f,
                            Err(e) => {
                                eprintln!("[tacive-runner] Ignoring invalid tunnel frame: {e}");
                                continue;
                            }
                        };
                        match frame {
                            TunnelFrame::DispatchHead(head) => {
                                let req_id = head.req_id.clone();
                                if ack_states.contains_key(&req_id) || req_bodies.contains_key(&req_id) {
                                    if let Ok(err_bytes) = encode_frame(&TunnelFrame::RunnerError {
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
                                    if let Ok(err_bytes) = encode_frame(&TunnelFrame::RunnerError {
                                        req_id,
                                        status: 503,
                                        code: "runner_overloaded".to_owned(),
                                        message: "runner replica is busy or draining".to_owned(),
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
                                    break ConnExit::Disconnected("writer channel backpressure".to_owned());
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
                                    if tx.try_send(payload).is_err() {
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
                    Some(Ok(Message::Close(Some(cf)))) if cf.code == CloseCode::Away => {
                        break ConnExit::GoingAway;
                    }
                    Some(Ok(Message::Close(_))) | None => {
                        break ConnExit::Disconnected("remote closed connection".to_owned());
                    }
                    Some(Err(e)) => {
                        break ConnExit::Disconnected(e.to_string());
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
    executor: Arc<RunnerExecutor>,
    head: tacive_core::runner::DispatchHead,
    body_rx: mpsc::Receiver<Bytes>,
    ws_out: mpsc::Sender<Message>,
    ack_win: Arc<AckWindow>,
    cancel_rx: watch::Receiver<bool>,
) {
    let req_id = head.req_id.clone();
    let (item_tx, mut item_rx) = mpsc::channel::<StreamItem>(16);
    tokio::spawn(async move {
        executor.execute(head, body_rx, item_tx, cancel_rx).await;
    });

    let mut next_seq: u32 = 0;
    while let Some(item) = item_rx.recv().await {
        match item {
            StreamItem::ResponseHead {
                status,
                headers,
                rate_hint,
                log_attrs,
            } => {
                if let Ok(bytes) = encode_frame(&TunnelFrame::ResponseHead {
                    req_id: req_id.clone(),
                    status,
                    headers,
                    rate_hint,
                    log_attrs,
                }) && ws_out.send(Message::Binary(bytes)).await.is_err()
                {
                    return;
                }
            }
            StreamItem::Chunk(payload) => {
                if !ack_win.wait_for_credit(next_seq).await {
                    return;
                }
                let seq = next_seq;
                next_seq = next_seq.saturating_add(1);
                if let Ok(bytes) = encode_frame(&TunnelFrame::BodyChunk {
                    req_id: req_id.clone(),
                    seq,
                    end_stream: false,
                    payload,
                }) && ws_out.send(Message::Binary(bytes)).await.is_err()
                {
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
                return;
            }
            StreamItem::Error {
                status,
                code,
                message,
                retryable,
            } => {
                if let Ok(bytes) = encode_frame(&TunnelFrame::RunnerError {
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

fn apply_full_jitter(base_ms: u64) -> u64 {
    let spread = (base_ms * 30) / 100;
    let min = base_ms.saturating_sub(spread);
    let max = base_ms.saturating_add(spread);
    if max <= min {
        return min;
    }
    min + (random_u64() % (max - min + 1))
}
