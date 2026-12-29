use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::Router;
use axum::extract::ws::{Message as AxumWsMessage, WebSocket, WebSocketUpgrade};
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{any, get};
use bytes::Bytes;
use tacive_core::tunnel::{
    DispatchHead, HostPattern, MAX_CHUNK_BYTES, PROTOCOL_VERSION, TunnelFrame, TunnelGuardrails,
    decode_frame, encode_frame,
};
use tokio::sync::{Notify, watch};

use super::client::{TunnelClientConfig, run_tunnel_loop};
use super::executor::TunnelExecutor;

async fn spawn_http_stub() -> (String, Arc<AtomicUsize>) {
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&hits);
    let app = Router::new()
        .route(
            "/stream",
            get(|| async {
                let stream = async_stream_chunks();
                (
                    [(http::header::CONTENT_TYPE, "application/x-ndjson")],
                    axum::body::Body::from_stream(stream),
                )
            }),
        )
        .route(
            "/slow-stream",
            get(move || {
                let h = Arc::clone(&hits_clone);
                async move {
                    h.fetch_add(1, Ordering::Relaxed);
                    let stream = futures_util::stream::unfold(0u8, |idx| async move {
                        if idx == 0 {
                            Some((Ok::<_, std::io::Error>(Bytes::from_static(b"first\n")), 1))
                        } else {
                            tokio::time::sleep(Duration::from_secs(30)).await;
                            None
                        }
                    });
                    axum::body::Body::from_stream(stream)
                }
            }),
        )
        .route(
            "/echo-auth",
            any(|headers: HeaderMap| async move {
                let auth = headers
                    .get(http::header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("missing")
                    .to_owned();
                ([("x-ratelimit-remaining", "42")], auth)
            }),
        )
        .route(
            "/big-stream",
            get(|| async {
                let stream = futures_util::stream::unfold(0u8, |idx| async move {
                    if idx < 6 {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                        Some((
                            Ok::<_, std::io::Error>(Bytes::from(format!("chunk-{idx}\n"))),
                            idx + 1,
                        ))
                    } else {
                        None
                    }
                });
                axum::body::Body::from_stream(stream)
            }),
        )
        .route(
            "/echo-len",
            any(|body: Bytes| async move { body.len().to_string() })
                .layer(DefaultBodyLimit::max(8 * 1024 * 1024)),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{addr}"), hits)
}

fn async_stream_chunks() -> impl futures_util::Stream<Item = Result<Bytes, std::io::Error>> + Send {
    futures_util::stream::unfold(0u8, |state| async move {
        match state {
            0 => Some((Ok(Bytes::from_static(b"{\"tok\":1}\n")), 1)),
            1 => {
                tokio::time::sleep(Duration::from_millis(30)).await;
                Some((Ok(Bytes::from_static(b"{\"tok\":2}\n")), 2))
            }
            _ => None,
        }
    })
}

#[tokio::test]
async fn tunnel_streams_chunks_immediately_resolves_env_secrets_and_enforces_read_only() {
    super::init_rustls_provider();
    let (http_origin, _) = spawn_http_stub().await;
    let parsed_http = reqwest::Url::parse(&http_origin).unwrap();
    let allow_target = format!(
        "{}:{}",
        parsed_http.host_str().unwrap(),
        parsed_http.port().unwrap()
    );

    let env_key = "CUSTOM_TUNNEL_TEST_API_TOKEN";
    let env_map =
        std::collections::HashMap::from([(env_key.to_owned(), "local-vpc-secret".to_owned())]);

    let guardrails = Arc::new(TunnelGuardrails {
        allow_hosts: vec![HostPattern::parse(&allow_target).unwrap()],
        read_only: true,
        ..Default::default()
    });
    let executor = Arc::new(
        TunnelExecutor::new(Arc::clone(&guardrails))
            .unwrap()
            .with_env_overrides(env_map),
    );

    let test_done = Arc::new(Notify::new());
    let done_signal = Arc::clone(&test_done);
    let origin_for_ws = http_origin.clone();

    let ws_app = Router::new().route(
        "/v1/connect",
        get(move |ws: WebSocketUpgrade| {
            let origin = origin_for_ws.clone();
            let done = Arc::clone(&done_signal);
            async move {
                ws.on_upgrade(move |mut socket: WebSocket| async move {
                    // 1. Expect Hello -> send Welcome.
                    let hello = match socket.recv().await.unwrap().unwrap() {
                        AxumWsMessage::Binary(b) => decode_frame(&b).unwrap(),
                        other => panic!("expected Hello, got {other:?}"),
                    };
                    assert!(matches!(hello, TunnelFrame::Hello { read_only: true, .. }));
                    socket
                        .send(AxumWsMessage::Binary(
                            encode_frame(&TunnelFrame::Welcome {
                                conn_id: "c-1".to_owned(),
                                heartbeat_secs: 15,
                                max_chunk_bytes: MAX_CHUNK_BYTES,
                                latest_version: env!("CARGO_PKG_VERSION").to_owned(),
                                min_protocol_version: PROTOCOL_VERSION,
                            })
                            .unwrap(),
                        ))
                        .await
                        .unwrap();

                    // 2. Streaming GET /stream -> expect immediate separate BodyChunks.
                    dispatch_and_end_body(
                        &mut socket,
                        DispatchHead {
                            req_id: "req-stream".to_owned(),
                            source_id: "ollama".to_owned(),
                            handler: "http".to_owned(),
                            origin: origin.clone(),
                            config: serde_json::json!({}),
                            secrets_or_refs: None,
                            timeout_ms: 5_000,
                            max_rows: None,
                            max_body_bytes: 1024 * 1024,
                            read_only: true,
                            method: Some("GET".to_owned()),
                            path: Some("/stream".to_owned()),
                            headers: Vec::new(),
                            query_id: None,
                        },
                    )
                    .await;

                    let frames = collect_until_end(&mut socket, "req-stream").await;
                    assert!(frames.iter().any(|f| matches!(f, TunnelFrame::DispatchAck { .. })));
                    let chunk_count = frames
                        .iter()
                        .filter(|f| {
                            matches!(
                                f,
                                TunnelFrame::BodyChunk {
                                    end_stream: false,
                                    ..
                                }
                            )
                        })
                        .count();
                    assert!(
                        chunk_count >= 2,
                        "expected streaming chunks flushed immediately without coalescing, got {chunk_count}"
                    );

                    // 3. Env secret ref resolution on GET /echo-auth + RateHint extraction.
                    dispatch_and_end_body(
                        &mut socket,
                        DispatchHead {
                            req_id: "req-secret".to_owned(),
                            source_id: "api".to_owned(),
                            handler: "http".to_owned(),
                            origin: origin.clone(),
                            config: serde_json::json!({}),
                            secrets_or_refs: Some(serde_json::json!({
                                "token": format!("env:{env_key}")
                            })),
                            timeout_ms: 5_000,
                            max_rows: None,
                            max_body_bytes: 1024 * 1024,
                            read_only: true,
                            method: Some("GET".to_owned()),
                            path: Some("/echo-auth".to_owned()),
                            headers: Vec::new(),
                            query_id: None,
                        },
                    )
                    .await;
                    let secret_frames = collect_until_end(&mut socket, "req-secret").await;
                    let mut body_out = Vec::new();
                    let mut saw_rate_hint = false;
                    for f in secret_frames {
                        match f {
                            TunnelFrame::ResponseHead { rate_hint, .. } => {
                                saw_rate_hint = rate_hint.and_then(|r| r.remaining) == Some(42);
                            }
                            TunnelFrame::BodyChunk { payload, .. } => {
                                body_out.extend_from_slice(&payload);
                            }
                            _ => {}
                        }
                    }
                    assert!(saw_rate_hint);
                    assert_eq!(body_out, b"Bearer local-vpc-secret");

                    // 4. TACIVE_READ_ONLY blocks POST even when cloud sent read_only: false.
                    dispatch_and_end_body(
                        &mut socket,
                        DispatchHead {
                            req_id: "req-ro-block".to_owned(),
                            source_id: "api".to_owned(),
                            handler: "http".to_owned(),
                            origin: origin.clone(),
                            config: serde_json::json!({}),
                            secrets_or_refs: None,
                            timeout_ms: 5_000,
                            max_rows: None,
                            max_body_bytes: 1024 * 1024,
                            read_only: false,
                            method: Some("POST".to_owned()),
                            path: Some("/echo-auth".to_owned()),
                            headers: Vec::new(),
                            query_id: None,
                        },
                    )
                    .await;
                    let ro_frames = collect_until_end(&mut socket, "req-ro-block").await;
                    assert!(ro_frames.iter().any(|f| matches!(
                        f,
                        TunnelFrame::TunnelError { status: 403, code, .. } if code == "read_only_violation"
                    )));

                    // 5. Protected TACIVE_* env ref is refused without leaking secret values.
                    dispatch_and_end_body(
                        &mut socket,
                        DispatchHead {
                            req_id: "req-tacive-env-ref".to_owned(),
                            source_id: "api".to_owned(),
                            handler: "http".to_owned(),
                            origin: origin.clone(),
                            config: serde_json::json!({}),
                            secrets_or_refs: Some(serde_json::json!({
                                "token": "env:TACIVE_TUNNEL_TOKEN"
                            })),
                            timeout_ms: 5_000,
                            max_rows: None,
                            max_body_bytes: 1024 * 1024,
                            read_only: true,
                            method: Some("GET".to_owned()),
                            path: Some("/echo-auth".to_owned()),
                            headers: Vec::new(),
                            query_id: None,
                        },
                    )
                    .await;
                    let env_ref_frames = collect_until_end(&mut socket, "req-tacive-env-ref").await;
                    assert!(env_ref_frames.iter().any(|f| matches!(
                        f,
                        TunnelFrame::TunnelError { status: 500, code, message, .. }
                            if code == "tunnel_secret_error" && !message.contains("ttn_live_")
                    )));

                    // 6. TACIVE_READ_ONLY blocks MCP tools/call AND duplicate-key JSON smuggling.
                    for (req_id, payload) in [
                        (
                            "req-mcp-call",
                            Bytes::from_static(br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"write_db"}}"#),
                        ),
                        (
                            "req-mcp-dup",
                            Bytes::from_static(br#"{"jsonrpc":"2.0","id":2,"method":"tools/call","method":"tools/list"}"#),
                        ),
                    ] {
                        dispatch_with_body(
                            &mut socket,
                            DispatchHead {
                                req_id: req_id.to_owned(),
                                source_id: "mcp-svc".to_owned(),
                                handler: "mcp".to_owned(),
                                origin: origin.clone(),
                                config: serde_json::json!({}),
                                secrets_or_refs: None,
                                timeout_ms: 5_000,
                                max_rows: None,
                                max_body_bytes: 1024 * 1024,
                                read_only: false,
                                method: Some("POST".to_owned()),
                                path: Some("/mcp".to_owned()),
                                headers: Vec::new(),
                                query_id: None,
                            },
                            payload,
                        )
                        .await;
                        let mcp_frames = collect_until_end(&mut socket, req_id).await;
                        assert!(
                            mcp_frames.iter().any(|f| matches!(
                                f,
                                TunnelFrame::TunnelError { status: 403, code, .. }
                                    if code == "read_only_violation" || code == "invalid_request"
                            )),
                            "expected read-only or duplicate-key block for {req_id}, got {mcp_frames:?}"
                        );
                    }

                    // 7. ChunkAck credit-window pacing delivers >4 chunks cleanly.
                    dispatch_and_end_body(
                        &mut socket,
                        DispatchHead {
                            req_id: "req-big-stream".to_owned(),
                            source_id: "ollama".to_owned(),
                            handler: "http".to_owned(),
                            origin,
                            config: serde_json::json!({}),
                            secrets_or_refs: None,
                            timeout_ms: 5_000,
                            max_rows: None,
                            max_body_bytes: 1024 * 1024,
                            read_only: true,
                            method: Some("GET".to_owned()),
                            path: Some("/big-stream".to_owned()),
                            headers: Vec::new(),
                            query_id: None,
                        },
                    )
                    .await;
                    let big_frames = collect_until_end_sending_acks(&mut socket, "req-big-stream").await;
                    let big_body: Vec<u8> = big_frames
                        .into_iter()
                        .filter_map(|f| match f {
                            TunnelFrame::BodyChunk { payload, .. } => Some(payload.to_vec()),
                            _ => None,
                        })
                        .flatten()
                        .collect();
                    let big_text = String::from_utf8(big_body).unwrap();
                    assert!(big_text.contains("chunk-0") && big_text.contains("chunk-5"));

                    done.notify_one();
                })
            }
        }),
    );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, ws_app).await.unwrap();
    });

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let cfg = TunnelClientConfig {
        url: format!("ws://{ws_addr}/v1/connect"),
        token: "ttn_live_test".to_owned(),
        replica_id: "rep-test".to_owned(),
        tunnel_version: env!("CARGO_PKG_VERSION").to_owned(),
        guardrails,
    };

    let tunnel_task = tokio::spawn(async move {
        run_tunnel_loop(cfg, executor, shutdown_rx).await.unwrap();
    });

    tokio::time::timeout(Duration::from_secs(5), test_done.notified())
        .await
        .expect("tunnel tests completed");
    let _ = shutdown_tx.send(true);
    tokio::time::timeout(Duration::from_secs(5), tunnel_task)
        .await
        .expect("tunnel shut down cleanly")
        .unwrap();
}

#[tokio::test]
async fn tunnel_handles_server_drain_make_before_break_and_cancel() {
    super::init_rustls_provider();
    let (http_origin, _) = spawn_http_stub().await;

    let guardrails = Arc::new(TunnelGuardrails {
        allow_loopback: true,
        ..Default::default()
    });
    let executor = Arc::new(TunnelExecutor::new(Arc::clone(&guardrails)).unwrap());

    #[derive(Clone)]
    struct DrainState {
        conns: Arc<AtomicUsize>,
        origin: String,
        second_connected: Arc<Notify>,
        cancel_sent: Arc<Notify>,
    }

    let state = DrainState {
        conns: Arc::new(AtomicUsize::new(0)),
        origin: http_origin,
        second_connected: Arc::new(Notify::new()),
        cancel_sent: Arc::new(Notify::new()),
    };
    let state_ref = state.clone();

    let ws_app = Router::new()
        .route(
            "/v1/connect",
            get(
                |State(st): State<DrainState>, ws: WebSocketUpgrade| async move {
                    ws.on_upgrade(move |mut socket: WebSocket| async move {
                        let idx = st.conns.fetch_add(1, Ordering::AcqRel);
                        let _ = socket.recv().await;
                        socket
                            .send(AxumWsMessage::Binary(
                                encode_frame(&TunnelFrame::Welcome {
                                    conn_id: format!("c-{idx}"),
                                    heartbeat_secs: 15,
                                    max_chunk_bytes: MAX_CHUNK_BYTES,
                                    latest_version: env!("CARGO_PKG_VERSION").to_owned(),
                                    min_protocol_version: PROTOCOL_VERSION,
                                })
                                .unwrap(),
                            ))
                            .await
                            .unwrap();

                        if idx == 0 {
                            // Start a slow stream, trigger ServerDrain while it's running, then cancel it.
                            dispatch_and_end_body(
                                &mut socket,
                                DispatchHead {
                                    req_id: "req-slow".to_owned(),
                                    source_id: "slow".to_owned(),
                                    handler: "http".to_owned(),
                                    origin: st.origin.clone(),
                                    config: serde_json::json!({}),
                                    secrets_or_refs: None,
                                    timeout_ms: 10_000,
                                    max_rows: None,
                                    max_body_bytes: 1024 * 1024,
                                    read_only: true,
                                    method: Some("GET".to_owned()),
                                    path: Some("/slow-stream".to_owned()),
                                    headers: Vec::new(),
                                    query_id: None,
                                },
                            )
                            .await;

                            // Wait until first chunk arrives on slow stream.
                            loop {
                                if let Some(Ok(AxumWsMessage::Binary(b))) = socket.recv().await
                                    && matches!(decode_frame(&b), Ok(TunnelFrame::BodyChunk { .. }))
                                {
                                    break;
                                }
                            }

                            // Send ServerDrain -> tunnel should open conn #1 before closing conn #0.
                            socket
                                .send(AxumWsMessage::Binary(
                                    encode_frame(&TunnelFrame::ServerDrain {
                                        deadline_ms: 3_000,
                                        reconnect_jitter_ms: 10,
                                    })
                                    .unwrap(),
                                ))
                                .await
                                .unwrap();

                            // Wait for second connection to prove make-before-break while conn #0 is still alive!
                            tokio::time::timeout(
                                Duration::from_secs(3),
                                st.second_connected.notified(),
                            )
                            .await
                            .expect("second connection opened before first closed");

                            // Cancel the active slow stream so conn #0 finishes draining quickly.
                            socket
                                .send(AxumWsMessage::Binary(
                                    encode_frame(&TunnelFrame::Cancel {
                                        req_id: "req-slow".to_owned(),
                                        query_id: None,
                                    })
                                    .unwrap(),
                                ))
                                .await
                                .unwrap();
                            st.cancel_sent.notify_one();
                            while let Some(Ok(_)) = socket.recv().await {}
                        } else {
                            st.second_connected.notify_one();
                            while let Some(Ok(_)) = socket.recv().await {}
                        }
                    })
                },
            ),
        )
        .with_state(state_ref);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, ws_app).await.unwrap();
    });

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let cfg = TunnelClientConfig {
        url: format!("ws://{ws_addr}/v1/connect"),
        token: "ttn_live_drain".to_owned(),
        replica_id: "rep-drain".to_owned(),
        tunnel_version: env!("CARGO_PKG_VERSION").to_owned(),
        guardrails,
    };

    let tunnel_task = tokio::spawn(async move {
        run_tunnel_loop(cfg, executor, shutdown_rx).await.unwrap();
    });

    // Wait until make-before-break + Cancel have both completed before shutting down.
    tokio::time::timeout(Duration::from_secs(5), state.cancel_sent.notified())
        .await
        .expect("make-before-break opened second connection and sent cancel");
    assert!(state.conns.load(Ordering::Acquire) >= 2);

    let _ = shutdown_tx.send(true);
    tokio::time::timeout(Duration::from_secs(5), tunnel_task)
        .await
        .expect("tunnel shut down cleanly")
        .unwrap();
}

#[tokio::test]
async fn tunnel_exits_fatally_on_401_without_retrying() {
    super::init_rustls_provider();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&hits);
    let ws_app = Router::new().route(
        "/v1/connect",
        get(move || {
            let h = Arc::clone(&hits_clone);
            async move {
                h.fetch_add(1, Ordering::Relaxed);
                (
                    StatusCode::UNAUTHORIZED,
                    [("x-tacive-error", "tunnel_revoked")],
                    "Tunnel has been revoked.",
                )
                    .into_response()
            }
        }),
    );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, ws_app).await.unwrap();
    });

    let guardrails = Arc::new(TunnelGuardrails::default());
    let executor = Arc::new(TunnelExecutor::new(Arc::clone(&guardrails)).unwrap());
    let (_shutdown_tx, shutdown_rx) = watch::channel(false);
    let cfg = TunnelClientConfig {
        url: format!("ws://{ws_addr}/v1/connect"),
        token: "ttn_live_revoked".to_owned(),
        replica_id: "rep-401".to_owned(),
        tunnel_version: env!("CARGO_PKG_VERSION").to_owned(),
        guardrails,
    };

    let err = tokio::time::timeout(
        Duration::from_secs(3),
        run_tunnel_loop(cfg, executor, shutdown_rx),
    )
    .await
    .expect("tunnel exited promptly on fatal 401")
    .expect_err("expected fatal error on 401");
    let msg = err.to_string();
    assert!(msg.contains("tunnel_revoked"), "unexpected error: {msg}");
    assert!(
        msg.contains("Tunnel has been revoked."),
        "unexpected error: {msg}"
    );
    assert_eq!(hits.load(Ordering::Acquire), 1);
}

#[tokio::test]
async fn tunnel_exits_fatally_on_ws_close_4001_without_reconnecting() {
    super::init_rustls_provider();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&hits);
    let ws_app = Router::new().route(
        "/v1/connect",
        get(move |ws: WebSocketUpgrade| {
            let h = Arc::clone(&hits_clone);
            async move {
                h.fetch_add(1, Ordering::Relaxed);
                ws.on_upgrade(|mut socket: WebSocket| async move {
                    let _hello = socket.recv().await;
                    socket
                        .send(AxumWsMessage::Binary(
                            encode_frame(&TunnelFrame::Welcome {
                                conn_id: "c-revoke".to_owned(),
                                heartbeat_secs: 15,
                                max_chunk_bytes: MAX_CHUNK_BYTES,
                                latest_version: env!("CARGO_PKG_VERSION").to_owned(),
                                min_protocol_version: PROTOCOL_VERSION,
                            })
                            .unwrap(),
                        ))
                        .await
                        .unwrap();
                    let _ = socket
                        .send(AxumWsMessage::Close(Some(axum::extract::ws::CloseFrame {
                            code: 4001,
                            reason: "tunnel credential revoked".into(),
                        })))
                        .await;
                })
            }
        }),
    );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, ws_app).await.unwrap();
    });

    let guardrails = Arc::new(TunnelGuardrails::default());
    let executor = Arc::new(TunnelExecutor::new(Arc::clone(&guardrails)).unwrap());
    let (_shutdown_tx, shutdown_rx) = watch::channel(false);
    let cfg = TunnelClientConfig {
        url: format!("ws://{ws_addr}/v1/connect"),
        token: "ttn_live_revoked".to_owned(),
        replica_id: "rep-4001".to_owned(),
        tunnel_version: env!("CARGO_PKG_VERSION").to_owned(),
        guardrails,
    };

    let err = tokio::time::timeout(
        Duration::from_secs(3),
        run_tunnel_loop(cfg, executor, shutdown_rx),
    )
    .await
    .expect("tunnel exited promptly on close 4001")
    .expect_err("expected fatal error on close 4001");
    assert!(
        err.to_string().contains("tunnel credential revoked"),
        "unexpected error: {err}"
    );
    assert_eq!(hits.load(Ordering::Acquire), 1);
}

#[tokio::test]
async fn tunnel_honors_429_and_503_billing_paused_retry_after_without_spamming() {
    super::init_rustls_provider();
    for (status, code, body) in [
        (
            StatusCode::TOO_MANY_REQUESTS,
            "replica_limit_reached",
            "Connected private tunnel replica limit reached for your plan.",
        ),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "billing_paused",
            "Organization billing is currently paused.",
        ),
    ] {
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&hits);
        let ws_app = Router::new().route(
            "/v1/connect",
            get(move || {
                let h = Arc::clone(&hits_clone);
                async move {
                    h.fetch_add(1, Ordering::Relaxed);
                    (
                        status,
                        [("retry-after", "60"), ("x-tacive-error", code)],
                        body,
                    )
                        .into_response()
                }
            }),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ws_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, ws_app).await.unwrap();
        });

        let guardrails = Arc::new(TunnelGuardrails::default());
        let executor = Arc::new(TunnelExecutor::new(Arc::clone(&guardrails)).unwrap());
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let cfg = TunnelClientConfig {
            url: format!("ws://{ws_addr}/v1/connect"),
            token: "ttn_live_valid".to_owned(),
            replica_id: "rep-defer".to_owned(),
            tunnel_version: env!("CARGO_PKG_VERSION").to_owned(),
            guardrails,
        };

        let tunnel_task =
            tokio::spawn(async move { run_tunnel_loop(cfg, executor, shutdown_rx).await.unwrap() });

        tokio::time::timeout(Duration::from_secs(3), async {
            while hits.load(Ordering::Acquire) == 0 {
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .expect("handshake attempted");

        tokio::time::sleep(Duration::from_millis(250)).await;
        assert_eq!(hits.load(Ordering::Acquire), 1);

        let _ = shutdown_tx.send(true);
        tokio::time::timeout(Duration::from_secs(3), tunnel_task)
            .await
            .expect("tunnel exited promptly during throttled backoff")
            .unwrap();
    }
}

#[tokio::test]
async fn tunnel_handles_3mb_request_body_and_returns_413_when_body_exceeds_limit() {
    super::init_rustls_provider();
    let (http_origin, _) = spawn_http_stub().await;
    let parsed_http = reqwest::Url::parse(&http_origin).unwrap();
    let allow_target = format!(
        "{}:{}",
        parsed_http.host_str().unwrap(),
        parsed_http.port().unwrap()
    );

    let guardrails = Arc::new(TunnelGuardrails {
        allow_hosts: vec![HostPattern::parse(&allow_target).unwrap()],
        read_only: false,
        ..Default::default()
    });
    let executor = Arc::new(TunnelExecutor::new(Arc::clone(&guardrails)).unwrap());
    let test_done = Arc::new(Notify::new());
    let done_signal = Arc::clone(&test_done);
    let origin_for_ws = http_origin.clone();

    let ws_app = Router::new().route(
        "/v1/connect",
        get(move |ws: WebSocketUpgrade| {
            let origin = origin_for_ws.clone();
            let done = Arc::clone(&done_signal);
            async move {
                ws.on_upgrade(move |mut socket: WebSocket| async move {
                    let _hello = socket.recv().await.unwrap().unwrap();
                    socket
                        .send(AxumWsMessage::Binary(
                            encode_frame(&TunnelFrame::Welcome {
                                conn_id: "c-big-req".to_owned(),
                                heartbeat_secs: 15,
                                max_chunk_bytes: MAX_CHUNK_BYTES,
                                latest_version: env!("CARGO_PKG_VERSION").to_owned(),
                                min_protocol_version: PROTOCOL_VERSION,
                            })
                            .unwrap(),
                        ))
                        .await
                        .unwrap();

                    // 1. Dispatch 3 MiB POST body (> previous 2 MiB buffer ceiling).
                    let payload_3mb = Bytes::from(vec![b'x'; 3 * 1024 * 1024]);
                    dispatch_chunked_body(
                        &mut socket,
                        DispatchHead {
                            req_id: "req-3mb".to_owned(),
                            source_id: "api".to_owned(),
                            handler: "http".to_owned(),
                            origin: origin.clone(),
                            config: serde_json::json!({}),
                            secrets_or_refs: None,
                            timeout_ms: 10_000,
                            max_rows: None,
                            max_body_bytes: 4 * 1024 * 1024,
                            read_only: false,
                            method: Some("POST".to_owned()),
                            path: Some("/echo-len".to_owned()),
                            headers: Vec::new(),
                            query_id: None,
                        },
                        payload_3mb,
                    )
                    .await;
                    let frames_3mb = collect_until_end_sending_acks(&mut socket, "req-3mb").await;
                    let mut out_3mb = Vec::new();
                    for f in frames_3mb {
                        if let TunnelFrame::BodyChunk { payload, .. } = f {
                            out_3mb.extend_from_slice(&payload);
                        } else if let TunnelFrame::TunnelError { code, message, .. } = f {
                            panic!("unexpected TunnelError for 3 MiB body: {code}: {message}");
                        }
                    }
                    assert_eq!(out_3mb, b"3145728");

                    // 2. Dispatch 200 KiB body with max_body_bytes=128 KiB -> immediate 413 payload_too_large.
                    let payload_200k = Bytes::from(vec![b'y'; 200 * 1024]);
                    dispatch_chunked_body(
                        &mut socket,
                        DispatchHead {
                            req_id: "req-too-big".to_owned(),
                            source_id: "api".to_owned(),
                            handler: "http".to_owned(),
                            origin,
                            config: serde_json::json!({}),
                            secrets_or_refs: None,
                            timeout_ms: 10_000,
                            max_rows: None,
                            max_body_bytes: 128 * 1024,
                            read_only: false,
                            method: Some("POST".to_owned()),
                            path: Some("/echo-len".to_owned()),
                            headers: Vec::new(),
                            query_id: None,
                        },
                        payload_200k,
                    )
                    .await;
                    let frames_413 = collect_until_end(&mut socket, "req-too-big").await;
                    assert!(frames_413.iter().any(|f| matches!(
                        f,
                        TunnelFrame::TunnelError {
                            status: 413,
                            code,
                            ..
                        } if code == "payload_too_large"
                    )));

                    done.notify_one();
                })
            }
        }),
    );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, ws_app).await.unwrap();
    });

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let cfg = TunnelClientConfig {
        url: format!("ws://{ws_addr}/v1/connect"),
        token: "ttn_live_big_body".to_owned(),
        replica_id: "rep-big-body".to_owned(),
        tunnel_version: env!("CARGO_PKG_VERSION").to_owned(),
        guardrails,
    };

    let tunnel_task =
        tokio::spawn(async move { run_tunnel_loop(cfg, executor, shutdown_rx).await.unwrap() });
    tokio::time::timeout(Duration::from_secs(10), test_done.notified())
        .await
        .expect("large body tests completed");
    let _ = shutdown_tx.send(true);
    tunnel_task.await.unwrap();
}

async fn dispatch_chunked_body(socket: &mut WebSocket, head: DispatchHead, body: Bytes) {
    let req_id = head.req_id.clone();
    socket
        .send(AxumWsMessage::Binary(
            encode_frame(&TunnelFrame::DispatchHead(Box::new(head))).unwrap(),
        ))
        .await
        .unwrap();
    let mut seq = 0u32;
    let mut offset = 0usize;
    while offset < body.len() {
        let end = (offset + MAX_CHUNK_BYTES).min(body.len());
        let end_stream = end >= body.len();
        socket
            .send(AxumWsMessage::Binary(
                encode_frame(&TunnelFrame::BodyChunk {
                    req_id: req_id.clone(),
                    seq,
                    end_stream,
                    payload: body.slice(offset..end),
                })
                .unwrap(),
            ))
            .await
            .unwrap();
        offset = end;
        seq = seq.saturating_add(1);
    }
}

async fn dispatch_with_body(socket: &mut WebSocket, head: DispatchHead, body: Bytes) {
    let req_id = head.req_id.clone();
    socket
        .send(AxumWsMessage::Binary(
            encode_frame(&TunnelFrame::DispatchHead(Box::new(head))).unwrap(),
        ))
        .await
        .unwrap();
    socket
        .send(AxumWsMessage::Binary(
            encode_frame(&TunnelFrame::BodyChunk {
                req_id,
                seq: 0,
                end_stream: true,
                payload: body,
            })
            .unwrap(),
        ))
        .await
        .unwrap();
}

async fn collect_until_end_sending_acks(
    socket: &mut WebSocket,
    target_req_id: &str,
) -> Vec<TunnelFrame> {
    let mut out = Vec::new();
    while let Some(Ok(msg)) = socket.recv().await {
        if let AxumWsMessage::Binary(b) = msg {
            let frame = decode_frame(&b).unwrap();
            if let TunnelFrame::BodyChunk {
                req_id,
                seq,
                end_stream: false,
                ..
            } = &frame
                && req_id == target_req_id
            {
                socket
                    .send(AxumWsMessage::Binary(
                        encode_frame(&TunnelFrame::ChunkAck {
                            req_id: req_id.clone(),
                            acked_seq: *seq,
                        })
                        .unwrap(),
                    ))
                    .await
                    .unwrap();
            }
            let done = match &frame {
                TunnelFrame::BodyChunk {
                    req_id,
                    end_stream: true,
                    ..
                } if req_id == target_req_id => true,
                TunnelFrame::TunnelError { req_id, .. } if req_id == target_req_id => true,
                _ => false,
            };
            out.push(frame);
            if done {
                break;
            }
        }
    }
    out
}

async fn dispatch_and_end_body(socket: &mut WebSocket, head: DispatchHead) {
    dispatch_with_body(socket, head, Bytes::new()).await;
}

async fn collect_until_end(socket: &mut WebSocket, target_req_id: &str) -> Vec<TunnelFrame> {
    let mut out = Vec::new();
    while let Some(Ok(msg)) = socket.recv().await {
        if let AxumWsMessage::Binary(b) = msg {
            let frame = decode_frame(&b).unwrap();
            let done = match &frame {
                TunnelFrame::BodyChunk {
                    req_id,
                    end_stream: true,
                    ..
                } if req_id == target_req_id => true,
                TunnelFrame::TunnelError { req_id, .. } if req_id == target_req_id => true,
                _ => false,
            };
            out.push(frame);
            if done {
                break;
            }
        }
    }
    out
}

#[test]
fn build_guardrails_requires_allow_hosts_for_cloud_identity() {
    let args = super::TunnelArgs {
        token: Some("ttn_live_test".to_owned()),
        url: None,
        replica_id: None,
        allow_hosts: Vec::new(),
        allow_cidrs: Vec::new(),
        allow_loopback: false,
        read_only: false,
        allow_cloud_secrets: false,
        allow_cloud_identity: true,
        ca_cert_file: None,
        capabilities: vec!["http".to_owned()],
        max_in_flight: None,
    };
    let err = super::build_guardrails(&args).unwrap_err();
    assert!(err.to_string().contains("allow-hosts"));

    let ok_args = super::TunnelArgs {
        allow_hosts: vec!["s3.us-east-1.amazonaws.com".to_owned()],
        ..args
    };
    let g = super::build_guardrails(&ok_args).unwrap();
    assert!(g.allow_cloud_identity);
    assert!(!g.allow_cloud_secrets);
}

#[tokio::test]
async fn tunnel_enforces_opt_in_and_resolves_cloud_secrets_and_cloud_identity() {
    super::init_rustls_provider();

    let mock_app = Router::new()
        .route(
            "/echo",
            get(|headers: axum::http::HeaderMap| async move {
                axum::Json(serde_json::json!({
                    "auth": headers.get("authorization").and_then(|v| v.to_str().ok()),
                    "amzDate": headers.get("x-amz-date").and_then(|v| v.to_str().ok()),
                }))
            }),
        )
        .route(
            "/aws-sm",
            axum::routing::post(|| async {
                axum::Json(serde_json::json!({
                    "SecretString": r#"{"token":"from-vpc-aws-sm"}"#
                }))
            }),
        )
        .route(
            "/computeMetadata/v1/instance/service-accounts/default/token",
            get(|| async {
                axum::Json(serde_json::json!({
                    "access_token": "ya29.tunnel-gcp-wi",
                    "expires_in": 3600
                }))
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, mock_app).await;
    });
    let origin = format!("http://{addr}");
    let allow_target = format!("127.0.0.1:{}", addr.port());

    let cloud_envs = std::collections::HashMap::from([
        ("AWS_ACCESS_KEY_ID".to_owned(), "AKIATUNNEL123".to_owned()),
        (
            "AWS_SECRET_ACCESS_KEY".to_owned(),
            "tunnel-secret-key".to_owned(),
        ),
        ("AWS_REGION".to_owned(), "us-east-1".to_owned()),
        (
            "AWS_SECRETSMANAGER_ENDPOINT_URL".to_owned(),
            format!("{origin}/aws-sm"),
        ),
        ("GCE_METADATA_HOST".to_owned(), addr.to_string()),
    ]);

    // 1. Default-off guardrails refuse both cloud secrets and cloud identity signing with 403
    let restricted_exec = Arc::new(
        TunnelExecutor::new(Arc::new(TunnelGuardrails {
            allow_hosts: vec![HostPattern::parse(&allow_target).unwrap()],
            allow_loopback: true,
            ..Default::default()
        }))
        .unwrap()
        .with_env_overrides(cloud_envs.clone()),
    );

    let err_secret = run_single_dispatch(
        &restricted_exec,
        DispatchHead {
            req_id: "req-sm-blocked".to_owned(),
            source_id: "src-1".to_owned(),
            handler: "http".to_owned(),
            origin: origin.clone(),
            config: serde_json::json!({}),
            secrets_or_refs: Some(serde_json::json!({
                "token": "aws-secretsmanager:prod/api#token"
            })),
            timeout_ms: 5_000,
            max_rows: None,
            max_body_bytes: 65_536,
            read_only: true,
            method: Some("GET".to_owned()),
            path: Some("/echo".to_owned()),
            headers: Vec::new(),
            query_id: None,
        },
    )
    .await;
    assert!(matches!(
        err_secret.last(),
        Some(super::executor::StreamItem::Error { status: 403, .. })
    ));

    let err_iam = run_single_dispatch(
        &restricted_exec,
        DispatchHead {
            req_id: "req-iam-blocked".to_owned(),
            source_id: "src-2".to_owned(),
            handler: "http".to_owned(),
            origin: origin.clone(),
            config: serde_json::json!({
                "auth_type": "aws_iam",
                "region": "us-east-1",
                "service": "s3"
            }),
            secrets_or_refs: None,
            timeout_ms: 5_000,
            max_rows: None,
            max_body_bytes: 65_536,
            read_only: true,
            method: Some("GET".to_owned()),
            path: Some("/echo".to_owned()),
            headers: Vec::new(),
            query_id: None,
        },
    )
    .await;
    assert!(matches!(
        err_iam.last(),
        Some(super::executor::StreamItem::Error { status: 403, .. })
    ));

    // 2. Opted-in guardrails resolve AWS Secrets Manager, AWS IAM SigV4, and GCP access tokens
    let enabled_exec = Arc::new(
        TunnelExecutor::new(Arc::new(TunnelGuardrails {
            allow_hosts: vec![HostPattern::parse(&allow_target).unwrap()],
            allow_loopback: true,
            allow_cloud_secrets: true,
            allow_cloud_identity: true,
            ..Default::default()
        }))
        .unwrap()
        .with_env_overrides(cloud_envs),
    );

    let ok_sm = run_single_dispatch_json(
        &enabled_exec,
        DispatchHead {
            req_id: "req-sm-ok".to_owned(),
            source_id: "src-1".to_owned(),
            handler: "http".to_owned(),
            origin: origin.clone(),
            config: serde_json::json!({}),
            secrets_or_refs: Some(serde_json::json!({
                "token": "aws-secretsmanager:prod/api#token"
            })),
            timeout_ms: 5_000,
            max_rows: None,
            max_body_bytes: 65_536,
            read_only: true,
            method: Some("GET".to_owned()),
            path: Some("/echo".to_owned()),
            headers: Vec::new(),
            query_id: None,
        },
    )
    .await;
    assert_eq!(ok_sm["auth"], "Bearer from-vpc-aws-sm");

    let ok_aws = run_single_dispatch_json(
        &enabled_exec,
        DispatchHead {
            req_id: "req-aws-ok".to_owned(),
            source_id: "src-2".to_owned(),
            handler: "http".to_owned(),
            origin: origin.clone(),
            config: serde_json::json!({
                "auth_type": "aws_iam",
                "region": "us-east-1",
                "service": "s3"
            }),
            secrets_or_refs: None,
            timeout_ms: 5_000,
            max_rows: None,
            max_body_bytes: 65_536,
            read_only: true,
            method: Some("GET".to_owned()),
            path: Some("/echo".to_owned()),
            headers: Vec::new(),
            query_id: None,
        },
    )
    .await;
    assert!(
        ok_aws["auth"]
            .as_str()
            .unwrap_or("")
            .starts_with("AWS4-HMAC-SHA256 Credential=AKIATUNNEL123/")
    );

    let ok_gcp = run_single_dispatch_json(
        &enabled_exec,
        DispatchHead {
            req_id: "req-gcp-ok".to_owned(),
            source_id: "src-3".to_owned(),
            handler: "http".to_owned(),
            origin,
            config: serde_json::json!({
                "auth_type": "gcp_access_token",
                "scopes": ["https://www.googleapis.com/auth/cloud-platform"]
            }),
            secrets_or_refs: None,
            timeout_ms: 5_000,
            max_rows: None,
            max_body_bytes: 65_536,
            read_only: true,
            method: Some("GET".to_owned()),
            path: Some("/echo".to_owned()),
            headers: Vec::new(),
            query_id: None,
        },
    )
    .await;
    assert_eq!(ok_gcp["auth"], "Bearer ya29.tunnel-gcp-wi");
}

async fn run_single_dispatch(
    exec: &Arc<TunnelExecutor>,
    head: DispatchHead,
) -> Vec<super::executor::StreamItem> {
    let cancel_rx = exec.register_active(&head);
    let (body_tx, body_rx) = tokio::sync::mpsc::channel(4);
    drop(body_tx);
    let (out_tx, mut out_rx) = tokio::sync::mpsc::channel(16);
    exec.execute(head, body_rx, out_tx, cancel_rx).await;
    let mut items = Vec::new();
    while let Some(item) = out_rx.recv().await {
        items.push(item);
    }
    items
}

async fn run_single_dispatch_json(
    exec: &Arc<TunnelExecutor>,
    head: DispatchHead,
) -> serde_json::Value {
    let items = run_single_dispatch(exec, head).await;
    let mut buf = Vec::new();
    for item in items {
        match item {
            super::executor::StreamItem::Chunk(c) => buf.extend_from_slice(&c),
            super::executor::StreamItem::Error {
                status,
                code,
                message,
                ..
            } => panic!("unexpected tunnel error {status} ({code}): {message}"),
            _ => {}
        }
    }
    serde_json::from_slice(&buf).expect("valid JSON response")
}
