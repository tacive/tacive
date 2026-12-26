//! Pluggable outbound HTTP transport used by [`HttpHandler`](crate::HttpHandler) and
//! [`McpHandler`](crate::McpHandler), enabling `tacive-cloud` to delegate upstream HTTP/MCP
//! calls through a BYO Private Tunnel while preserving all gateway policies and signing.

use std::collections::BTreeMap;
use std::pin::Pin;

use async_trait::async_trait;
use bytes::Bytes;
use futures_util::{Stream, TryStreamExt};
use http::{HeaderMap, Method, StatusCode};
use tacive_sdk::HandlerError;
use tokio::time::Instant;

pub type OutboundByteStream = Pin<Box<dyn Stream<Item = Result<Bytes, std::io::Error>> + Send>>;

pub enum OutboundRequestBody {
    Empty,
    Bytes(Bytes),
    Stream(OutboundByteStream),
}

pub struct OutboundHttpRequest {
    pub method: Method,
    pub url: String,
    pub headers: HeaderMap,
    pub body: OutboundRequestBody,
    pub deadline: Instant,
    pub timeout_err_code: &'static str,
    pub timeout_err_msg: String,
    pub unreachable_err_prefix: String,
    pub max_body_bytes: Option<usize>,
}

pub struct OutboundHttpResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: OutboundByteStream,
    pub log_attrs: BTreeMap<String, serde_json::Value>,
}

#[async_trait]
pub trait OutboundHttpTransport: Send + Sync + 'static {
    async fn send(&self, req: OutboundHttpRequest) -> Result<OutboundHttpResponse, HandlerError>;
}

/// Default direct HTTP transport backed by a hardened `reqwest::Client`.
#[derive(Clone)]
pub struct ReqwestOutboundTransport {
    client: reqwest::Client,
}

impl ReqwestOutboundTransport {
    pub fn new(client: reqwest::Client) -> Self {
        Self { client }
    }
}

#[async_trait]
impl OutboundHttpTransport for ReqwestOutboundTransport {
    async fn send(&self, req: OutboundHttpRequest) -> Result<OutboundHttpResponse, HandlerError> {
        let body = match req.body {
            OutboundRequestBody::Empty => reqwest::Body::default(),
            OutboundRequestBody::Bytes(bytes) => reqwest::Body::from(bytes),
            OutboundRequestBody::Stream(stream) => reqwest::Body::wrap_stream(stream),
        };

        let pending = self
            .client
            .request(req.method, &req.url)
            .headers(req.headers)
            .body(body)
            .send();

        let sent = tokio::time::timeout_at(req.deadline, pending)
            .await
            .map_err(|_| {
                HandlerError::new(
                    StatusCode::GATEWAY_TIMEOUT,
                    req.timeout_err_code,
                    req.timeout_err_msg,
                )
            })?
            .map_err(|e| {
                let sanitized = e.without_url();
                HandlerError::new(
                    StatusCode::BAD_GATEWAY,
                    "upstream_unreachable",
                    format!("{}{sanitized}", req.unreachable_err_prefix),
                )
            })?;

        let status = sent.status();
        let headers = sent.headers().clone();
        let body: OutboundByteStream = Box::pin(sent.bytes_stream().map_err(std::io::Error::other));

        Ok(OutboundHttpResponse {
            status,
            headers,
            body,
            log_attrs: BTreeMap::new(),
        })
    }
}

/// Buffer an [`OutboundByteStream`] with a hard byte ceiling and absolute deadline.
pub async fn read_stream_bytes_limited(
    mut stream: OutboundByteStream,
    max_bytes: usize,
    deadline: Instant,
) -> Result<Vec<u8>, HandlerError> {
    let mut out = Vec::new();

    while let Some(chunk_res) = tokio::time::timeout_at(deadline, stream.try_next())
        .await
        .map_err(|_| {
            HandlerError::new(
                StatusCode::GATEWAY_TIMEOUT,
                "request_timeout",
                "upstream response timed out before completion",
            )
        })?
        .map_err(|e| {
            HandlerError::new(
                StatusCode::BAD_GATEWAY,
                "bad_upstream_response",
                format!("failed reading upstream response: {e}"),
            )
        })?
    {
        if out.len().saturating_add(chunk_res.len()) > max_bytes {
            return Err(HandlerError::new(
                StatusCode::BAD_GATEWAY,
                "upstream_payload_too_large",
                format!("upstream response exceeded {max_bytes} byte limit"),
            ));
        }
        out.extend_from_slice(&chunk_res);
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use axum::body::{Body, to_bytes};
    use http::{HeaderMap, HeaderValue, Method, StatusCode};
    #[cfg(feature = "mcp")]
    use tacive_sdk::PolicyStatement;
    use tacive_sdk::{
        CallerIdentity, Handler, HttpHooks, OriginRoute, OutboundHttp, RequestCtx,
        ResponseFeedback, SourcePolicy,
    };

    use super::*;
    use crate::auth_providers::AuthProviderRegistry;
    use crate::cache::MemoryResponseCache;
    use crate::capacity::MemoryCapacityCoordinator;
    use crate::config::{SourceConfig, build_source_entry};
    use crate::connectors::ConnectorRegistry;
    use crate::handlers::HttpHandler;
    #[cfg(feature = "mcp")]
    use crate::handlers::{McpHandler, McpPinMode, McpSourceConfig};
    use crate::registry::SourceEntry;
    use crate::sidecars::SidecarRegistry;
    use crate::vault::{MemoryVaultStore, SecretSealer, Vault};

    async fn make_test_entry(id: &str, cfg: &SourceConfig) -> Arc<SourceEntry> {
        let client = reqwest::Client::new();
        let vault = Arc::new(Vault::new(
            SecretSealer::ephemeral().unwrap(),
            Arc::new(MemoryVaultStore::default()),
            client.clone(),
        ));
        let entry = build_source_entry(
            id,
            cfg,
            &ConnectorRegistry::with_official(),
            &AuthProviderRegistry::with_official(),
            &SidecarRegistry::new(),
            &client,
            &vault,
            Arc::new(MemoryResponseCache::default()),
            Arc::new(MemoryCapacityCoordinator::new()),
            None,
        )
        .await
        .unwrap();
        Arc::new(entry)
    }

    type SeenCalls = Arc<Mutex<Vec<(String, String, Option<String>)>>>;

    #[derive(Clone)]
    struct MockTransport {
        seen: SeenCalls,
        response_body: Bytes,
        response_headers: HeaderMap,
    }

    #[async_trait]
    impl OutboundHttpTransport for MockTransport {
        async fn send(
            &self,
            req: OutboundHttpRequest,
        ) -> Result<OutboundHttpResponse, HandlerError> {
            let auth = req
                .headers
                .get(http::header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            self.seen
                .lock()
                .unwrap()
                .push((req.method.to_string(), req.url, auth));

            let chunk = self.response_body.clone();
            let stream: OutboundByteStream = Box::pin(futures_util::stream::once(async move {
                Ok::<_, std::io::Error>(chunk)
            }));
            Ok(OutboundHttpResponse {
                status: StatusCode::OK,
                headers: self.response_headers.clone(),
                body: stream,
                log_attrs: BTreeMap::from([
                    ("tunnelId".to_owned(), serde_json::json!(7)),
                    ("replicaId".to_owned(), serde_json::json!("rep-a")),
                ]),
            })
        }
    }

    struct InjectHeaderHook;

    #[async_trait]
    impl HttpHooks for InjectHeaderHook {
        async fn before_send(
            &self,
            _ctx: &RequestCtx,
            req: &mut OutboundHttp,
        ) -> Result<(), HandlerError> {
            req.headers.insert(
                http::header::AUTHORIZATION,
                HeaderValue::from_static("Bearer signed-by-cloud"),
            );
            Ok(())
        }

        fn classify_response(
            &self,
            status: StatusCode,
            headers: &HeaderMap,
            _body: Option<&[u8]>,
        ) -> ResponseFeedback {
            ResponseFeedback::standard(status, headers)
        }
    }

    #[tokio::test]
    async fn http_handler_delegates_through_custom_transport_with_hooks_and_policy() {
        let mut cfg = SourceConfig {
            handler: Some("http".to_owned()),
            origin: Some("http://10.0.4.12:11434".to_owned()),
            allow_anonymous: true,
            policy: Some(SourcePolicy {
                allow: vec!["POST /api/chat".to_owned()],
                ..Default::default()
            }),
            ..Default::default()
        };
        cfg.limits.max_concurrent = 4;
        let entry = make_test_entry("ollama", &cfg).await;

        let seen = Arc::new(Mutex::new(Vec::new()));
        let mut res_hdrs = HeaderMap::new();
        res_hdrs.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/x-ndjson"),
        );
        let transport = Arc::new(MockTransport {
            seen: Arc::clone(&seen),
            response_body: Bytes::from_static(b"{\"done\":true}\n"),
            response_headers: res_hdrs,
        });

        let handler = HttpHandler::new(
            reqwest::Client::new(),
            vec![OriginRoute {
                origin: "http://10.0.4.12:11434".to_owned(),
                path_prefix: None,
            }],
            0,
            Some(Arc::new(InjectHeaderHook)),
        )
        .unwrap()
        .with_transport(transport);

        let log_attrs = Arc::new(Mutex::new(serde_json::Map::new()));
        let runtime = entry.runtime_for_request(CallerIdentity::default(), Arc::clone(&log_attrs));
        let ctx = RequestCtx::new(
            "ollama".to_owned(),
            CallerIdentity::default(),
            Arc::clone(&entry.config),
            runtime,
        );

        let req = http::Request::builder()
            .method(Method::POST)
            .uri("/api/chat")
            .body(Body::from(r#"{"model":"qwen"}"#))
            .unwrap();
        let resp = handler.handle(ctx, req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = to_bytes(resp.into_body(), 4096).await.unwrap();
        assert_eq!(bytes.as_ref(), b"{\"done\":true}\n");

        {
            let recorded = seen.lock().unwrap();
            assert_eq!(recorded.len(), 1);
            assert_eq!(recorded[0].0, "POST");
            assert_eq!(recorded[0].1, "http://10.0.4.12:11434/api/chat");
            assert_eq!(recorded[0].2.as_deref(), Some("Bearer signed-by-cloud"));
        }

        {
            let attrs = log_attrs.lock().unwrap();
            assert_eq!(attrs.get("tunnelId"), Some(&serde_json::json!(7)));
            assert_eq!(attrs.get("replicaId"), Some(&serde_json::json!("rep-a")));
        }

        // Policy still denies disallowed routes before touching transport.
        let runtime2 = entry.runtime_for_request(CallerIdentity::default(), Arc::clone(&log_attrs));
        let ctx2 = RequestCtx::new(
            "ollama".to_owned(),
            CallerIdentity::default(),
            Arc::clone(&entry.config),
            runtime2,
        );
        let denied_req = http::Request::builder()
            .method(Method::DELETE)
            .uri("/api/delete")
            .body(Body::empty())
            .unwrap();
        let err = handler.handle(ctx2, denied_req).await.unwrap_err();
        assert_eq!(err.status, StatusCode::FORBIDDEN);
        assert_eq!(seen.lock().unwrap().len(), 1);
    }

    #[cfg(feature = "mcp")]
    #[tokio::test]
    async fn mcp_handler_delegates_through_custom_transport_with_filtering() {
        let mut cfg = SourceConfig {
            handler: Some("mcp".to_owned()),
            origin: Some("http://internal-mcp.local/mcp".to_owned()),
            allow_anonymous: true,
            policy: Some(SourcePolicy {
                statements: vec![
                    PolicyStatement {
                        id: Some("allow_list_tools".to_owned()),
                        description: None,
                        effect: tacive_sdk::PolicyEffect::Allow,
                        actions: vec!["mcp:tools/list".to_owned()],
                        resources: vec!["*".to_owned()],
                        when: BTreeMap::new(),
                    },
                    PolicyStatement {
                        id: Some("allow_read_tool".to_owned()),
                        description: None,
                        effect: tacive_sdk::PolicyEffect::Allow,
                        actions: vec!["mcp:tools/call".to_owned()],
                        resources: vec!["tool:read_orders".to_owned()],
                        when: BTreeMap::new(),
                    },
                ],
                ..Default::default()
            }),
            settings: serde_json::json!({"url": "http://internal-mcp.local/mcp"}),
            ..Default::default()
        };
        cfg.limits.max_concurrent = 4;
        let entry = make_test_entry("internal-mcp", &cfg).await;

        let rpc_resp = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "tools": [
                    { "name": "read_orders", "inputSchema": { "type": "object" } },
                    { "name": "drop_db", "inputSchema": { "type": "object" } }
                ]
            }
        });
        let seen = Arc::new(Mutex::new(Vec::new()));
        let mut res_hdrs = HeaderMap::new();
        res_hdrs.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        let transport = Arc::new(MockTransport {
            seen: Arc::clone(&seen),
            response_body: Bytes::from(serde_json::to_vec(&rpc_resp).unwrap()),
            response_headers: res_hdrs,
        });

        let vault = Arc::new(Vault::new(
            SecretSealer::ephemeral().unwrap(),
            Arc::new(MemoryVaultStore::default()),
            reqwest::Client::new(),
        ));
        let handler = McpHandler::new(
            "internal-mcp".to_owned(),
            McpSourceConfig {
                url: "http://internal-mcp.local/mcp".to_owned(),
                read_only: false,
                pin_mode: McpPinMode::Tofu,
                pinned_tools: BTreeMap::new(),
                allowed_tools: None,
                allowed_events: None,
                allow_event_webhooks: true,
                tool_list_cache_ttl_secs: 60,
                auth_header: None,
                auth_prefix: None,
                request_timeout_ms: 5_000,
                max_body_bytes: 1024 * 1024,
                protocol_version: None,
            },
            reqwest::Client::new(),
            vault,
        )
        .unwrap()
        .with_transport(transport);

        let log_attrs = Arc::new(Mutex::new(serde_json::Map::new()));
        let runtime = entry.runtime_for_request(CallerIdentity::default(), Arc::clone(&log_attrs));
        let ctx = RequestCtx::new(
            "internal-mcp".to_owned(),
            CallerIdentity::default(),
            Arc::clone(&entry.config),
            runtime,
        );

        let req = http::Request::builder()
            .method(Method::POST)
            .uri("/")
            .body(Body::from(
                r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}"#,
            ))
            .unwrap();
        let resp = handler.handle(ctx, req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body_bytes = to_bytes(resp.into_body(), 16 * 1024).await.unwrap();
        let body_json: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
        let tools = body_json["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0]["name"], "read_orders");
    }
}
