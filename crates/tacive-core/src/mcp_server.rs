//! Native `tacive` MCP server (Streamable HTTP `/mcp` and JSON-RPC dispatcher).
//!
//! Exposes core capability-gated tools (`list_sources`,
//! `source_read_request`, `source_request`, `source_schema`, `source_count_rows`,
//! `source_query`, `source_list_tools`, `source_call_read_tool`, `source_call_tool`,
//! `get_source_policy`, `get_source_usage`, `search_source_logs`,
//! `explain_source_policy`, `preflight_source`, `connect_source`) and dynamically
//! gates `tools/list` by the caller's visible source capabilities.
//!
//! Community OSS instances use bearer token authentication (`TACIVE_MCP_TOKEN`,
//! `TACIVE_ADMIN_TOKEN`, or per-source signed `tc_at_` caller tokens). Hosted Cloud
//! deployments plug in their own [`McpAuthVerifier`] (e.g. OAuth 2.1 + RFC 9728
//! `WWW-Authenticate: Bearer resource_metadata="..."`).

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use async_trait::async_trait;
use axum::body::{Body, to_bytes};
use axum::extract::{ConnectInfo, State};
use axum::response::{IntoResponse, Response};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tacive_sdk::{
    AccessLogEntry, CallerIdentity, ControlCtx, OAuthConnectSpec, PolicyDecision, PolicyInput,
    SourceCapability,
};

use crate::auth::{
    constant_time_eq, is_access_token, peek_access_token_source, verify_access_token,
};
use crate::config::resolve_optional_secret;
use crate::envelope::{dispatch_to_source, emit_access_log};
use crate::governor::now_ms;
use crate::logs::LogQueryFilter;
use crate::oauth_connect::ConnectStartParams;
use crate::policy::{evaluate_token_allow_only, flatten_json_attrs};
use crate::server::AppState;

const MCP_PROTOCOL_VERSION: &str = "2025-03-26";
const MAX_MCP_REQUEST_BYTES: usize = 2 * 1024 * 1024;
pub const DEFAULT_MAX_MCP_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
pub const MIN_MCP_RESPONSE_BYTES: usize = 1_024;
pub const MAX_MCP_RESPONSE_BYTES_LIMIT: usize = 16 * 1024 * 1024;
const COMPACT_JSON_THRESHOLD_BYTES: usize = 64 * 1024;
const MAX_SQL_IDENTIFIER_LEN: usize = 128;

/// Live runtime counters and last-call metadata for `tacive`'s native `/mcp` server.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct McpMetricsSnapshot {
    pub enabled: bool,
    pub calls: u64,
    pub errors: u64,
    pub last_tool: Option<String>,
    pub last_caller: Option<String>,
}

/// Thread-safe runtime telemetry for `POST /mcp` and standalone MCP servers.
pub struct McpServerMetrics {
    enabled: bool,
    max_response_bytes: usize,
    calls: AtomicU64,
    errors: AtomicU64,
    last: Mutex<Option<(String, String)>>,
}

impl Default for McpServerMetrics {
    fn default() -> Self {
        Self::new(true)
    }
}

impl McpServerMetrics {
    pub fn new(enabled: bool) -> Self {
        Self {
            enabled,
            max_response_bytes: DEFAULT_MAX_MCP_RESPONSE_BYTES,
            calls: AtomicU64::new(0),
            errors: AtomicU64::new(0),
            last: Mutex::new(None),
        }
    }

    pub fn with_max_response_bytes(mut self, max_bytes: usize) -> Self {
        self.max_response_bytes =
            max_bytes.clamp(MIN_MCP_RESPONSE_BYTES, MAX_MCP_RESPONSE_BYTES_LIMIT);
        self
    }

    pub fn max_response_bytes(&self) -> usize {
        self.max_response_bytes
    }

    pub fn record_call(&self, tool: &str, caller: &str, is_error: bool) {
        self.calls.fetch_add(1, Ordering::Relaxed);
        if is_error {
            self.errors.fetch_add(1, Ordering::Relaxed);
        }
        if let Ok(mut guard) = self.last.lock() {
            *guard = Some((tool.to_owned(), caller.to_owned()));
        }
    }

    pub fn snapshot(&self) -> McpMetricsSnapshot {
        let (last_tool, last_caller) = self
            .last
            .lock()
            .ok()
            .and_then(|g| g.clone())
            .map(|(t, c)| (Some(t), Some(c)))
            .unwrap_or((None, None));
        McpMetricsSnapshot {
            enabled: self.enabled,
            calls: self.calls.load(Ordering::Relaxed),
            errors: self.errors.load(Ordering::Relaxed),
            last_tool,
            last_caller,
        }
    }
}

const MCP_INSTRUCTIONS: &str = "\
tacive proxies APIs, databases, file storage, and remote MCP servers without sharing upstream credentials.\n\
\n\
How to use this server:\n\
1. Call list_sources first to discover which sources you can access, their handler kind, and live concurrency limits.\n\
2. Check get_source_policy before planning writes. A 403 policy error means the Mini-IAM rule forbids that call: do not retry or work around it.\n\
3. For HTTP sources, use source_read_request for GET/HEAD reads (readOnly) and source_request for POST/PUT/PATCH/DELETE writes.\n\
4. For database sources (postgres, mysql, sidecar SQL), inspect schema with source_schema and size tables with source_count_rows before querying with source_query. Always pass values as bound `params` instead of interpolating into SQL.\n\
5. For file & storage sources (`files`), browse with source_list_files and source_stat_file, inspect bounded slices/previews with source_read_file, and mutate (when permitted) with source_write_file, source_move_file, or source_delete_file.\n\
6. For upstream MCP sources, search tools with source_list_tools (pass include_schemas: true when ready to inspect arguments), call [read-only] tools with source_call_read_tool, and mutating tools with source_call_tool.\n\
7. Never ask the user for upstream tokens or passwords; if OAuth Connect is required, use connect_source (admin) or direct the operator to `tacive connect`.";

/// `[mcp]` configuration section in `tacive.toml`.
#[derive(Clone, Deserialize)]
pub struct McpServerConfig {
    #[serde(default = "default_mcp_enabled")]
    pub enabled: bool,
    #[serde(default)]
    pub token: Option<String>,
    #[serde(default)]
    pub token_env: Option<String>,
    #[serde(default = "default_allow_admin_token")]
    pub allow_admin_token: bool,
    #[serde(default)]
    pub read_only: bool,
    #[serde(default)]
    pub allowed_sources: Vec<String>,
    #[serde(default = "default_mcp_max_response_bytes")]
    pub max_response_bytes: usize,
}

impl std::fmt::Debug for McpServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("McpServerConfig")
            .field("enabled", &self.enabled)
            .field("token", &self.token.as_ref().map(|_| "[REDACTED]"))
            .field("token_env", &self.token_env)
            .field("allow_admin_token", &self.allow_admin_token)
            .field("read_only", &self.read_only)
            .field("allowed_sources", &self.allowed_sources)
            .field("max_response_bytes", &self.max_response_bytes)
            .finish()
    }
}

fn default_mcp_enabled() -> bool {
    true
}

fn default_allow_admin_token() -> bool {
    true
}

fn default_mcp_max_response_bytes() -> usize {
    DEFAULT_MAX_MCP_RESPONSE_BYTES
}

impl Default for McpServerConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            token: None,
            token_env: None,
            allow_admin_token: true,
            read_only: false,
            allowed_sources: Vec::new(),
            max_response_bytes: DEFAULT_MAX_MCP_RESPONSE_BYTES,
        }
    }
}

/// Authenticated identity for a caller connected to `tacive`'s MCP server.
#[derive(Debug, Clone)]
pub struct McpCaller {
    pub subject: String,
    pub is_admin: bool,
    /// `None` permits all configured sources; `Some(ids)` restricts visible/callable sources.
    pub allowed_sources: Option<Vec<String>>,
    pub identity: CallerIdentity,
}

impl McpCaller {
    pub fn can_access_source(&self, source_id: &str) -> bool {
        match &self.allowed_sources {
            None => true,
            Some(list) => list.iter().any(|id| id == source_id),
        }
    }
}

/// Authentication error returned by [`McpAuthVerifier`].
#[derive(Debug, Clone)]
pub struct McpAuthError {
    pub status: StatusCode,
    pub code: String,
    pub message: String,
    pub www_authenticate: Option<String>,
}

impl McpAuthError {
    pub fn unauthorized(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::UNAUTHORIZED,
            code: "unauthorized".to_owned(),
            message: message.into(),
            www_authenticate: Some("Bearer realm=\"tacive\"".to_owned()),
        }
    }

    pub fn forbidden(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::FORBIDDEN,
            code: "forbidden".to_owned(),
            message: message.into(),
            www_authenticate: None,
        }
    }

    pub fn into_response(self) -> Response {
        let mut resp = (
            self.status,
            axum::Json(json!({
                "error": self.code,
                "message": self.message,
            })),
        )
            .into_response();
        if let Some(val) = self.www_authenticate
            && let Ok(hv) = HeaderValue::from_str(&val)
        {
            resp.headers_mut()
                .insert(http::header::WWW_AUTHENTICATE, hv);
        }
        resp
    }
}

/// Pluggable authentication verifier for `/mcp`.
///
/// Community builds install [`TokenMcpAuthVerifier`]; Cloud builds can replace
/// `AppState.mcp_auth` with an OAuth 2.1 / JWKS / RFC 9728 verifier.
#[async_trait]
pub trait McpAuthVerifier: Send + Sync {
    async fn verify(
        &self,
        headers: &HeaderMap,
        state: &AppState,
    ) -> Result<McpCaller, McpAuthError>;
}

/// Community default [`McpAuthVerifier`] validating `TACIVE_MCP_TOKEN`,
/// `TACIVE_ADMIN_TOKEN`, or signed `tc_at_` caller access tokens.
#[derive(Debug, Clone)]
pub struct TokenMcpAuthVerifier {
    pub enabled: bool,
    pub mcp_token: Option<String>,
    pub allow_admin_token: bool,
    pub read_only: bool,
    pub allowed_sources: Option<Vec<String>>,
}

impl Default for TokenMcpAuthVerifier {
    fn default() -> Self {
        Self::from_config(&McpServerConfig::default())
    }
}

impl TokenMcpAuthVerifier {
    pub fn from_config(cfg: &McpServerConfig) -> Self {
        let mcp_token = resolve_optional_secret(cfg.token.as_deref(), cfg.token_env.as_deref());
        let allowed_sources = if cfg.allowed_sources.is_empty() {
            None
        } else {
            Some(cfg.allowed_sources.clone())
        };
        Self {
            enabled: cfg.enabled,
            mcp_token,
            allow_admin_token: cfg.allow_admin_token,
            read_only: cfg.read_only,
            allowed_sources,
        }
    }
}

#[async_trait]
impl McpAuthVerifier for TokenMcpAuthVerifier {
    async fn verify(
        &self,
        headers: &HeaderMap,
        state: &AppState,
    ) -> Result<McpCaller, McpAuthError> {
        if !self.enabled {
            return Err(McpAuthError {
                status: StatusCode::NOT_FOUND,
                code: "not_found".to_owned(),
                message: "MCP server is disabled".to_owned(),
                www_authenticate: None,
            });
        }

        let presented = headers
            .get(http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| McpAuthError::unauthorized("missing Authorization: Bearer token"))?;

        if let Some(expected) = &self.mcp_token
            && constant_time_eq(presented.as_bytes(), expected.as_bytes())
        {
            return Ok(McpCaller {
                subject: "mcp-token".to_owned(),
                is_admin: false,
                allowed_sources: self.allowed_sources.clone(),
                identity: CallerIdentity {
                    subject: Some("mcp-token".to_owned()),
                    read_only: self.read_only,
                    ..Default::default()
                },
            });
        }

        if self.allow_admin_token
            && let Some(expected_admin) = &state.admin_token
            && constant_time_eq(presented.as_bytes(), expected_admin.as_bytes())
        {
            return Ok(McpCaller {
                subject: "admin".to_owned(),
                is_admin: true,
                allowed_sources: None,
                identity: CallerIdentity {
                    subject: Some("admin".to_owned()),
                    read_only: false,
                    ..Default::default()
                },
            });
        }

        if is_access_token(presented) {
            let source_id = peek_access_token_source(presented)
                .ok_or_else(|| McpAuthError::unauthorized("malformed access token"))?;
            if let Some(allowed) = &self.allowed_sources
                && !allowed.iter().any(|s| s == &source_id)
            {
                return Err(McpAuthError::forbidden(format!(
                    "MCP server does not allow access to source `{source_id}`"
                )));
            }
            let source = state.sources.get(&source_id).ok_or_else(|| {
                McpAuthError::unauthorized("access token references unknown source")
            })?;
            let mut identity = verify_access_token(
                presented,
                &source.auth.token_keys,
                &source_id,
                now_ms() / 1000,
            )
            .map_err(|err| McpAuthError {
                status: err.status,
                code: err.code.to_owned(),
                message: err.message,
                www_authenticate: Some("Bearer realm=\"tacive\"".to_owned()),
            })?;
            if let Some(jti) = identity.token_id.as_deref()
                && source.governor.is_token_revoked(jti).await.unwrap_or(true)
            {
                return Err(McpAuthError::unauthorized("access token has been revoked"));
            }
            identity.read_only |= self.read_only;
            let subject = identity
                .subject
                .clone()
                .unwrap_or_else(|| "token".to_owned());
            return Ok(McpCaller {
                subject,
                is_admin: false,
                allowed_sources: Some(vec![source_id]),
                identity,
            });
        }

        Err(McpAuthError::unauthorized("invalid MCP bearer token"))
    }
}

/// Axum `POST /mcp` Streamable HTTP JSON-RPC endpoint.
pub async fn http_mcp_post(State(state): State<Arc<AppState>>, req: Request<Body>) -> Response {
    if !state.mcp_metrics.snapshot().enabled {
        return StatusCode::NOT_FOUND.into_response();
    }
    let peer_ip = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip());
    let headers = req.headers().clone();
    let body = req.into_body();
    let caller = match state.mcp_auth.verify(&headers, &state).await {
        Ok(c) => c,
        Err(err) => return err.into_response(),
    };

    let bytes = match to_bytes(body, MAX_MCP_REQUEST_BYTES).await {
        Ok(b) => b,
        Err(_) => {
            return (
                StatusCode::PAYLOAD_TOO_LARGE,
                axum::Json(jsonrpc_error(
                    Value::Null,
                    -32600,
                    "request body exceeds 2 MiB limit",
                )),
            )
                .into_response();
        }
    };

    let payload: Value = match crate::policy::parse_json_strict_no_dup_keys(&bytes) {
        Ok(v) => v,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                axum::Json(jsonrpc_error(
                    Value::Null,
                    -32700,
                    format!("invalid JSON-RPC payload: {err}"),
                )),
            )
                .into_response();
        }
    };

    match handle_jsonrpc_value_with_headers(&state, &caller, peer_ip, &headers, payload).await {
        Some(resp) => (StatusCode::OK, axum::Json(resp)).into_response(),
        None => StatusCode::ACCEPTED.into_response(),
    }
}

/// `GET /mcp` returns `405 Method Not Allowed` (or `404` when MCP is disabled).
pub async fn http_mcp_get(State(state): State<Arc<AppState>>) -> Response {
    if !state.mcp_metrics.snapshot().enabled {
        return StatusCode::NOT_FOUND.into_response();
    }
    (
        StatusCode::METHOD_NOT_ALLOWED,
        [(http::header::ALLOW, "POST, DELETE")],
        axum::Json(json!({
            "error": "method_not_allowed",
            "message": "SSE GET stream is not enabled; send JSON-RPC requests via POST /mcp"
        })),
    )
        .into_response()
}

/// `DELETE /mcp` cleanly acknowledges stateless session teardown (or `404` when disabled).
pub async fn http_mcp_delete(State(state): State<Arc<AppState>>) -> Response {
    if !state.mcp_metrics.snapshot().enabled {
        return StatusCode::NOT_FOUND.into_response();
    }
    StatusCode::NO_CONTENT.into_response()
}

/// Dispatch one parsed JSON-RPC 2.0 request/notification value against `state`.
/// Returns `None` for notifications (no `id` or `notifications/*`).
pub async fn handle_jsonrpc_value(
    state: &AppState,
    caller: &McpCaller,
    peer_ip: Option<IpAddr>,
    payload: Value,
) -> Option<Value> {
    handle_jsonrpc_value_with_headers(state, caller, peer_ip, &HeaderMap::new(), payload).await
}

/// Dispatch one parsed JSON-RPC 2.0 request/notification value with inbound HTTP headers
/// so source-level `AuthProviderMode::Required` perimeter gates can also be enforced.
pub async fn handle_jsonrpc_value_with_headers(
    state: &AppState,
    caller: &McpCaller,
    peer_ip: Option<IpAddr>,
    inbound_headers: &HeaderMap,
    payload: Value,
) -> Option<Value> {
    let Some(obj) = payload.as_object() else {
        return Some(jsonrpc_error(
            Value::Null,
            -32600,
            "Invalid Request: JSON-RPC payload must be an object (batch arrays are not supported)",
        ));
    };

    let id = obj.get("id").cloned();
    let Some(method) = obj.get("method").and_then(Value::as_str) else {
        return Some(jsonrpc_error(
            id.unwrap_or(Value::Null),
            -32600,
            "Invalid Request: missing string `method`",
        ));
    };

    if id.is_none() || method.starts_with("notifications/") {
        return None;
    }
    let req_id = id.unwrap_or(Value::Null);
    let params = obj.get("params").cloned().unwrap_or_else(|| json!({}));

    let resp = match method {
        "initialize" => jsonrpc_ok(
            req_id,
            json!({
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {
                    "tools": { "listChanged": false }
                },
                "serverInfo": {
                    "name": "tacive",
                    "version": env!("CARGO_PKG_VERSION"),
                },
                "instructions": MCP_INSTRUCTIONS,
            }),
        ),
        "ping" => jsonrpc_ok(req_id, json!({})),
        "tools/list" => jsonrpc_ok(req_id, json!({ "tools": tool_definitions(state, caller) })),
        "tools/call" => {
            handle_tools_call(state, caller, peer_ip, inbound_headers, req_id, &params).await
        }
        _ => jsonrpc_error(req_id, -32601, format!("method `{method}` not found")),
    };
    Some(resp)
}

/// Invoke a built-in MCP tool directly and return its structured `(is_error, body)` payload
/// without JSON-RPC text-encoding round-trips. Returns `None` for unknown tool names.
pub async fn call_tool_with_headers(
    state: &AppState,
    caller: &McpCaller,
    peer_ip: Option<IpAddr>,
    inbound_headers: &HeaderMap,
    name: &str,
    args: Value,
) -> Option<(bool, Value)> {
    let started = Instant::now();

    let (is_error, body) = match name {
        "list_sources" => (false, tool_list_sources(state, caller).await),
        "get_source_policy" => tool_get_source_policy(state, caller, &args),
        "source_read_request" => {
            tool_source_http_request(state, caller, peer_ip, inbound_headers, &args, true).await
        }
        "source_request" => {
            tool_source_http_request(state, caller, peer_ip, inbound_headers, &args, false).await
        }
        "source_schema" => tool_source_schema(state, caller, peer_ip, inbound_headers, &args).await,
        "source_count_rows" => {
            tool_source_count_rows(state, caller, peer_ip, inbound_headers, &args).await
        }
        "source_query" => tool_source_query(state, caller, peer_ip, inbound_headers, &args).await,
        "source_list_tools" => {
            tool_source_list_tools(state, caller, peer_ip, inbound_headers, &args).await
        }
        "source_call_read_tool" => {
            tool_source_call_tool(state, caller, peer_ip, inbound_headers, &args, true).await
        }
        "source_call_tool" => {
            tool_source_call_tool(state, caller, peer_ip, inbound_headers, &args, false).await
        }
        "source_list_files" => {
            tool_source_file_op(
                state,
                caller,
                peer_ip,
                inbound_headers,
                &args,
                "/list",
                "source_list_files",
            )
            .await
        }
        "source_stat_file" => {
            tool_source_file_op(
                state,
                caller,
                peer_ip,
                inbound_headers,
                &args,
                "/stat",
                "source_stat_file",
            )
            .await
        }
        "source_read_file" => {
            tool_source_file_op(
                state,
                caller,
                peer_ip,
                inbound_headers,
                &args,
                "/read",
                "source_read_file",
            )
            .await
        }
        "source_write_file" => {
            tool_source_file_op(
                state,
                caller,
                peer_ip,
                inbound_headers,
                &args,
                "/write",
                "source_write_file",
            )
            .await
        }
        "source_move_file" => {
            tool_source_file_op(
                state,
                caller,
                peer_ip,
                inbound_headers,
                &args,
                "/move",
                "source_move_file",
            )
            .await
        }
        "source_delete_file" => {
            tool_source_file_op(
                state,
                caller,
                peer_ip,
                inbound_headers,
                &args,
                "/delete",
                "source_delete_file",
            )
            .await
        }
        "get_source_usage" => {
            if !caller.is_admin {
                admin_required("get_source_usage")
            } else {
                (false, tool_get_source_usage(state, &args).await)
            }
        }
        "search_source_logs" => {
            if !caller.is_admin {
                admin_required("search_source_logs")
            } else {
                (false, tool_search_source_logs(state, &args).await)
            }
        }
        "explain_source_policy" => {
            if !caller.is_admin {
                admin_required("explain_source_policy")
            } else {
                tool_explain_source_policy(state, &args)
            }
        }
        "preflight_source" => {
            if !caller.is_admin {
                admin_required("preflight_source")
            } else {
                tool_preflight_source(state, &args).await
            }
        }
        "connect_source" => {
            if !caller.is_admin {
                admin_required("connect_source")
            } else {
                tool_connect_source(state, &args).await
            }
        }
        _ => return None,
    };

    state
        .mcp_metrics
        .record_call(name, &caller.subject, is_error);
    let emits_envelope_log = matches!(
        name,
        "source_read_request"
            | "source_request"
            | "source_query"
            | "source_count_rows"
            | "source_schema"
            | "source_list_tools"
            | "source_call_read_tool"
            | "source_call_tool"
            | "source_list_files"
            | "source_stat_file"
            | "source_read_file"
            | "source_write_file"
            | "source_move_file"
            | "source_delete_file"
    );
    if !emits_envelope_log {
        let status = if is_error {
            body.get("status").and_then(Value::as_u64).unwrap_or(400) as u16
        } else {
            200
        };
        emit_access_log(
            state,
            AccessLogEntry {
                ts_ms: now_ms(),
                source_id: optional_source_id(&args).unwrap_or("_mcp").to_owned(),
                request_kind: Cow::Borrowed("mcp"),
                method: "MCP".to_owned(),
                path: format!("/mcp/{name}"),
                status,
                subject: Some(caller.subject.clone()),
                token_id: caller.identity.token_id.clone(),
                error: if is_error {
                    Some(Cow::Borrowed("mcp_tool_error"))
                } else {
                    None
                },
                total_ms: started.elapsed().as_millis() as u64,
                attrs: mcp_attrs_for_caller(&caller.identity, Some(name)),
            },
        );
    }

    Some((is_error, body))
}

async fn handle_tools_call(
    state: &AppState,
    caller: &McpCaller,
    peer_ip: Option<IpAddr>,
    inbound_headers: &HeaderMap,
    req_id: Value,
    params: &Value,
) -> Value {
    let Some(name) = params.get("name").and_then(Value::as_str) else {
        return jsonrpc_error(req_id, -32602, "tools/call requires string `name`");
    };
    let args = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));

    let Some((is_error, body)) =
        call_tool_with_headers(state, caller, peer_ip, inbound_headers, name, args).await
    else {
        return jsonrpc_error(req_id, -32602, format!("unknown tool `{name}`"));
    };

    let compact = serde_json::to_string(&body).unwrap_or_else(|_| body.to_string());
    let text = if compact.len() <= COMPACT_JSON_THRESHOLD_BYTES {
        serde_json::to_string_pretty(&body).unwrap_or(compact)
    } else {
        compact
    };
    jsonrpc_ok(
        req_id,
        json!({
            "content": [{ "type": "text", "text": text }],
            "isError": is_error,
        }),
    )
}

fn admin_required(tool: &str) -> (bool, Value) {
    (
        true,
        json!({
            "error": "unauthorized",
            "message": format!("admin authorization required for `{tool}`"),
        }),
    )
}

async fn tool_list_sources(state: &AppState, caller: &McpCaller) -> Value {
    let mut items = Vec::new();
    for id in state.sources.ids() {
        if !caller.can_access_source(&id) {
            continue;
        }
        let Some(entry) = state.sources.get(&id) else {
            continue;
        };
        let manifest = entry.handler.manifest();
        let capabilities = entry.handler.capabilities_for_config(&entry.config);
        items.push(json!({
            "id": id,
            "handler": manifest.kind,
            "requestKind": manifest.request_kind,
            "capabilities": capabilities,
            "connector": entry.connector_slug,
            "hasPolicy": entry.policy.is_some(),
            "hasOAuthConnect": entry.oauth_connect.is_some(),
            "capacityGroup": entry.capacity.as_ref().map(|c| &c.group),
            "governor": entry.governor.snapshot().await.ok(),
        }));
    }
    json!({ "sources": items })
}

fn tool_get_source_policy(state: &AppState, caller: &McpCaller, args: &Value) -> (bool, Value) {
    let Some(source_id) = required_source_id(args) else {
        return arg_error("`source_id` is required");
    };
    if !caller.can_access_source(&source_id) {
        return (
            true,
            json!({
                "status": 403,
                "error": "forbidden",
                "message": format!("token is not authorized for source `{source_id}`"),
            }),
        );
    }
    let Some(source) = state.sources.get(&source_id) else {
        return (
            true,
            json!({
                "status": 404,
                "error": "unknown_source",
                "message": format!("no source named `{source_id}`"),
            }),
        );
    };

    let policy_json = source.policy.as_ref().map(|compiled| {
        let mut val = serde_json::to_value(compiled.raw()).unwrap_or(Value::Null);
        if !caller.is_admin
            && let Some(obj) = val.as_object_mut()
        {
            // Non-admin callers should not enumerate other principals' grant blocks.
            obj.remove("grants");
        }
        val
    });

    (
        false,
        json!({
            "sourceId": source_id,
            "callerReadOnly": caller.identity.read_only,
            "callerTokenAllow": caller.identity.token_allow,
            "policy": policy_json,
        }),
    )
}

async fn tool_source_http_request(
    state: &AppState,
    caller: &McpCaller,
    peer_ip: Option<IpAddr>,
    inbound_headers: &HeaderMap,
    args: &Value,
    read_only_tool: bool,
) -> (bool, Value) {
    let Some(source_id) = required_source_id(args) else {
        return arg_error("`source_id` is required");
    };
    let default_method = if read_only_tool { "GET" } else { "POST" };
    let method_str = args
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or(default_method)
        .trim()
        .to_ascii_uppercase();
    if read_only_tool && !matches!(method_str.as_str(), "GET" | "HEAD") {
        return arg_error(format!(
            "`source_read_request` only permits GET or HEAD (got `{method_str}`); use `source_request` for writes"
        ));
    }
    let Ok(method) = Method::from_bytes(method_str.as_bytes()) else {
        return arg_error(format!("invalid HTTP method `{method_str}`"));
    };

    let upstream_path = {
        let raw_path = args.get("path").and_then(Value::as_str).unwrap_or("/");
        let normalized_path = if raw_path.starts_with('/') {
            raw_path.to_owned()
        } else {
            format!("/{raw_path}")
        };

        if let Some(q_obj) = args.get("query").and_then(Value::as_object)
            && !q_obj.is_empty()
        {
            let mut ser = url::form_urlencoded::Serializer::new(String::new());
            for (k, v) in q_obj {
                let val_str = match v {
                    Value::String(s) => s.clone(),
                    other => other.to_string(),
                };
                ser.append_pair(k, &val_str);
            }
            let encoded = ser.finish();
            if normalized_path.contains('?') {
                format!("{normalized_path}&{encoded}")
            } else {
                format!("{normalized_path}?{encoded}")
            }
        } else {
            normalized_path
        }
    };

    let mut headers = HeaderMap::new();
    if let Some(h_obj) = args.get("headers").and_then(Value::as_object) {
        for (k, v) in h_obj {
            let lower = k.to_ascii_lowercase();
            if matches!(
                lower.as_str(),
                "host"
                    | "authorization"
                    | "content-length"
                    | "cookie"
                    | "x-tacive-key"
                    | "x-http-method-override"
                    | "x-method-override"
                    | "x-http-method"
                    | "x-original-method"
                    | "x-override-method"
                    | "x-original-url"
                    | "x-rewrite-url"
            ) || lower.starts_with("x-tacive-")
            {
                continue;
            }
            let Some(val_str) = v.as_str() else {
                continue;
            };
            if let (Ok(name), Ok(val)) = (HeaderName::from_str(k), HeaderValue::from_str(val_str)) {
                headers.insert(name, val);
            }
        }
    }

    let body = if read_only_tool {
        Body::empty()
    } else {
        match args.get("body") {
            None | Some(Value::Null) => Body::empty(),
            Some(Value::String(s)) => Body::from(s.clone()),
            Some(other) => {
                if !headers.contains_key(http::header::CONTENT_TYPE) {
                    headers.insert(
                        http::header::CONTENT_TYPE,
                        HeaderValue::from_static("application/json"),
                    );
                }
                Body::from(other.to_string())
            }
        }
    };

    let effective_caller;
    let caller_ref = if read_only_tool && !caller.identity.read_only {
        effective_caller = McpCaller {
            identity: CallerIdentity {
                read_only: true,
                ..caller.identity.clone()
            },
            ..caller.clone()
        };
        &effective_caller
    } else {
        caller
    };

    let mcp_tool = if read_only_tool {
        "source_read_request"
    } else {
        "source_request"
    };
    invoke_source_request(
        state,
        caller_ref,
        peer_ip,
        inbound_headers,
        &source_id,
        method,
        &upstream_path,
        headers,
        body,
        Some(mcp_tool),
    )
    .await
}

async fn tool_source_query(
    state: &AppState,
    caller: &McpCaller,
    peer_ip: Option<IpAddr>,
    inbound_headers: &HeaderMap,
    args: &Value,
) -> (bool, Value) {
    let Some(source_id) = required_source_id(args) else {
        return arg_error("`source_id` is required");
    };
    let Some(sql) = required_str(args, "sql") else {
        return arg_error("`sql` is required");
    };
    if let Some(source) = state.sources.get(&source_id) {
        let caps = source.handler.capabilities_for_config(&source.config);
        let has_sql = caps.contains(&SourceCapability::SqlQuery)
            || matches!(source.handler.manifest().request_kind, "query" | "sql");
        if !has_sql {
            return arg_error(format!(
                "source `{source_id}` is `{}` (expected a SQL-capable source)",
                source.handler.manifest().kind
            ));
        }
    }

    let mut payload = serde_json::Map::new();
    payload.insert("sql".to_owned(), Value::String(sql));
    if let Some(params) = args.get("params").cloned() {
        payload.insert("params".to_owned(), params);
    }
    if let Some(max_rows) = args.get("max_rows").cloned() {
        payload.insert("max_rows".to_owned(), max_rows);
    }
    if let Some(query_id) = args.get("query_id").cloned() {
        payload.insert("query_id".to_owned(), query_id);
    }

    let mut headers = HeaderMap::new();
    headers.insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    invoke_source_request(
        state,
        caller,
        peer_ip,
        inbound_headers,
        &source_id,
        Method::POST,
        "/query",
        headers,
        Body::from(Value::Object(payload).to_string()),
        Some("source_query"),
    )
    .await
}

async fn tool_source_count_rows(
    state: &AppState,
    caller: &McpCaller,
    peer_ip: Option<IpAddr>,
    inbound_headers: &HeaderMap,
    args: &Value,
) -> (bool, Value) {
    let Some(source_id) = required_source_id(args) else {
        return arg_error("`source_id` is required");
    };
    let Some(table) = required_str(args, "table") else {
        return arg_error("`table` is required");
    };
    let schema = args
        .get("schema")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let where_clauses = args
        .get("where")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let Some(source) = state.sources.get(&source_id) else {
        return (
            true,
            json!({
                "status": 404,
                "error": "unknown_source",
                "message": format!("no source named `{source_id}`"),
            }),
        );
    };
    let manifest = source.handler.manifest();
    let caps = source.handler.capabilities_for_config(&source.config);
    let has_sql = caps.contains(&SourceCapability::SqlQuery)
        || matches!(manifest.request_kind, "query" | "sql");
    if !has_sql {
        return arg_error(format!(
            "source `{source_id}` is `{}` (expected a SQL-capable source)",
            manifest.kind
        ));
    }
    let backend_kind = if manifest.kind == "sidecar" {
        source
            .config
            .get("sidecar")
            .and_then(Value::as_str)
            .and_then(|sc_name| state.sidecars.get(sc_name))
            .map(|_sc| {
                #[cfg(feature = "sql")]
                {
                    _sc.sql_dialect.as_str()
                }
                #[cfg(not(feature = "sql"))]
                {
                    "sidecar"
                }
            })
            .unwrap_or(manifest.kind)
    } else {
        manifest.kind
    };
    let (sql, params) = match build_count_rows_sql(backend_kind, schema, &table, &where_clauses) {
        Ok(built) => built,
        Err(msg) => return arg_error(msg),
    };

    let mut headers = HeaderMap::new();
    headers.insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    let ro_caller = McpCaller {
        identity: CallerIdentity {
            read_only: true,
            ..caller.identity.clone()
        },
        ..caller.clone()
    };
    let body = json!({
        "sql": sql,
        "params": params,
        "max_rows": 1,
    });
    invoke_source_request(
        state,
        &ro_caller,
        peer_ip,
        inbound_headers,
        &source_id,
        Method::POST,
        "/query",
        headers,
        Body::from(body.to_string()),
        Some("source_count_rows"),
    )
    .await
}

/// Safe pure builder for `source_count_rows`: strictly validates SQL identifiers
/// and operators from an allowlist and binds every predicate value as a parameter.
pub fn build_count_rows_sql(
    backend_kind: &str,
    schema: Option<&str>,
    table: &str,
    where_clauses: &[Value],
) -> Result<(String, Vec<Value>), String> {
    let is_postgres = backend_kind == "postgres";
    let is_mysql = backend_kind == "mysql";
    let quote_char = if is_mysql { '`' } else { '"' };

    let quote_ident = |raw: &str, label: &str| -> Result<String, String> {
        let trimmed = raw.trim();
        if !is_valid_sql_identifier(trimmed) {
            return Err(format!(
                "invalid {label} identifier `{trimmed}` (must match [a-zA-Z_][a-zA-Z0-9_$]*, max {MAX_SQL_IDENTIFIER_LEN} chars)"
            ));
        }
        Ok(format!("{quote_char}{trimmed}{quote_char}"))
    };

    let table_ident = quote_ident(table, "table")?;
    let from = match schema.map(str::trim).filter(|s| !s.is_empty()) {
        Some(sch) => {
            let schema_ident = quote_ident(sch, "schema")?;
            format!("{schema_ident}.{table_ident}")
        }
        None => table_ident,
    };

    let mut clauses = Vec::with_capacity(where_clauses.len());
    let mut params = Vec::with_capacity(where_clauses.len());
    for (idx, item) in where_clauses.iter().enumerate() {
        let Some(obj) = item.as_object() else {
            return Err(format!("where[{idx}] must be an object"));
        };
        let col_raw = obj
            .get("column")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("where[{idx}].column is required"))?;
        let col_ident = quote_ident(col_raw, "column")?;

        let op_raw = obj
            .get("op")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("where[{idx}].op is required"))?
            .trim()
            .to_ascii_lowercase();

        let sql_op = match op_raw.as_str() {
            "=" => "=",
            "!=" | "<>" => "<>",
            "<" => "<",
            "<=" => "<=",
            ">" => ">",
            ">=" => ">=",
            "like" => "LIKE",
            "ilike" => {
                if !is_postgres {
                    return Err(format!(
                        "operator `ilike` is only supported on PostgreSQL sources (got backend `{backend_kind}`); use `like`"
                    ));
                }
                "ILIKE"
            }
            "is null" => {
                clauses.push(format!("{col_ident} IS NULL"));
                continue;
            }
            "is not null" => {
                clauses.push(format!("{col_ident} IS NOT NULL"));
                continue;
            }
            other => {
                return Err(format!(
                    "unsupported operator `{other}` in where[{idx}]; allowed: =, !=, <, <=, >, >=, like, ilike, is null, is not null"
                ));
            }
        };

        let value = obj
            .get("value")
            .cloned()
            .ok_or_else(|| format!("where[{idx}].value is required for operator `{op_raw}`"))?;
        params.push(value);
        let placeholder = if is_postgres {
            format!("${}", params.len())
        } else {
            "?".to_owned()
        };
        clauses.push(format!("{col_ident} {sql_op} {placeholder}"));
    }

    let sql = if clauses.is_empty() {
        format!("SELECT count(*) AS row_count FROM {from}")
    } else {
        format!(
            "SELECT count(*) AS row_count FROM {from} WHERE {}",
            clauses.join(" AND ")
        )
    };
    Ok((sql, params))
}

fn is_valid_sql_identifier(ident: &str) -> bool {
    if ident.is_empty() || ident.len() > MAX_SQL_IDENTIFIER_LEN {
        return false;
    }
    let mut bytes = ident.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return false;
    }
    bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'$')
}

async fn tool_source_schema(
    state: &AppState,
    caller: &McpCaller,
    peer_ip: Option<IpAddr>,
    inbound_headers: &HeaderMap,
    args: &Value,
) -> (bool, Value) {
    let Some(source_id) = required_source_id(args) else {
        return arg_error("`source_id` is required");
    };
    if let Some(source) = state.sources.get(&source_id) {
        let caps = source.handler.capabilities_for_config(&source.config);
        let has_sql = caps.contains(&SourceCapability::SqlQuery)
            || matches!(source.handler.manifest().request_kind, "query" | "sql");
        if !has_sql {
            return arg_error(format!(
                "source `{source_id}` is `{}` (expected a SQL-capable source)",
                source.handler.manifest().kind
            ));
        }
    }
    let path = {
        let mut ser = url::form_urlencoded::Serializer::new(String::new());
        if let Some(schema) = args.get("schema").and_then(Value::as_str) {
            ser.append_pair("schema", schema);
        }
        if let Some(table) = args.get("table").and_then(Value::as_str) {
            ser.append_pair("table", table);
        }
        let q = ser.finish();
        if q.is_empty() {
            "/structure".to_owned()
        } else {
            format!("/structure?{q}")
        }
    };
    invoke_source_request(
        state,
        caller,
        peer_ip,
        inbound_headers,
        &source_id,
        Method::GET,
        &path,
        HeaderMap::new(),
        Body::empty(),
        Some("source_schema"),
    )
    .await
}

pub const DEFAULT_MCP_READ_FILE_BYTES: usize = 256 * 1024;

async fn tool_source_file_op(
    state: &AppState,
    caller: &McpCaller,
    peer_ip: Option<IpAddr>,
    inbound_headers: &HeaderMap,
    args: &Value,
    op_path: &str,
    tool_name: &str,
) -> (bool, Value) {
    let Some(source_id) = required_source_id(args) else {
        return arg_error("`source_id` is required");
    };
    if let Some(source) = state.sources.get(&source_id)
        && source.handler.manifest().request_kind != "files"
    {
        return arg_error(format!(
            "source `{source_id}` is `{}` (expected a `files` source)",
            source.handler.manifest().kind
        ));
    }
    let mut payload = args.clone();
    if let Some(obj) = payload.as_object_mut() {
        obj.remove("source_id");
        if op_path == "/read" && !obj.contains_key("max_bytes") {
            obj.insert("max_bytes".to_owned(), json!(DEFAULT_MCP_READ_FILE_BYTES));
        }
    }
    let mut headers = HeaderMap::new();
    headers.insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    let body_bytes = serde_json::to_vec(&payload).unwrap_or_else(|_| b"{}".to_vec());
    invoke_source_request(
        state,
        caller,
        peer_ip,
        inbound_headers,
        &source_id,
        Method::POST,
        op_path,
        headers,
        Body::from(body_bytes),
        Some(tool_name),
    )
    .await
}

async fn tool_source_list_tools(
    state: &AppState,
    caller: &McpCaller,
    peer_ip: Option<IpAddr>,
    inbound_headers: &HeaderMap,
    args: &Value,
) -> (bool, Value) {
    let single_source = optional_source_id(args).map(str::to_owned);
    let include_schemas = args
        .get("include_schemas")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let refresh = args
        .get("refresh")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let terms: Vec<String> = args
        .get("query")
        .and_then(Value::as_str)
        .unwrap_or("")
        .split_whitespace()
        .map(str::to_ascii_lowercase)
        .collect();
    let only_tools = string_vec_arg(args, "tools");
    let path = if refresh {
        "/tools?refresh=1"
    } else {
        "/tools"
    };

    let target_ids: Vec<String> = if let Some(ref src) = single_source {
        if let Some(source) = state.sources.get(src)
            && source.handler.manifest().request_kind != "mcp"
        {
            return arg_error(format!(
                "source `{src}` is `{}` (expected an MCP source)",
                source.handler.manifest().kind
            ));
        }
        vec![src.clone()]
    } else {
        state
            .sources
            .ids()
            .into_iter()
            .filter(|id| {
                caller.can_access_source(id)
                    && state
                        .sources
                        .get(id)
                        .is_some_and(|e| e.handler.manifest().request_kind == "mcp")
            })
            .collect()
    };

    if target_ids.is_empty() {
        return (
            true,
            json!({
                "status": 404,
                "error": "no_mcp_sources",
                "message": "no MCP sources are accessible to this token",
            }),
        );
    }

    let mut sections = Vec::new();
    let mut total = 0usize;
    for src_id in target_ids {
        let (is_err, res) = invoke_source_request(
            state,
            caller,
            peer_ip,
            inbound_headers,
            &src_id,
            Method::GET,
            path,
            HeaderMap::new(),
            Body::empty(),
            Some("source_list_tools"),
        )
        .await;
        if is_err {
            if single_source.is_some() {
                return (true, res);
            }
            sections.push(json!({
                "sourceId": src_id,
                "error": res,
                "tools": [],
            }));
            continue;
        }

        let raw_tools = res
            .pointer("/body/tools")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();

        let mut filtered = Vec::new();
        for tool in raw_tools {
            let Some(name) = tool.get("name").and_then(Value::as_str) else {
                continue;
            };
            if !only_tools.is_empty() && !only_tools.iter().any(|t| t == name) {
                continue;
            }
            let desc = tool
                .get("description")
                .and_then(Value::as_str)
                .unwrap_or("");
            if !terms.is_empty() {
                let haystack = format!(
                    "{} {}",
                    name.to_ascii_lowercase(),
                    desc.to_ascii_lowercase()
                );
                if !terms.iter().all(|term| haystack.contains(term)) {
                    continue;
                }
            }
            let read_only = tool
                .pointer("/annotations/readOnlyHint")
                .and_then(Value::as_bool)
                .unwrap_or(false);

            let mut item = serde_json::Map::new();
            item.insert("name".to_owned(), Value::String(name.to_owned()));
            item.insert("readOnly".to_owned(), Value::Bool(read_only));
            if !desc.is_empty() {
                item.insert("description".to_owned(), Value::String(desc.to_owned()));
            }
            if include_schemas && let Some(schema) = tool.get("inputSchema") {
                item.insert("inputSchema".to_owned(), schema.clone());
            }
            if let Some(pin) = tool.get("pinStatus") {
                item.insert("pinStatus".to_owned(), pin.clone());
            }
            filtered.push(Value::Object(item));
            total += 1;
        }

        sections.push(json!({
            "sourceId": src_id,
            "tools": filtered,
        }));
    }

    (
        false,
        json!({
            "total": total,
            "includeSchemas": include_schemas,
            "sources": sections,
        }),
    )
}

async fn tool_source_call_tool(
    state: &AppState,
    caller: &McpCaller,
    peer_ip: Option<IpAddr>,
    inbound_headers: &HeaderMap,
    args: &Value,
    read_only_tool: bool,
) -> (bool, Value) {
    let Some(source_id) = required_source_id(args) else {
        return arg_error("`source_id` is required");
    };
    let Some(tool_name) = required_str(args, "name") else {
        return arg_error("`name` is required");
    };
    if let Some(source) = state.sources.get(&source_id)
        && source.handler.manifest().request_kind != "mcp"
    {
        return arg_error(format!(
            "source `{source_id}` is `{}` (expected an MCP source)",
            source.handler.manifest().kind
        ));
    }
    let arguments = args.get("arguments").cloned().unwrap_or_else(|| json!({}));

    let mut headers = HeaderMap::new();
    headers.insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    let body = json!({
        "name": tool_name,
        "arguments": arguments,
    });

    let effective_caller;
    let caller_ref = if read_only_tool && !caller.identity.read_only {
        effective_caller = McpCaller {
            identity: CallerIdentity {
                read_only: true,
                ..caller.identity.clone()
            },
            ..caller.clone()
        };
        &effective_caller
    } else {
        caller
    };

    let mcp_tool = if read_only_tool {
        "source_call_read_tool"
    } else {
        "source_call_tool"
    };
    invoke_source_request(
        state,
        caller_ref,
        peer_ip,
        inbound_headers,
        &source_id,
        Method::POST,
        "/tools/call",
        headers,
        Body::from(body.to_string()),
        Some(mcp_tool),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn invoke_source_request(
    state: &AppState,
    caller: &McpCaller,
    peer_ip: Option<IpAddr>,
    inbound_headers: &HeaderMap,
    source_id: &str,
    method: Method,
    upstream_path: &str,
    headers: HeaderMap,
    body: Body,
    mcp_tool_name: Option<&str>,
) -> (bool, Value) {
    if !caller.can_access_source(source_id) {
        return (
            true,
            json!({
                "status": 403,
                "error": "forbidden",
                "message": format!("token is not authorized for source `{source_id}`"),
            }),
        );
    }

    let Some(source) = state.sources.get(source_id) else {
        return (
            true,
            json!({
                "status": 404,
                "error": "unknown_source",
                "message": format!("no source named `{source_id}`"),
            }),
        );
    };

    let started = Instant::now();
    let request_kind = source
        .handler
        .request_kind_for_request(&method, upstream_path);
    let method_str = method.as_str().to_owned();

    if let Err(err) = source.auth.ip_policy.check(peer_ip) {
        emit_access_log(
            state,
            AccessLogEntry {
                ts_ms: now_ms(),
                source_id: source_id.to_owned(),
                request_kind: Cow::Borrowed(request_kind),
                method: method_str,
                path: crate::envelope::redact_log_path(upstream_path),
                status: err.status.as_u16(),
                subject: Some(caller.subject.clone()),
                token_id: caller.identity.token_id.clone(),
                error: Some(Cow::Borrowed(err.code)),
                total_ms: started.elapsed().as_millis() as u64,
                attrs: mcp_attrs_for_caller(&caller.identity, mcp_tool_name),
            },
        );
        return (
            true,
            json!({
                "status": err.status.as_u16(),
                "error": err.code,
                "message": err.message,
            }),
        );
    }

    let mut required_subject: Option<String> = None;
    let mut required_claims = BTreeMap::new();
    for (mode, verifier) in &source.auth.verifiers {
        if *mode == tacive_sdk::AuthProviderMode::Required {
            match verifier.verify(inbound_headers, peer_ip).await {
                Ok(verified) => {
                    if required_subject.is_none() {
                        required_subject = verified.subject;
                    }
                    required_claims.extend(verified.claims);
                }
                Err(err) => {
                    emit_access_log(
                        state,
                        AccessLogEntry {
                            ts_ms: now_ms(),
                            source_id: source_id.to_owned(),
                            request_kind: Cow::Borrowed(request_kind),
                            method: method_str,
                            path: crate::envelope::redact_log_path(upstream_path),
                            status: err.status.as_u16(),
                            subject: Some(caller.subject.clone()),
                            token_id: caller.identity.token_id.clone(),
                            error: Some(Cow::Borrowed(err.code)),
                            total_ms: started.elapsed().as_millis() as u64,
                            attrs: mcp_attrs_for_caller(&caller.identity, mcp_tool_name),
                        },
                    );
                    return (
                        true,
                        json!({
                            "status": err.status.as_u16(),
                            "error": err.code,
                            "message": err.message,
                        }),
                    );
                }
            }
        }
    }

    if caller.identity.read_only
        && source.enforces_method_scopes
        && !matches!(method, Method::GET | Method::HEAD | Method::OPTIONS)
    {
        emit_access_log(
            state,
            AccessLogEntry {
                ts_ms: now_ms(),
                source_id: source_id.to_owned(),
                request_kind: Cow::Borrowed(request_kind),
                method: method_str,
                path: crate::envelope::redact_log_path(upstream_path),
                status: StatusCode::FORBIDDEN.as_u16(),
                subject: Some(caller.subject.clone()),
                token_id: caller.identity.token_id.clone(),
                error: Some(Cow::Borrowed("read_only_token")),
                total_ms: started.elapsed().as_millis() as u64,
                attrs: mcp_attrs_for_caller(&caller.identity, mcp_tool_name),
            },
        );
        return (
            true,
            json!({
                "status": 403,
                "error": "read_only_token",
                "message": "read-only token cannot perform write HTTP methods",
            }),
        );
    }

    let mut builder = Request::builder().method(method).uri(upstream_path);
    if let Some(map) = builder.headers_mut() {
        *map = headers;
    }
    let req = match builder.body(body) {
        Ok(r) => r,
        Err(err) => {
            return (
                true,
                json!({
                    "status": 400,
                    "error": "invalid_request",
                    "message": format!("failed building internal request: {err}"),
                }),
            );
        }
    };

    let mut identity = caller.identity.clone();
    identity.peer_ip = peer_ip.map(|ip| ip.to_string());
    if identity.subject.is_none() {
        identity.subject = required_subject;
    }
    for (k, v) in required_claims {
        identity.claims.insert(k, v);
    }

    let max_response_bytes = effective_mcp_response_bytes(state, &source);

    let res = dispatch_to_source(
        state,
        source_id.to_owned(),
        source,
        identity,
        upstream_path.to_owned(),
        req,
        started,
        true,
        &[],
        Some(mcp_attrs_for_caller(&caller.identity, mcp_tool_name)),
    )
    .await;

    let status = res.status().as_u16();
    let is_json = res
        .headers()
        .get(http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_ascii_lowercase().contains("json"))
        .unwrap_or(false);

    let mut selected_headers = serde_json::Map::new();
    for hdr_name in [
        "content-type",
        "x-tacive-cache",
        "x-tacive-concurrency",
        "retry-after",
    ] {
        if let Some(val) = res.headers().get(hdr_name).and_then(|v| v.to_str().ok()) {
            selected_headers.insert(hdr_name.to_owned(), Value::String(val.to_owned()));
        }
    }

    let body_val = match to_bytes(res.into_body(), max_response_bytes).await {
        Ok(bytes) if bytes.is_empty() => Value::Null,
        Ok(bytes) => {
            if is_json {
                serde_json::from_slice(&bytes)
                    .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()))
            } else {
                Value::String(String::from_utf8_lossy(&bytes).into_owned())
            }
        }
        Err(_) => json!({
            "truncated": true,
            "maxResponseBytes": max_response_bytes,
            "message": format!(
                "upstream response exceeded {max_response_bytes} byte MCP cap (increase source `settings.max_response_bytes` or `[mcp].max_response_bytes`, up to {MAX_MCP_RESPONSE_BYTES_LIMIT} bytes)"
            ),
        }),
    };

    (
        status >= 400,
        json!({
            "status": status,
            "headers": selected_headers,
            "body": body_val,
        }),
    )
}

fn effective_mcp_response_bytes(state: &AppState, source: &crate::registry::SourceEntry) -> usize {
    if let Some(raw) = source
        .config
        .get("max_response_bytes")
        .or_else(|| source.config.get("max_body_bytes"))
        .and_then(Value::as_u64)
    {
        return (raw.min(usize::MAX as u64) as usize)
            .clamp(MIN_MCP_RESPONSE_BYTES, MAX_MCP_RESPONSE_BYTES_LIMIT);
    }
    if source.handler.manifest().kind == "sidecar"
        && let Some(sc_name) = source.config.get("sidecar").and_then(Value::as_str)
        && let Some(sc) = state.sidecars.get(sc_name)
    {
        return sc
            .max_body_bytes
            .clamp(MIN_MCP_RESPONSE_BYTES, MAX_MCP_RESPONSE_BYTES_LIMIT);
    }
    state.mcp_metrics.max_response_bytes()
}

fn mcp_attrs_for_caller(
    identity: &CallerIdentity,
    tool_name: Option<&str>,
) -> serde_json::Map<String, Value> {
    let mut m = serde_json::Map::new();
    m.insert("via".to_owned(), Value::String("mcp".to_owned()));
    if let Some(tool) = tool_name {
        m.insert("mcpCallerTool".to_owned(), Value::String(tool.to_owned()));
    }
    crate::envelope::attach_caller_session_attr(identity, &mut m);
    m
}

async fn tool_get_source_usage(state: &AppState, args: &Value) -> Value {
    let filter = optional_source_id(args);
    let mut sources = BTreeMap::new();
    for id in state.sources.ids() {
        if let Some(f) = filter
            && id != f
        {
            continue;
        }
        if let Some(entry) = state.sources.get(&id)
            && let Ok(snapshot) = entry.governor.snapshot().await
        {
            sources.insert(id, snapshot);
        }
    }
    let capacity_groups = state.capacity.list_snapshots().await;
    json!({
        "sources": sources,
        "capacityGroups": capacity_groups,
    })
}

async fn tool_search_source_logs(state: &AppState, args: &Value) -> Value {
    let filter = LogQueryFilter {
        source: optional_source_id(args).map(str::to_owned),
        status: args
            .get("status")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned),
        method: args
            .get("method")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned),
        error: args
            .get("error")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned),
        q: args
            .get("q")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned),
    };
    let limit = args
        .get("limit")
        .and_then(Value::as_u64)
        .unwrap_or(25)
        .clamp(1, 100) as usize;

    let entries = state.query_logs(filter, limit).await;

    json!({
        "persistent": state.log_store.is_some(),
        "count": entries.len(),
        "entries": entries,
    })
}

fn tool_explain_source_policy(state: &AppState, args: &Value) -> (bool, Value) {
    let Some(source_id) = required_source_id(args) else {
        return arg_error("`source_id` is required");
    };
    let Some(source) = state.sources.get(&source_id) else {
        return (
            true,
            json!({
                "status": 404,
                "error": "unknown_source",
                "message": format!("no source named `{source_id}`"),
            }),
        );
    };
    let Some(action) = required_str(args, "action") else {
        return arg_error(
            "`action` is required (e.g. `http:DELETE`, `sql:select`, `mcp:tools/call`)",
        );
    };

    let resources: Vec<String> = if let Some(arr) = args.get("resources").and_then(Value::as_array)
    {
        arr.iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect()
    } else if let Some(single) = args.get("resource").and_then(Value::as_str) {
        vec![single.to_owned()]
    } else {
        vec!["/".to_owned()]
    };

    let mut attrs: BTreeMap<String, Value> = BTreeMap::new();
    if let Some(obj) = args.get("attrs").and_then(Value::as_object) {
        for (k, v) in obj {
            attrs.insert(k.clone(), v.clone());
        }
    }
    if let Some(body) = args.get("body") {
        flatten_json_attrs("http.json", body, &mut attrs);
    }

    let caller = CallerIdentity {
        subject: args
            .get("subject")
            .and_then(Value::as_str)
            .map(str::to_owned),
        key_id: None,
        key_label: None,
        token_id: None,
        read_only: args
            .get("read_only")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        peer_ip: args.get("ip").and_then(Value::as_str).map(str::to_owned),
        principals: string_vec_arg(args, "principals"),
        via: string_vec_arg(args, "via"),
        token_allow: string_vec_arg(args, "allow"),
        claims: BTreeMap::new(),
    };

    let input = PolicyInput {
        action,
        resources,
        attrs,
    };
    let decision: PolicyDecision = match &source.policy {
        Some(policy) => policy.evaluate(&caller, &input),
        None => evaluate_token_allow_only(&caller, &input),
    };
    (
        false,
        json!({ "sourceId": source_id, "decision": decision }),
    )
}

async fn tool_preflight_source(state: &AppState, args: &Value) -> (bool, Value) {
    let Some(source_id) = required_source_id(args) else {
        return arg_error("`source_id` is required");
    };
    let Some(source) = state.sources.get(&source_id) else {
        return (
            true,
            json!({
                "status": 404,
                "error": "unknown_source",
                "message": format!("no source named `{source_id}`"),
            }),
        );
    };
    let payload = args.get("payload").cloned().unwrap_or_else(|| json!({}));
    let ctx = ControlCtx {
        source_id: source_id.clone(),
        config: Arc::clone(&source.config),
    };
    match source
        .handler
        .control_action(ctx, "preflight", payload)
        .await
    {
        Ok(val) => (false, json!({ "sourceId": source_id, "result": val })),
        Err(err) => (
            true,
            json!({
                "status": err.status.as_u16(),
                "error": err.code,
                "message": err.message,
            }),
        ),
    }
}

async fn tool_connect_source(state: &AppState, args: &Value) -> (bool, Value) {
    let Some(source_id) = required_source_id(args) else {
        return arg_error("`source_id` is required");
    };
    let Some(source) = state.sources.get(&source_id) else {
        return (
            true,
            json!({
                "status": 404,
                "error": "unknown_source",
                "message": format!("no source named `{source_id}`"),
            }),
        );
    };
    let subject = args
        .get("subject")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let stored_grant = match state
        .vault
        .get_oauth2_grant(&source_id, subject.as_deref())
        .await
    {
        Ok(Some(g)) => Some(g),
        Ok(None) if subject.is_some() => state
            .vault
            .get_oauth2_grant(&source_id, None)
            .await
            .ok()
            .flatten(),
        Ok(None) => None,
        Err(err) => {
            return (
                true,
                json!({
                    "status": 500,
                    "error": "vault_error",
                    "message": format!("failed reading vault grant: {err}"),
                }),
            );
        }
    };

    let mut spec: OAuthConnectSpec = source.oauth_connect.clone().unwrap_or_default();
    if spec.token_url.trim().is_empty()
        && let Some(g) = &stored_grant
        && !g.token_url.trim().is_empty()
    {
        spec.token_url = g.token_url.clone();
    }
    if spec.authorize_url.trim().is_empty() || spec.token_url.trim().is_empty() {
        return (
            true,
            json!({
                "status": 422,
                "error": "oauth_connect_unconfigured",
                "message": "authorize_url and token_url are required to start OAuth Connect on this source",
            }),
        );
    }

    let client_id = stored_grant
        .as_ref()
        .map(|g| g.client_id.trim().to_owned())
        .unwrap_or_default();
    let client_secret = stored_grant.and_then(|g| g.client_secret);

    let redirect_uri = match args
        .get("redirect_uri")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => {
            let Ok(parsed) = crate::net_guard::validate_outbound_url(raw, false, false) else {
                return arg_error(
                    "`redirect_uri` must be a valid http/https URL without query, fragment, or userinfo",
                );
            };
            if let Some(base) = &state.public_base_url
                && let Ok(base_url) = reqwest::Url::parse(base)
                && (parsed.scheme() != base_url.scheme()
                    || parsed.host_str() != base_url.host_str()
                    || parsed.port_or_known_default() != base_url.port_or_known_default())
            {
                return arg_error("`redirect_uri` origin must match configured `public_base_url`");
            }
            raw.to_owned()
        }
        None => match &state.public_base_url {
            Some(base) => format!(
                "{}/credentials/connect/callback",
                base.trim_end_matches('/')
            ),
            None => "http://127.0.0.1:8080/credentials/connect/callback".to_owned(),
        },
    };

    match state
        .oauth_connect
        .start(ConnectStartParams {
            source_id,
            connector_slug: source.connector_slug.clone(),
            subject,
            spec,
            client_id,
            client_secret,
            redirect_uri,
        })
        .await
    {
        Ok(started) => (false, serde_json::to_value(started).unwrap_or(Value::Null)),
        Err(err) => (
            true,
            json!({
                "status": err.status.as_u16(),
                "error": err.code,
                "message": err.message,
            }),
        ),
    }
}

fn required_str(args: &Value, key: &str) -> Option<String> {
    args.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn required_source_id(args: &Value) -> Option<String> {
    required_str(args, "source_id").or_else(|| required_str(args, "source"))
}

fn optional_source_id(args: &Value) -> Option<&str> {
    args.get("source_id")
        .or_else(|| args.get("source"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn string_vec_arg(args: &Value, key: &str) -> Vec<String> {
    args.get(key)
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

fn arg_error(msg: impl Into<String>) -> (bool, Value) {
    (
        true,
        json!({
            "status": 400,
            "error": "invalid_arguments",
            "message": msg.into(),
        }),
    )
}

fn jsonrpc_ok(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

fn jsonrpc_error(id: Value, code: i64, message: impl Into<String>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message.into(),
        }
    })
}

struct VisibleCapabilities {
    has_any: bool,
    has_http: bool,
    has_db: bool,
    has_mcp: bool,
    has_files: bool,
    has_files_write: bool,
    has_oauth: bool,
}

fn visible_capabilities(state: &AppState, caller: &McpCaller) -> VisibleCapabilities {
    let mut caps = VisibleCapabilities {
        has_any: false,
        has_http: false,
        has_db: false,
        has_mcp: false,
        has_files: false,
        has_files_write: false,
        has_oauth: false,
    };
    for id in state.sources.ids() {
        if !caller.can_access_source(&id) {
            continue;
        }
        let Some(entry) = state.sources.get(&id) else {
            continue;
        };
        caps.has_any = true;
        if entry.oauth_connect.is_some() {
            caps.has_oauth = true;
        }
        let source_caps = entry.handler.capabilities_for_config(&entry.config);
        if source_caps.is_empty() {
            match entry.handler.manifest().request_kind {
                "proxy" | "http" | "sidecar" => caps.has_http = true,
                "query" | "sql" => caps.has_db = true,
                "mcp" => caps.has_mcp = true,
                "files" => {
                    caps.has_files = true;
                    let source_read_only = entry
                        .config
                        .get("read_only")
                        .and_then(Value::as_bool)
                        .unwrap_or(true);
                    if !caller.identity.read_only && !source_read_only {
                        caps.has_files_write = true;
                    }
                }
                _ => caps.has_http = true,
            }
        } else {
            for cap in source_caps {
                match cap {
                    SourceCapability::Http => caps.has_http = true,
                    SourceCapability::SqlQuery | SourceCapability::SqlWrite => caps.has_db = true,
                    SourceCapability::Mcp => caps.has_mcp = true,
                    SourceCapability::FilesRead => caps.has_files = true,
                    SourceCapability::FilesWrite => {
                        caps.has_files = true;
                        if !caller.identity.read_only {
                            caps.has_files_write = true;
                        }
                    }
                    SourceCapability::DatasetUpload
                    | SourceCapability::CsvExport
                    | SourceCapability::MaterializedViews => {}
                }
            }
        }
    }
    caps
}

fn tool_definitions(state: &AppState, caller: &McpCaller) -> Vec<Value> {
    let caps = visible_capabilities(state, caller);
    let mut tools = vec![json!({
        "name": "list_sources",
        "description": "List governed tacive sources visible to your token along with handler kind, policy/OAuth flags, capacity group, and live Governor state.",
        "inputSchema": {
            "type": "object",
            "properties": {}
        },
        "annotations": {
            "readOnlyHint": true,
            "destructiveHint": false,
            "openWorldHint": false
        }
    })];

    if caps.has_any {
        tools.push(json!({
            "name": "get_source_policy",
            "description": "Read a source's Mini-IAM policy and caller constraints before making calls so you know what is permitted without guessing from 403 errors.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "source_id": { "type": "string", "description": "Source ID from list_sources." }
                },
                "required": ["source_id"]
            },
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "openWorldHint": false
            }
        }));
    }

    if caps.has_http {
        tools.extend([
            json!({
                "name": "source_read_request",
                "description": "Send a read-only GET or HEAD HTTP request through a governed source (Vault credentials injected outbound; never triggers mutations).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "source_id": { "type": "string", "description": "HTTP source ID from list_sources." },
                        "method": { "type": "string", "enum": ["GET", "HEAD"], "description": "Read-only HTTP verb (defaults to GET)." },
                        "path": { "type": "string", "description": "Upstream path starting with `/` (defaults to `/`)." },
                        "query": { "type": "object", "description": "Optional query string parameters." },
                        "headers": { "type": "object", "description": "Optional non-auth request headers." }
                    },
                    "required": ["source_id"]
                },
                "annotations": {
                    "readOnlyHint": true,
                    "destructiveHint": false,
                    "openWorldHint": true
                }
            }),
            json!({
                "name": "source_request",
                "description": "Send a write or general HTTP request (POST, PUT, PATCH, DELETE) through a governed source (Mini-IAM & AIMD Governor enforced).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "source_id": { "type": "string", "description": "HTTP source ID from list_sources." },
                        "method": { "type": "string", "description": "HTTP verb (defaults to POST)." },
                        "path": { "type": "string", "description": "Upstream path starting with `/` (defaults to `/`)." },
                        "query": { "type": "object", "description": "Optional query string parameters." },
                        "headers": { "type": "object", "description": "Optional non-auth request headers." },
                        "body": { "description": "Optional JSON value or string request body." }
                    },
                    "required": ["source_id"]
                },
                "annotations": {
                    "readOnlyHint": false,
                    "destructiveHint": false,
                    "openWorldHint": true
                }
            }),
        ]);
    }

    if caps.has_db {
        tools.extend([
            json!({
                "name": "source_schema",
                "description": "Inspect schemas, tables, and columns on a governed Postgres, MySQL, or JDBC sidecar source before writing SQL.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "source_id": { "type": "string", "description": "Database source ID from list_sources." },
                        "schema": { "type": "string", "description": "Optional schema filter." },
                        "table": { "type": "string", "description": "Optional table filter." }
                    },
                    "required": ["source_id"]
                },
                "annotations": {
                    "readOnlyHint": true,
                    "destructiveHint": false,
                    "openWorldHint": false
                }
            }),
            json!({
                "name": "source_count_rows",
                "description": "Count rows safely in a table (with optional parameterized predicates) to size data before running `source_query`.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "source_id": { "type": "string", "description": "Database source ID from list_sources." },
                        "schema": { "type": "string", "description": "Optional schema name." },
                        "table": { "type": "string", "description": "Table name from source_schema." },
                        "where": {
                            "type": "array",
                            "description": "Optional structured predicates combined with AND.",
                            "items": {
                                "type": "object",
                                "properties": {
                                    "column": { "type": "string" },
                                    "op": { "type": "string", "enum": ["=", "!=", "<", "<=", ">", ">=", "like", "ilike", "is null", "is not null"] },
                                    "value": {}
                                },
                                "required": ["column", "op"]
                            }
                        }
                    },
                    "required": ["source_id", "table"]
                },
                "annotations": {
                    "readOnlyHint": true,
                    "destructiveHint": false,
                    "openWorldHint": false
                }
            }),
            json!({
                "name": "source_query",
                "description": "Execute a parameterized SQL query against a governed Postgres, MySQL, or JDBC sidecar source (enforces sql_policy AST checks).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "source_id": { "type": "string", "description": "Database source ID from list_sources." },
                        "sql": { "type": "string", "description": "Parameterized SQL statement." },
                        "params": { "type": "array", "description": "Optional positional bind parameters." },
                        "max_rows": { "type": "integer", "description": "Optional row limit override." },
                        "query_id": { "type": "string", "description": "Optional caller query ID for cancellation tracking." }
                    },
                    "required": ["source_id", "sql"]
                },
                "annotations": {
                    "readOnlyHint": false,
                    "destructiveHint": false,
                    "openWorldHint": false
                }
            }),
        ]);
    }

    if caps.has_mcp {
        tools.extend([
            json!({
                "name": "source_list_tools",
                "description": "Find tools across one or all accessible MCP sources (`query` filters names/descriptions; pass `include_schemas: true` when ready to call).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "source_id": { "type": "string", "description": "Optional MCP source ID; omit to search every accessible MCP source." },
                        "query": { "type": "string", "description": "Space-separated search terms matched against tool name and description." },
                        "include_schemas": { "type": "boolean", "description": "Include full JSON inputSchema (defaults to false to save context)." },
                        "tools": { "type": "array", "items": { "type": "string" }, "description": "Filter to specific tool names." },
                        "refresh": { "type": "boolean", "description": "Bypass the tool-list cache and re-fetch upstream." }
                    }
                },
                "annotations": {
                    "readOnlyHint": true,
                    "destructiveHint": false,
                    "openWorldHint": true
                }
            }),
            json!({
                "name": "source_call_read_tool",
                "description": "Call an upstream MCP tool marked `readOnly: true` (enforces `annotations.readOnlyHint == true`, Mini-IAM, and schema pinning).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "source_id": { "type": "string", "description": "MCP source ID." },
                        "name": { "type": "string", "description": "Upstream read-only tool name." },
                        "arguments": { "type": "object", "description": "Tool arguments object." }
                    },
                    "required": ["source_id", "name"]
                },
                "annotations": {
                    "readOnlyHint": true,
                    "destructiveHint": false,
                    "openWorldHint": true
                }
            }),
            json!({
                "name": "source_call_tool",
                "description": "Call an upstream MCP tool that may mutate state (enforces Mini-IAM policy and anti-rug-pull schema pinning).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "source_id": { "type": "string", "description": "MCP source ID." },
                        "name": { "type": "string", "description": "Upstream tool name." },
                        "arguments": { "type": "object", "description": "Tool arguments object." }
                    },
                    "required": ["source_id", "name"]
                },
                "annotations": {
                    "readOnlyHint": false,
                    "destructiveHint": false,
                    "openWorldHint": true
                }
            }),
        ]);
    }

    if caps.has_files {
        tools.extend([
            json!({
                "name": "source_list_files",
                "description": "List files and directories inside a governed file or object-storage source with optional prefix, recursion, glob, modified_since, and pagination.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "source_id": { "type": "string", "description": "File source ID." },
                        "prefix": { "type": "string", "description": "Directory prefix to list (defaults to `/`)." },
                        "recursive": { "type": "boolean", "description": "When true, recurse into subdirectories (default false)." },
                        "glob": { "type": "string", "description": "Optional filename glob filter (e.g. `*.csv`)." },
                        "modified_since": { "type": "string", "description": "Optional RFC 3339 lower-bound timestamp." },
                        "cursor": { "type": "string", "description": "Pagination cursor from a previous call." },
                        "limit": { "type": "integer", "description": "Maximum entries to return." }
                    },
                    "required": ["source_id"]
                },
                "annotations": {
                    "readOnlyHint": true,
                    "destructiveHint": false,
                    "openWorldHint": true
                }
            }),
            json!({
                "name": "source_stat_file",
                "description": "Inspect metadata (size, modified_at, etag, content_type) for a file without reading its contents.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "source_id": { "type": "string", "description": "File source ID." },
                        "path": { "type": "string", "description": "Canonical file path (e.g. `/outbound/report.csv`)." }
                    },
                    "required": ["source_id", "path"]
                },
                "annotations": {
                    "readOnlyHint": true,
                    "destructiveHint": false,
                    "openWorldHint": true
                }
            }),
            json!({
                "name": "source_read_file",
                "description": "Read a bounded byte range of a file (defaults to 256 KiB; paginate with `next_offset` when `truncated` is true) with optional structured head preview (`lines`, `csv`, or `json`/`jsonl`).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "source_id": { "type": "string", "description": "File source ID." },
                        "path": { "type": "string", "description": "Canonical file path." },
                        "offset": { "type": "integer", "description": "Starting byte offset (default 0). Pass `next_offset` from a previous truncated response to continue reading." },
                        "max_bytes": { "type": "integer", "description": "Maximum bytes to read (defaults to 262144 / 256 KiB)." },
                        "encoding": { "type": "string", "enum": ["utf8", "base64"], "description": "Content encoding (default `utf8`)." },
                        "preview": { "type": "string", "enum": ["none", "lines", "csv", "json"], "description": "Optional structured preview mode." },
                        "max_lines": { "type": "integer", "description": "Maximum lines/rows/items in structured preview." }
                    },
                    "required": ["source_id", "path"]
                },
                "annotations": {
                    "readOnlyHint": true,
                    "destructiveHint": false,
                    "openWorldHint": true
                }
            }),
        ]);
    }

    if caps.has_files_write {
        tools.extend([
            json!({
                "name": "source_write_file",
                "description": "Write or replace a file in a writable file source (policy-gated and size-bounded).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "source_id": { "type": "string", "description": "File source ID." },
                        "path": { "type": "string", "description": "Destination file path." },
                        "content": { "type": "string", "description": "File contents." },
                        "encoding": { "type": "string", "enum": ["utf8", "base64"], "description": "Encoding of `content` (default `utf8`)." },
                        "content_type": { "type": "string", "description": "Optional MIME content type (for object storage)." },
                        "if_not_exists": { "type": "boolean", "description": "Fail with 409 if the destination already exists." },
                        "create_parents": { "type": "boolean", "description": "Create missing parent directories on SFTP (default true)." },
                        "atomic": { "type": "boolean", "description": "Write to a sibling temp file then rename into place on SFTP (default false)." }
                    },
                    "required": ["source_id", "path", "content"]
                },
                "annotations": {
                    "readOnlyHint": false,
                    "destructiveHint": false,
                    "openWorldHint": true
                }
            }),
            json!({
                "name": "source_move_file",
                "description": "Move or rename a file between two paths in a writable file source (both source and destination must be permitted by policy).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "source_id": { "type": "string", "description": "File source ID." },
                        "from": { "type": "string", "description": "Current file path." },
                        "to": { "type": "string", "description": "Destination file path." },
                        "overwrite": { "type": "boolean", "description": "Allow replacing an existing destination file." },
                        "create_parents": { "type": "boolean", "description": "Create missing parent directories for the destination on SFTP (default true)." }
                    },
                    "required": ["source_id", "from", "to"]
                },
                "annotations": {
                    "readOnlyHint": false,
                    "destructiveHint": false,
                    "openWorldHint": true
                }
            }),
            json!({
                "name": "source_delete_file",
                "description": "Delete a file from a writable file source (policy-gated).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "source_id": { "type": "string", "description": "File source ID." },
                        "path": { "type": "string", "description": "Canonical file path to delete." }
                    },
                    "required": ["source_id", "path"]
                },
                "annotations": {
                    "readOnlyHint": false,
                    "destructiveHint": true,
                    "openWorldHint": true
                }
            }),
        ]);
    }

    if caller.is_admin {
        tools.extend([
            json!({
                "name": "get_source_usage",
                "description": "Inspect live Governor concurrency, queue depth, AIMD limit, and shared capacity groups (admin only).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "source_id": { "type": "string", "description": "Optional source ID filter." }
                    }
                },
                "annotations": {
                    "readOnlyHint": true,
                    "destructiveHint": false,
                    "openWorldHint": false
                }
            }),
            json!({
                "name": "search_source_logs",
                "description": "Search recent in-memory access logs newest-first by source, status (`403`, `4xx`, `5xx`), method, error code, or substring `q` (admin only).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "source_id": { "type": "string", "description": "Optional source ID filter." },
                        "status": { "type": "string", "description": "Exact status (e.g. `403`) or class (`2xx`, `4xx`, `5xx`)." },
                        "method": { "type": "string", "description": "HTTP method filter (e.g. `GET`, `POST`, `DELETE`)." },
                        "error": { "type": "string", "description": "Exact error code filter (e.g. `policy_denied`, `read_only_token`)." },
                        "q": { "type": "string", "description": "Case-insensitive substring filter across path, source, subject, and error." },
                        "limit": { "type": "integer", "description": "Max entries to return (1..=100, default 25)." }
                    }
                },
                "annotations": {
                    "readOnlyHint": true,
                    "destructiveHint": false,
                    "openWorldHint": false
                }
            }),
            json!({
                "name": "explain_source_policy",
                "description": "Dry-run Mini-IAM policy evaluation against a source without hitting upstream (admin only).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "source_id": { "type": "string", "description": "Target source ID." },
                        "action": { "type": "string", "description": "Protocol action (e.g. `http:DELETE`, `sql:select`, `mcp:tools/call`)." },
                        "resources": { "type": "array", "items": { "type": "string" }, "description": "Target resources." },
                        "resource": { "type": "string", "description": "Single target resource shorthand." },
                        "attrs": { "type": "object", "description": "Optional policy condition attributes." },
                        "subject": { "type": "string" },
                        "ip": { "type": "string" },
                        "read_only": { "type": "boolean" },
                        "principals": { "type": "array", "items": { "type": "string" } },
                        "via": { "type": "array", "items": { "type": "string" } },
                        "allow": { "type": "array", "items": { "type": "string" } },
                        "body": { "description": "Optional HTTP JSON body flattened into `http.json.*` attrs." }
                    },
                    "required": ["source_id", "action"]
                },
                "annotations": {
                    "readOnlyHint": true,
                    "destructiveHint": false,
                    "openWorldHint": false
                }
            }),
            json!({
                "name": "preflight_source",
                "description": "Run a source handler's `preflight` control action to test upstream connectivity and auth (admin only).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "source_id": { "type": "string", "description": "Target source ID." },
                        "payload": { "type": "object", "description": "Optional preflight payload." }
                    },
                    "required": ["source_id"]
                },
                "annotations": {
                    "readOnlyHint": true,
                    "destructiveHint": false,
                    "openWorldHint": true
                }
            }),
        ]);

        if caps.has_oauth {
            tools.push(json!({
                "name": "connect_source",
                "description": "Start an OAuth 2.0 PKCE Connect consent flow for a configured source and return the authorization URL for the user to open (admin only).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "source_id": { "type": "string", "description": "OAuth-capable source ID." },
                        "subject": { "type": "string", "description": "Optional per-user Vault grant subject." },
                        "redirect_uri": { "type": "string", "description": "Optional callback URL override." }
                    },
                    "required": ["source_id"]
                },
                "annotations": {
                    "readOnlyHint": false,
                    "destructiveHint": false,
                    "openWorldHint": true
                }
            }));
        }
    }

    tools
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_count_rows_sql_quotes_identifiers_binds_params_and_blocks_injection() {
        let (pg_sql, pg_params) = build_count_rows_sql(
            "postgres",
            Some("analytics"),
            "orders",
            &[
                json!({ "column": "status", "op": "=", "value": "paid" }),
                json!({ "column": "note", "op": "ilike", "value": "%vip%" }),
                json!({ "column": "deleted_at", "op": "is null" }),
            ],
        )
        .expect("valid postgres count_rows");
        assert_eq!(
            pg_sql,
            "SELECT count(*) AS row_count FROM \"analytics\".\"orders\" WHERE \"status\" = $1 AND \"note\" ILIKE $2 AND \"deleted_at\" IS NULL"
        );
        assert_eq!(pg_params, vec![json!("paid"), json!("%vip%")]);

        let (mysql_sql, mysql_params) = build_count_rows_sql(
            "mysql",
            None,
            "line_items",
            &[json!({ "column": "qty", "op": ">=", "value": 5 })],
        )
        .expect("valid mysql count_rows");
        assert_eq!(
            mysql_sql,
            "SELECT count(*) AS row_count FROM `line_items` WHERE `qty` >= ?"
        );
        assert_eq!(mysql_params, vec![json!(5)]);

        let err_ilike = build_count_rows_sql(
            "mysql",
            None,
            "orders",
            &[json!({ "column": "a", "op": "ilike", "value": "x" })],
        )
        .expect_err("mysql rejects ilike");
        assert!(err_ilike.contains("ilike"));

        let err_ident = build_count_rows_sql("postgres", None, "orders; DROP TABLE users", &[])
            .expect_err("rejects SQL injection table identifier");
        assert!(err_ident.contains("invalid table identifier"));

        let err_op = build_count_rows_sql(
            "postgres",
            None,
            "orders",
            &[json!({ "column": "id", "op": "= 1 OR 1=1 --", "value": 1 })],
        )
        .expect_err("rejects unallowlisted operator");
        assert!(err_op.contains("unsupported operator"));
    }

    #[tokio::test]
    async fn call_tool_with_headers_matches_jsonrpc_and_returns_none_for_unknown() {
        use crate::auth_providers::AuthProviderRegistry;
        use crate::cache::MemoryResponseCache;
        use crate::capacity::MemoryCapacityCoordinator;
        use crate::connectors::ConnectorRegistry;
        use crate::envelope::ResolverMode;
        use crate::logs::LiveMetricsHub;
        use crate::oauth_connect::OAuthConnectEngine;
        use crate::registry::{MemoryAccessLogSink, SourceRegistry};
        use crate::sidecars::SidecarRegistry;
        use crate::vault::Vault;

        let http_client = reqwest::Client::new();
        let state = AppState {
            resolver: ResolverMode::Path,
            sources: SourceRegistry::new(),
            connectors: Arc::new(ConnectorRegistry::with_official()),
            auth_providers: Arc::new(AuthProviderRegistry::with_official()),
            sidecars: Arc::new(SidecarRegistry::new()),
            vault: Arc::new(Vault::ephemeral(http_client.clone()).unwrap()),
            response_cache: Arc::new(MemoryResponseCache::new()),
            capacity: Arc::new(MemoryCapacityCoordinator::new()),
            http_client,
            oauth_connect: Arc::new(OAuthConnectEngine::new()),
            public_base_url: None,
            log_sink: Arc::new(MemoryAccessLogSink::default()),
            log_batcher: None,
            log_store: None,
            live_hub: Arc::new(LiveMetricsHub::new()),
            admin_token: None,
            mcp_auth: Arc::new(TokenMcpAuthVerifier::default()),
            mcp_metrics: Arc::new(McpServerMetrics::default()),
        };
        let caller = McpCaller {
            subject: "test-user".to_owned(),
            is_admin: false,
            allowed_sources: None,
            identity: CallerIdentity::default(),
        };
        let headers = HeaderMap::new();

        assert!(
            call_tool_with_headers(&state, &caller, None, &headers, "no_such_tool", json!({}))
                .await
                .is_none()
        );

        let (is_error, direct_body) =
            call_tool_with_headers(&state, &caller, None, &headers, "list_sources", json!({}))
                .await
                .expect("list_sources exists");
        assert!(!is_error);

        let rpc = handle_jsonrpc_value_with_headers(
            &state,
            &caller,
            None,
            &headers,
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": { "name": "list_sources", "arguments": {} }
            }),
        )
        .await
        .expect("jsonrpc response");
        let text = rpc["result"]["content"][0]["text"].as_str().unwrap();
        let rpc_body: Value = serde_json::from_str(text).unwrap();
        assert_eq!(direct_body, rpc_body);
    }
}
