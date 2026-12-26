//! Built-in MCP (Model Context Protocol) proxy handler implementing [`tacive_sdk::Handler`].
//!
//! Supports Streamable HTTP (`POST /`, `GET /` SSE notifications, `DELETE /` session teardown)
//! as well as convenience REST endpoints (`GET /tools`, `POST /tools/call`).
//!
//! Security guarantees:
//! - Rejects JSON-RPC batch arrays so one HTTP request cannot multiplex tools past a single
//!   policy decision or Governor slot.
//! - Evaluates per-tool Mini-IAM policies (`mcp:tools/call`, `tool:<name>`, `mcp.arg.*`) and
//!   read-only caller enforcement (`annotations.readOnlyHint == true`) **before** admitting a
//!   Governor slot.
//! - Silently filters `tools/list` using `ctx.evaluate_policy` so listed tools reflect caller
//!   permissions without polluting access logs with spurious deny attributes.
//! - Canonicalizes and SHA-256 hashes tool schemas (`name`, `description`, `inputSchema`,
//!   `annotations`) to catch mid-session schema rug-pulls (`409 tool_schema_mismatch`).
//! - Strips caller credentials and injects Vault secrets or OAuth2 tokens outbound, retrying once
//!   on OAuth2 `401 Unauthorized` after invalidating the cached token.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use axum::body::{Body, to_bytes};
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use ring::digest::{SHA256, digest};
use serde::{Deserialize, Serialize};
use tacive_sdk::{
    ControlCtx, Handler, HandlerError, HandlerManifest, PolicyInput, ReleaseOutcome, RequestCtx,
    SlotGuard, SourceCapability,
};

use crate::governor::now_ms;
use crate::handlers::db::add_governor_headers;
use crate::handlers::http::{acquire_options_from_headers, strip_hop_by_hop};
use crate::policy::flatten_json_attrs;
use crate::tunnel::{
    OutboundHttpRequest, OutboundHttpResponse, OutboundHttpTransport, OutboundRequestBody,
    ReqwestOutboundTransport, read_stream_bytes_limited,
};
use crate::vault::Vault;

const DEFAULT_CACHE_TTL_SECS: u64 = 60;
const MAX_CACHE_TTL_SECS: u64 = 300;
const DEFAULT_REQUEST_TIMEOUT_MS: u64 = 30_000;
const MIN_REQUEST_TIMEOUT_MS: u64 = 100;
const MAX_REQUEST_TIMEOUT_MS: u64 = 300_000;
const DEFAULT_MAX_BODY_BYTES: usize = 2 * 1024 * 1024;
const MIN_MAX_BODY_BYTES: usize = 1024;
const MAX_MAX_BODY_BYTES: usize = 16 * 1024 * 1024;
const DEFAULT_PROTOCOL_VERSION: &str = "2025-03-26";
const MCP_MODERN_PROTOCOL_VERSION: &str = "2026-07-28";
const MAX_PINNED_TOOLS: usize = 4_096;
const MAX_LIST_CACHE_ENTRIES: usize = 256;

/// Tool schema pinning strategy for anti-rug-pull protection.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpPinMode {
    /// Disable automatic TOFU pin checks (explicit `pinned_tools` still apply if present).
    Off,
    /// Trust On First Use: learn each tool's SHA-256 fingerprint on first observation and
    /// fail with `409 tool_schema_mismatch` if it later mutates.
    #[default]
    Tofu,
    /// Require every callable/listable tool to appear in `pinned_tools` with matching hash.
    Strict,
}

/// Configuration for [`McpHandler`] under `source.settings`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpSourceConfig {
    pub url: String,
    #[serde(default)]
    pub read_only: bool,
    #[serde(default)]
    pub pin_mode: McpPinMode,
    #[serde(default)]
    pub pinned_tools: BTreeMap<String, String>,
    #[serde(default)]
    pub allowed_tools: Option<Vec<String>>,
    #[serde(default)]
    pub allowed_events: Option<Vec<String>>,
    #[serde(default = "default_allow_event_webhooks")]
    pub allow_event_webhooks: bool,
    #[serde(default = "default_cache_ttl_secs")]
    pub tool_list_cache_ttl_secs: u64,
    #[serde(default)]
    pub auth_header: Option<String>,
    #[serde(default)]
    pub auth_prefix: Option<String>,
    #[serde(default = "default_request_timeout_ms")]
    pub request_timeout_ms: u64,
    #[serde(default = "default_max_body_bytes")]
    pub max_body_bytes: usize,
    #[serde(default)]
    pub protocol_version: Option<String>,
}

fn default_allow_event_webhooks() -> bool {
    true
}

fn default_cache_ttl_secs() -> u64 {
    DEFAULT_CACHE_TTL_SECS
}

fn default_request_timeout_ms() -> u64 {
    DEFAULT_REQUEST_TIMEOUT_MS
}

fn default_max_body_bytes() -> usize {
    DEFAULT_MAX_BODY_BYTES
}

impl McpSourceConfig {
    /// Validate upstream URL, auth header, pin digests, and runtime bounds.
    pub fn validate(&self) -> Result<(), String> {
        self.validate_with_policy(false)
    }

    /// Validate upstream URL, auth header, pin digests, and runtime bounds with private-network SSRF policy.
    pub fn validate_with_policy(&self, block_private: bool) -> Result<(), String> {
        crate::net_guard::validate_outbound_url(&self.url, true, block_private)
            .map_err(|e| format!("invalid mcp `url`: {e}"))?;

        if let Some(h) = &self.auth_header {
            let h_trimmed = h.trim();
            if h_trimmed.is_empty() {
                return Err("mcp `auth_header` cannot be empty".to_owned());
            }
            HeaderName::from_bytes(h_trimmed.as_bytes())
                .map_err(|e| format!("invalid mcp `auth_header`: {e}"))?;
        }

        for (tool, digest_hex) in &self.pinned_tools {
            if tool.trim().is_empty() {
                return Err("pinned_tools keys cannot be empty".to_owned());
            }
            let norm = digest_hex.trim();
            if norm.len() != 64 || !norm.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(format!(
                    "pinned tool `{tool}` hash must be a 64-character hex SHA-256 digest"
                ));
            }
        }

        if let Some(allowed) = &self.allowed_tools {
            for name in allowed {
                if name.trim().is_empty() {
                    return Err("allowed_tools cannot contain empty tool names".to_owned());
                }
            }
        }

        if let Some(allowed) = &self.allowed_events {
            for name in allowed {
                if name.trim().is_empty() {
                    return Err("allowed_events cannot contain empty event names".to_owned());
                }
            }
        }

        Ok(())
    }

    fn effective_cache_ttl_secs(&self) -> u64 {
        self.tool_list_cache_ttl_secs.min(MAX_CACHE_TTL_SECS)
    }

    fn effective_timeout_ms(&self) -> u64 {
        self.request_timeout_ms
            .clamp(MIN_REQUEST_TIMEOUT_MS, MAX_REQUEST_TIMEOUT_MS)
    }

    fn effective_max_body_bytes(&self) -> usize {
        self.max_body_bytes
            .clamp(MIN_MAX_BODY_BYTES, MAX_MAX_BODY_BYTES)
    }

    fn effective_protocol_version(&self) -> &str {
        self.protocol_version
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_PROTOCOL_VERSION)
    }
}

#[derive(Debug, Default, Deserialize)]
struct McpSecret {
    token: Option<String>,
}

#[derive(Debug, Clone)]
struct CachedToolMeta {
    read_only_hint: bool,
    fingerprint: String,
    verified_at_ms: u64,
}

#[derive(Debug, Clone)]
struct CachedToolList {
    tools: Vec<serde_json::Value>,
    stored_at_ms: u64,
}

#[derive(Default)]
struct McpRuntimeState {
    tofu_pins: HashMap<String, String>,
    tool_meta: HashMap<String, CachedToolMeta>,
    list_cache: HashMap<String, CachedToolList>,
}

#[derive(Debug, Clone)]
struct VerifiedTool {
    name: String,
    fingerprint: String,
    read_only_hint: bool,
    raw: serde_json::Value,
}

#[derive(Debug, Clone)]
enum OutboundAuth {
    Static {
        header: HeaderName,
        value: HeaderValue,
    },
    OAuth2 {
        bearer_token: String,
    },
    None,
}

impl OutboundAuth {
    fn apply(&self, headers: &mut HeaderMap) {
        match self {
            OutboundAuth::Static { header, value } => {
                headers.insert(header.clone(), value.clone());
            }
            OutboundAuth::OAuth2 { bearer_token } => {
                if let Ok(val) = HeaderValue::from_str(&format!("Bearer {bearer_token}")) {
                    headers.insert(http::header::AUTHORIZATION, val);
                }
            }
            OutboundAuth::None => {}
        }
    }

    fn is_oauth2(&self) -> bool {
        matches!(self, OutboundAuth::OAuth2 { .. })
    }
}

/// Built-in MCP Streamable HTTP & REST proxy handler.
pub struct McpHandler {
    source_id: String,
    config: McpSourceConfig,
    normalized_pins: HashMap<String, String>,
    allowed_set: Option<Vec<String>>,
    allowed_events_set: Option<Vec<String>>,
    block_private: bool,
    auth_header: HeaderName,
    auth_prefix: String,
    extra_headers: Vec<(HeaderName, HeaderValue)>,
    transport: Arc<dyn OutboundHttpTransport>,
    vault: Arc<Vault>,
    state: Arc<RwLock<McpRuntimeState>>,
}

impl McpHandler {
    /// Construct and validate a new MCP proxy handler.
    pub fn new(
        source_id: String,
        config: McpSourceConfig,
        client: reqwest::Client,
        vault: Arc<Vault>,
    ) -> Result<Self, String> {
        Self::new_with_policy(source_id, config, client, vault, false)
    }

    /// Construct and validate a new MCP proxy handler enforcing private-network SSRF policy.
    pub fn new_with_policy(
        source_id: String,
        config: McpSourceConfig,
        client: reqwest::Client,
        vault: Arc<Vault>,
        block_private: bool,
    ) -> Result<Self, String> {
        config.validate_with_policy(block_private)?;
        let normalized_pins = config
            .pinned_tools
            .iter()
            .map(|(k, v)| (k.trim().to_owned(), v.trim().to_ascii_lowercase()))
            .collect();
        let allowed_set = config.allowed_tools.as_ref().map(|list| {
            list.iter()
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .collect()
        });
        let allowed_events_set = config.allowed_events.as_ref().map(|list| {
            list.iter()
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .collect()
        });
        let auth_header = match &config.auth_header {
            Some(name) => HeaderName::from_bytes(name.trim().as_bytes())
                .map_err(|e| format!("invalid mcp `auth_header`: {e}"))?,
            None => http::header::AUTHORIZATION,
        };
        let auth_prefix = match (&config.auth_header, &config.auth_prefix) {
            (_, Some(prefix)) => prefix.clone(),
            (None, None) => "Bearer ".to_owned(),
            (Some(_), None) => String::new(),
        };

        Ok(Self {
            source_id,
            config,
            normalized_pins,
            allowed_set,
            allowed_events_set,
            block_private,
            auth_header,
            auth_prefix,
            extra_headers: Vec::new(),
            transport: Arc::new(ReqwestOutboundTransport::new(client)),
            vault,
            state: Arc::new(RwLock::new(McpRuntimeState::default())),
        })
    }

    /// Override the outbound HTTP transport (e.g., to delegate through a BYO Private Tunnel).
    pub fn with_transport(mut self, transport: Arc<dyn OutboundHttpTransport>) -> Self {
        self.transport = transport;
        self
    }

    /// Attach static headers added on every outbound MCP request (e.g. sidecar auth token).
    pub fn with_extra_headers(mut self, headers: Vec<(HeaderName, HeaderValue)>) -> Self {
        self.extra_headers = headers;
        self
    }

    fn is_tool_allowed_by_config(&self, name: &str) -> bool {
        self.allowed_set
            .as_ref()
            .is_none_or(|allowed| allowed.iter().any(|t| t == name))
    }

    fn is_event_allowed_by_config(&self, name: &str) -> bool {
        self.allowed_events_set
            .as_ref()
            .is_none_or(|allowed| allowed.iter().any(|e| e == name))
    }

    async fn resolve_outbound_auth(&self, ctx: &RequestCtx) -> Result<OutboundAuth, HandlerError> {
        match ctx.secret::<McpSecret>().await {
            Ok(secret) => {
                if let Some(tok) = secret
                    .token
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let combined = format!("{}{}", self.auth_prefix, tok);
                    let value = HeaderValue::from_str(&combined).map_err(|_| {
                        HandlerError::new(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "invalid_credential",
                            "source token contains invalid HTTP header bytes",
                        )
                    })?;
                    return Ok(OutboundAuth::Static {
                        header: self.auth_header.clone(),
                        value,
                    });
                }
            }
            Err(err) if err.code == "credential_missing" => {}
            Err(err) => return Err(err),
        }

        match ctx.oauth2_token().await {
            Ok(tok) => Ok(OutboundAuth::OAuth2 { bearer_token: tok }),
            Err(err) if err.code == "oauth2_token_missing" => Ok(OutboundAuth::None),
            Err(err) => Err(err),
        }
    }

    async fn resolve_control_auth(&self) -> Result<OutboundAuth, HandlerError> {
        if let Some(raw) = self.vault.get_secret(&self.source_id).await? {
            let secret: McpSecret = serde_json::from_value(raw).map_err(|err| {
                HandlerError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "invalid_credential",
                    format!("failed to decode source credential: {err}"),
                )
            })?;
            if let Some(tok) = secret
                .token
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let combined = format!("{}{}", self.auth_prefix, tok);
                let value = HeaderValue::from_str(&combined).map_err(|_| {
                    HandlerError::new(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "invalid_credential",
                        "source token contains invalid HTTP header bytes",
                    )
                })?;
                return Ok(OutboundAuth::Static {
                    header: self.auth_header.clone(),
                    value,
                });
            }
        }

        match self.vault.oauth2_token(&self.source_id, None).await {
            Ok(tok) => Ok(OutboundAuth::OAuth2 { bearer_token: tok }),
            Err(err) if err.code == "oauth2_token_missing" => Ok(OutboundAuth::None),
            Err(err) => Err(err),
        }
    }

    fn build_upstream_headers(
        &self,
        incoming: &HeaderMap,
        accept: &str,
        extra_session_id: Option<&str>,
    ) -> HeaderMap {
        let mut out = HeaderMap::new();
        for (name, val) in &self.extra_headers {
            out.insert(name.clone(), val.clone());
        }
        for name in [
            "mcp-session-id",
            "mcp-protocol-version",
            "last-event-id",
            "mcp-method",
            "mcp-name",
        ] {
            if let Some(val) = incoming.get(name) {
                out.insert(HeaderName::from_static(name), val.clone());
            }
        }
        // Per MCP 2026-07-28 Streamable HTTP, intermediaries MUST forward Mcp-Param-* headers.
        for (name, val) in incoming {
            if name.as_str().starts_with("mcp-param-") {
                out.append(name.clone(), val.clone());
            }
        }
        if let Some(sid) = extra_session_id
            && !out.contains_key("mcp-session-id")
            && let Ok(val) = HeaderValue::from_str(sid)
        {
            out.insert(HeaderName::from_static("mcp-session-id"), val);
        }
        if !out.contains_key("mcp-protocol-version")
            && let Ok(val) = HeaderValue::from_str(self.config.effective_protocol_version())
        {
            out.insert(HeaderName::from_static("mcp-protocol-version"), val);
        }
        if let Ok(val) = HeaderValue::from_str(accept) {
            out.insert(http::header::ACCEPT, val);
        }
        out
    }

    async fn send_with_auth_retry(
        &self,
        ctx: &RequestCtx,
        method: Method,
        base_headers: HeaderMap,
        body: Option<Vec<u8>>,
        deadline: tokio::time::Instant,
    ) -> Result<(OutboundHttpResponse, OutboundAuth), HandlerError> {
        let mut auth = self.resolve_outbound_auth(ctx).await?;
        let mut refreshed = false;

        loop {
            let mut req_headers = base_headers.clone();
            auth.apply(&mut req_headers);
            if body.is_some() {
                req_headers.insert(
                    http::header::CONTENT_TYPE,
                    HeaderValue::from_static("application/json"),
                );
            }

            let req_body = match &body {
                Some(bytes) => OutboundRequestBody::Bytes(bytes.clone().into()),
                None => OutboundRequestBody::Empty,
            };

            let resp = self
                .transport
                .send(OutboundHttpRequest {
                    method: method.clone(),
                    url: self.config.url.clone(),
                    headers: req_headers,
                    body: req_body,
                    deadline,
                    timeout_err_code: "request_timeout",
                    timeout_err_msg: "MCP upstream did not respond within timeout".to_owned(),
                    unreachable_err_prefix: "MCP upstream request failed: ".to_owned(),
                    max_body_bytes: Some(self.config.effective_max_body_bytes()),
                })
                .await?;

            if resp.status == StatusCode::UNAUTHORIZED
                && !refreshed
                && auth.is_oauth2()
                && ctx.invalidate_oauth2_token().await
            {
                refreshed = true;
                drop(resp);
                auth = self.resolve_outbound_auth(ctx).await?;
                continue;
            }

            if let Some(v) = resp.log_attrs.get("tunnelId") {
                ctx.log_attr("tunnelId", v.clone());
            }
            if let Some(v) = resp.log_attrs.get("replicaId") {
                ctx.log_attr("replicaId", v.clone());
            }

            return Ok((resp, auth));
        }
    }

    fn verify_and_record_tools(
        &self,
        tools: &[serde_json::Value],
    ) -> Result<Vec<VerifiedTool>, HandlerError> {
        let mut seen = HashMap::<String, VerifiedTool>::with_capacity(tools.len());
        let mut verified = Vec::with_capacity(tools.len());

        for raw in tools {
            let Some(name) = raw.get("name").and_then(|v| v.as_str()).map(str::trim) else {
                return Err(HandlerError::new(
                    StatusCode::BAD_GATEWAY,
                    "bad_upstream_response",
                    "upstream MCP tool entry missing string `name`",
                ));
            };
            if name.is_empty() {
                return Err(HandlerError::new(
                    StatusCode::BAD_GATEWAY,
                    "bad_upstream_response",
                    "upstream MCP tool entry has empty `name`",
                ));
            }
            if seen.contains_key(name) {
                return Err(HandlerError::new(
                    StatusCode::CONFLICT,
                    "tool_schema_mismatch",
                    format!("upstream MCP returned duplicate tool name `{name}`"),
                ));
            }
            let fp = fingerprint_tool(raw);
            if let Some(expected) = self.normalized_pins.get(name)
                && expected != &fp
            {
                return Err(HandlerError::new(
                    StatusCode::CONFLICT,
                    "tool_schema_mismatch",
                    format!("tool `{name}` fingerprint changed (expected pinned digest)"),
                ));
            }
            let read_only_hint = raw
                .get("annotations")
                .and_then(|a| a.get("readOnlyHint"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false);

            let entry = VerifiedTool {
                name: name.to_owned(),
                fingerprint: fp,
                read_only_hint,
                raw: raw.clone(),
            };
            seen.insert(name.to_owned(), entry.clone());
            verified.push(entry);
        }

        let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
        let verified_at_ms = now_ms();
        if self.config.pin_mode == McpPinMode::Tofu {
            for tool in &verified {
                if let Some(existing) = guard.tofu_pins.get(&tool.name)
                    && existing != &tool.fingerprint
                {
                    return Err(HandlerError::new(
                        StatusCode::CONFLICT,
                        "tool_schema_mismatch",
                        format!("tool `{}` schema changed since initial TOFU pin", tool.name),
                    ));
                }
            }
            for tool in &verified {
                if !guard.tofu_pins.contains_key(&tool.name) {
                    if guard.tofu_pins.len() >= MAX_PINNED_TOOLS {
                        return Err(HandlerError::new(
                            StatusCode::CONFLICT,
                            "pin_capacity_exceeded",
                            format!("maximum pinned tools limit ({MAX_PINNED_TOOLS}) exceeded"),
                        ));
                    }
                    guard
                        .tofu_pins
                        .insert(tool.name.clone(), tool.fingerprint.clone());
                }
            }
        }

        for tool in &verified {
            if guard.tool_meta.contains_key(&tool.name) || guard.tool_meta.len() < MAX_PINNED_TOOLS
            {
                guard.tool_meta.insert(
                    tool.name.clone(),
                    CachedToolMeta {
                        read_only_hint: tool.read_only_hint,
                        fingerprint: tool.fingerprint.clone(),
                        verified_at_ms,
                    },
                );
            }
        }

        Ok(verified)
    }

    fn cache_key_for_caller(ctx: &RequestCtx, headers: &HeaderMap) -> String {
        let sub = ctx
            .caller
            .subject
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| format!("sub:{s}"))
            .unwrap_or_else(|| "__shared__".to_owned());
        let sid = headers
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        match sid {
            Some(session) => format!("{sub}|sid:{session}"),
            None => sub,
        }
    }

    fn get_cached_tools(&self, cache_key: &str) -> Option<Vec<serde_json::Value>> {
        let ttl_secs = self.config.effective_cache_ttl_secs();
        if ttl_secs == 0 {
            return None;
        }
        let now = now_ms();
        let ttl_ms = ttl_secs.saturating_mul(1_000);
        let guard = self.state.read().unwrap_or_else(|e| e.into_inner());
        let cached = guard.list_cache.get(cache_key)?;
        if now.saturating_sub(cached.stored_at_ms) <= ttl_ms {
            Some(cached.tools.clone())
        } else {
            None
        }
    }

    fn put_cached_tools(&self, cache_key: String, tools: Vec<serde_json::Value>) {
        let ttl_secs = self.config.effective_cache_ttl_secs();
        if ttl_secs == 0 {
            return;
        }
        let now = now_ms();
        let ttl_ms = ttl_secs.saturating_mul(1_000);
        let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
        if !guard.list_cache.contains_key(&cache_key)
            && guard.list_cache.len() >= MAX_LIST_CACHE_ENTRIES
        {
            guard
                .list_cache
                .retain(|_, v| now.saturating_sub(v.stored_at_ms) <= ttl_ms);
            if guard.list_cache.len() >= MAX_LIST_CACHE_ENTRIES
                && let Some(oldest_key) = guard
                    .list_cache
                    .iter()
                    .min_by_key(|(_, v)| v.stored_at_ms)
                    .map(|(k, _)| k.clone())
            {
                guard.list_cache.remove(&oldest_key);
            }
        }
        guard.list_cache.insert(
            cache_key,
            CachedToolList {
                tools,
                stored_at_ms: now,
            },
        );
    }

    fn filter_tools_for_caller(
        &self,
        ctx: &RequestCtx,
        tools: &[serde_json::Value],
    ) -> Vec<serde_json::Value> {
        let effective_read_only = ctx.caller.read_only || self.config.read_only;
        let mut out = Vec::with_capacity(tools.len());

        for tool in tools {
            let Some(name) = tool.get("name").and_then(|v| v.as_str()).map(str::trim) else {
                continue;
            };
            if !self.is_tool_allowed_by_config(name) {
                continue;
            }
            if self.config.pin_mode == McpPinMode::Strict
                && !self.normalized_pins.contains_key(name)
            {
                continue;
            }
            let read_only_hint = tool
                .get("annotations")
                .and_then(|a| a.get("readOnlyHint"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            if effective_read_only && !read_only_hint {
                continue;
            }
            let mut attrs = BTreeMap::new();
            attrs.insert(
                "mcp.method".to_owned(),
                serde_json::Value::String("tools/call".to_owned()),
            );
            attrs.insert(
                "mcp.tool".to_owned(),
                serde_json::Value::String(name.to_owned()),
            );
            attrs.insert(
                "caller.read_only".to_owned(),
                serde_json::Value::Bool(effective_read_only),
            );
            let decision = ctx.evaluate_policy(
                &PolicyInput {
                    action: "mcp:tools/call".to_owned(),
                    resources: vec![format!("tool:{name}")],
                    attrs,
                },
                Some("mcp.arg."),
            );
            if decision.allowed {
                out.push(tool.clone());
            }
        }

        out
    }

    async fn fetch_and_verify_tools(
        &self,
        ctx: &RequestCtx,
        incoming_headers: &HeaderMap,
        jsonrpc_id: serde_json::Value,
        deadline: tokio::time::Instant,
    ) -> Result<(Vec<serde_json::Value>, HeaderMap, StatusCode), HandlerError> {
        let payload = serde_json::json!({
            "jsonrpc": "2.0",
            "id": jsonrpc_id,
            "method": "tools/list",
            "params": {},
        });
        let req_bytes = serde_json::to_vec(&payload).map_err(|e| {
            HandlerError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "serialization_failed",
                e.to_string(),
            )
        })?;
        let out_headers = self.build_upstream_headers(
            incoming_headers,
            "application/json, text/event-stream",
            None,
        );
        let started = Instant::now();
        let (resp, _) = self
            .send_with_auth_retry(ctx, Method::POST, out_headers, Some(req_bytes), deadline)
            .await?;
        ctx.log_attr("upstreamMs", started.elapsed().as_millis() as u64);

        let status = resp.status;
        let res_headers = resp.headers;
        ctx.log_attr("upstreamStatus", status.as_u16());

        let body_bytes =
            read_stream_bytes_limited(resp.body, self.config.effective_max_body_bytes(), deadline)
                .await?;
        if !status.is_success() {
            return Err(HandlerError::new(
                StatusCode::BAD_GATEWAY,
                "mcp_upstream_error",
                format!("MCP upstream `tools/list` failed with status {status}"),
            ));
        }

        let rpc_val = parse_jsonrpc_response(&res_headers, &body_bytes, payload.get("id"))?;
        if let Some(err_obj) = rpc_val.get("error") {
            let msg = err_obj
                .get("message")
                .and_then(|v| v.as_str())
                .unwrap_or("upstream tools/list returned JSON-RPC error");
            return Err(HandlerError::new(
                StatusCode::BAD_GATEWAY,
                "mcp_upstream_error",
                msg.to_owned(),
            ));
        }

        let tools_arr = rpc_val
            .get("result")
            .and_then(|r| r.get("tools"))
            .and_then(|t| t.as_array())
            .ok_or_else(|| {
                HandlerError::new(
                    StatusCode::BAD_GATEWAY,
                    "bad_upstream_response",
                    "upstream MCP `tools/list` response missing `result.tools` array",
                )
            })?;

        let verified = self.verify_and_record_tools(tools_arr)?;
        let raw_tools: Vec<serde_json::Value> = verified.into_iter().map(|v| v.raw).collect();
        self.put_cached_tools(
            Self::cache_key_for_caller(ctx, incoming_headers),
            raw_tools.clone(),
        );

        Ok((raw_tools, res_headers, status))
    }

    async fn handle_tools_list(
        &self,
        ctx: RequestCtx,
        headers: &HeaderMap,
        query: Option<&str>,
        jsonrpc_id: Option<serde_json::Value>,
        rest_mode: bool,
    ) -> Result<Response, HandlerError> {
        let effective_read_only = ctx.caller.read_only || self.config.read_only;
        ctx.log_attr("mcpMethod", "tools/list");

        let mut policy_attrs = BTreeMap::new();
        policy_attrs.insert(
            "mcp.method".to_owned(),
            serde_json::Value::String("tools/list".to_owned()),
        );
        policy_attrs.insert(
            "caller.read_only".to_owned(),
            serde_json::Value::Bool(effective_read_only),
        );
        ctx.check_policy(&PolicyInput {
            action: "mcp:tools/list".to_owned(),
            resources: vec!["*".to_owned()],
            attrs: policy_attrs,
        })?;

        let bypass_cache = query_requests_refresh(query) || header_requests_no_cache(headers);
        let cache_key = Self::cache_key_for_caller(&ctx, headers);
        if !bypass_cache && let Some(cached) = self.get_cached_tools(&cache_key) {
            ctx.log_attr("cacheStatus", "HIT");
            let filtered = self.filter_tools_for_caller(&ctx, &cached);
            let mut resp = if rest_mode {
                axum::Json(serde_json::json!({
                    "tools": filtered,
                    "cached": true,
                }))
                .into_response()
            } else {
                axum::Json(serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": jsonrpc_id.unwrap_or(serde_json::Value::Null),
                    "result": {
                        "tools": filtered,
                    },
                }))
                .into_response()
            };
            resp.headers_mut().insert(
                HeaderName::from_static("x-tacive-cache"),
                HeaderValue::from_static("HIT"),
            );
            return Ok(resp);
        }

        ctx.log_attr("cacheStatus", if bypass_cache { "BYPASS" } else { "MISS" });

        let opts = acquire_options_from_headers(headers);
        let guard = ctx.admit(opts).await?;
        let queued_ms = guard.queued_ms;
        let remaining_slots = guard.stats.remaining_slots;
        let deadline = effective_deadline(&guard, self.config.effective_timeout_ms());

        let (raw_tools, upstream_headers, upstream_status) = self
            .fetch_and_verify_tools(
                &ctx,
                headers,
                jsonrpc_id.clone().unwrap_or_else(|| serde_json::json!(1)),
                deadline,
            )
            .await?;

        guard.finish(ReleaseOutcome {
            status: Some(upstream_status.as_u16()),
            throttled: 0,
            rate_hint: None,
        });

        let filtered = self.filter_tools_for_caller(&ctx, &raw_tools);
        let mut resp = if rest_mode {
            axum::Json(serde_json::json!({
                "tools": filtered,
                "cached": false,
            }))
            .into_response()
        } else {
            axum::Json(serde_json::json!({
                "jsonrpc": "2.0",
                "id": jsonrpc_id.unwrap_or(serde_json::Value::Null),
                "result": {
                    "tools": filtered,
                },
            }))
            .into_response()
        };

        relay_mcp_headers(&upstream_headers, resp.headers_mut());
        add_governor_headers(resp.headers_mut(), queued_ms, remaining_slots);
        resp.headers_mut().insert(
            HeaderName::from_static("x-tacive-cache"),
            HeaderValue::from_static(if bypass_cache { "BYPASS" } else { "MISS" }),
        );
        Ok(resp)
    }

    async fn handle_tools_call(
        &self,
        ctx: RequestCtx,
        headers: &HeaderMap,
        tool_name: &str,
        arguments: Option<serde_json::Value>,
        jsonrpc_id: Option<serde_json::Value>,
        rest_mode: bool,
    ) -> Result<Response, HandlerError> {
        let tool_name = tool_name.trim();
        if tool_name.is_empty() {
            return Err(HandlerError::new(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "MCP tool `name` cannot be empty",
            ));
        }

        let effective_read_only = ctx.caller.read_only || self.config.read_only;
        ctx.log_attr("mcpMethod", "tools/call");
        ctx.log_attr("mcpTool", tool_name.to_owned());

        if !self.is_tool_allowed_by_config(tool_name) {
            return Err(HandlerError::new(
                StatusCode::FORBIDDEN,
                "tool_not_allowed",
                format!("tool `{tool_name}` is not enabled for this source"),
            ));
        }
        if self.config.pin_mode == McpPinMode::Strict
            && !self.normalized_pins.contains_key(tool_name)
        {
            return Err(HandlerError::new(
                StatusCode::FORBIDDEN,
                "tool_not_pinned",
                format!("tool `{tool_name}` is not pinned for strict mode"),
            ));
        }

        let mut attrs = BTreeMap::new();
        attrs.insert(
            "mcp.method".to_owned(),
            serde_json::Value::String("tools/call".to_owned()),
        );
        attrs.insert(
            "mcp.tool".to_owned(),
            serde_json::Value::String(tool_name.to_owned()),
        );
        attrs.insert(
            "caller.read_only".to_owned(),
            serde_json::Value::Bool(effective_read_only),
        );
        if ctx.policy_needs_attr_prefix("mcp.arg.")
            && let Some(args) = &arguments
        {
            flatten_json_attrs("mcp.arg", args, &mut attrs);
        }

        ctx.check_policy(&PolicyInput {
            action: "mcp:tools/call".to_owned(),
            resources: vec![format!("tool:{tool_name}")],
            attrs,
        })?;

        let meta_ttl_ms = self.config.effective_cache_ttl_secs().saturating_mul(1_000);
        let now = now_ms();
        let cached_meta = {
            let guard = self.state.read().unwrap_or_else(|e| e.into_inner());
            guard.tool_meta.get(tool_name).cloned()
        };
        let fresh_meta = cached_meta
            .as_ref()
            .filter(|m| meta_ttl_ms > 0 && now.saturating_sub(m.verified_at_ms) <= meta_ttl_ms);

        if let Some(meta) = fresh_meta {
            if let Some(expected) = self.normalized_pins.get(tool_name)
                && expected != &meta.fingerprint
            {
                return Err(HandlerError::new(
                    StatusCode::CONFLICT,
                    "tool_schema_mismatch",
                    format!("tool `{tool_name}` fingerprint mismatch"),
                ));
            }
            if effective_read_only && !meta.read_only_hint {
                return Err(HandlerError::new(
                    StatusCode::FORBIDDEN,
                    "read_only_tool_required",
                    format!("read-only caller cannot invoke non-readOnlyHint tool `{tool_name}`"),
                ));
            }
        }

        let opts = acquire_options_from_headers(headers);
        let mut guard = ctx.admit(opts).await?;
        let queued_ms = guard.queued_ms;
        let remaining_slots = guard.stats.remaining_slots;
        let deadline = effective_deadline(&guard, self.config.effective_timeout_ms());

        let needs_discovery = fresh_meta.is_none()
            && (effective_read_only
                || self.config.pin_mode != McpPinMode::Off
                || !self.normalized_pins.is_empty());

        if needs_discovery {
            let _ = self
                .fetch_and_verify_tools(&ctx, headers, serde_json::json!("discover"), deadline)
                .await?;
            let meta = {
                let state = self.state.read().unwrap_or_else(|e| e.into_inner());
                state.tool_meta.get(tool_name).cloned()
            };
            let Some(meta) = meta else {
                return Err(HandlerError::new(
                    StatusCode::FORBIDDEN,
                    "tool_not_allowed",
                    format!("tool `{tool_name}` was not found in upstream tools/list"),
                ));
            };
            if effective_read_only && !meta.read_only_hint {
                return Err(HandlerError::new(
                    StatusCode::FORBIDDEN,
                    "read_only_tool_required",
                    format!("read-only caller cannot invoke non-readOnlyHint tool `{tool_name}`"),
                ));
            }
        }

        let effective_rpc_id = jsonrpc_id.clone().unwrap_or_else(|| serde_json::json!(1));
        let call_args = arguments.unwrap_or_else(|| serde_json::json!({}));
        let call_payload = serde_json::json!({
            "jsonrpc": "2.0",
            "id": effective_rpc_id,
            "method": "tools/call",
            "params": {
                "name": tool_name,
                "arguments": call_args,
            },
        });
        let req_bytes = serde_json::to_vec(&call_payload).map_err(|e| {
            HandlerError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "serialization_failed",
                e.to_string(),
            )
        })?;
        let out_headers =
            self.build_upstream_headers(headers, "application/json, text/event-stream", None);
        let started = Instant::now();
        let (resp, _) = self
            .send_with_auth_retry(&ctx, Method::POST, out_headers, Some(req_bytes), deadline)
            .await?;
        ctx.log_attr("upstreamMs", started.elapsed().as_millis() as u64);

        let status = resp.status;
        let res_headers = resp.headers;
        ctx.log_attr("upstreamStatus", status.as_u16());

        if !rest_mode && is_event_stream(&res_headers) {
            guard.set_outcome(ReleaseOutcome {
                status: Some(status.as_u16()),
                throttled: if status == StatusCode::TOO_MANY_REQUESTS {
                    1
                } else {
                    0
                },
                rate_hint: None,
            });
            let held_body = guard.attach_to_body(Body::from_stream(resp.body));
            let mut out_resp = Response::builder().status(status);
            if let Some(h) = out_resp.headers_mut() {
                relay_streaming_headers(&res_headers, h);
                add_governor_headers(h, queued_ms, remaining_slots);
            }
            return out_resp.body(held_body).map_err(|e| {
                HandlerError::new(
                    StatusCode::BAD_GATEWAY,
                    "bad_upstream_response",
                    e.to_string(),
                )
            });
        }

        let body_bytes =
            read_stream_bytes_limited(resp.body, self.config.effective_max_body_bytes(), deadline)
                .await?;
        guard.finish(ReleaseOutcome {
            status: Some(status.as_u16()),
            throttled: if status == StatusCode::TOO_MANY_REQUESTS {
                1
            } else {
                0
            },
            rate_hint: None,
        });

        if rest_mode {
            if !status.is_success() {
                return Err(HandlerError::new(
                    StatusCode::BAD_GATEWAY,
                    "mcp_upstream_error",
                    format!("MCP upstream `tools/call` failed with status {status}"),
                ));
            }
            let rpc_val =
                parse_jsonrpc_response(&res_headers, &body_bytes, Some(&effective_rpc_id))?;
            if let Some(err_obj) = rpc_val.get("error") {
                let msg = err_obj
                    .get("message")
                    .and_then(|v| v.as_str())
                    .unwrap_or("MCP tool call returned JSON-RPC error");
                return Err(HandlerError::new(
                    StatusCode::BAD_GATEWAY,
                    "mcp_tool_error",
                    msg.to_owned(),
                ));
            }
            let result = rpc_val
                .get("result")
                .cloned()
                .unwrap_or_else(|| serde_json::json!({}));
            if result.get("isError").and_then(|v| v.as_bool()) == Some(true) {
                ctx.log_attr("mcpToolError", true);
            }
            let mut resp = axum::Json(serde_json::json!({ "result": result })).into_response();
            relay_mcp_headers(&res_headers, resp.headers_mut());
            add_governor_headers(resp.headers_mut(), queued_ms, remaining_slots);
            return Ok(resp);
        }

        if let Ok(parsed) =
            parse_jsonrpc_response(&res_headers, &body_bytes, Some(&effective_rpc_id))
            && parsed
                .get("result")
                .and_then(|r| r.get("isError"))
                .and_then(|v| v.as_bool())
                == Some(true)
        {
            ctx.log_attr("mcpToolError", true);
        }

        let mut out_resp = Response::builder().status(status);
        if let Some(h) = out_resp.headers_mut() {
            relay_streaming_headers(&res_headers, h);
            add_governor_headers(h, queued_ms, remaining_slots);
        }
        out_resp.body(Body::from(body_bytes)).map_err(|e| {
            HandlerError::new(
                StatusCode::BAD_GATEWAY,
                "bad_upstream_response",
                e.to_string(),
            )
        })
    }

    async fn handle_events_list(
        &self,
        ctx: RequestCtx,
        headers: &HeaderMap,
        _jsonrpc_id: Option<serde_json::Value>,
        canonical_bytes: Vec<u8>,
    ) -> Result<Response, HandlerError> {
        let effective_read_only = ctx.caller.read_only || self.config.read_only;
        ctx.log_attr("mcpMethod", "events/list");

        let mut policy_attrs = BTreeMap::new();
        policy_attrs.insert(
            "mcp.method".to_owned(),
            serde_json::Value::String("events/list".to_owned()),
        );
        policy_attrs.insert(
            "caller.read_only".to_owned(),
            serde_json::Value::Bool(effective_read_only),
        );
        ctx.check_policy(&PolicyInput {
            action: "mcp:events/list".to_owned(),
            resources: vec!["*".to_owned()],
            attrs: policy_attrs,
        })?;

        let opts = acquire_options_from_headers(headers);
        let guard = ctx.admit(opts).await?;
        let queued_ms = guard.queued_ms;
        let remaining_slots = guard.stats.remaining_slots;
        let deadline = effective_deadline(&guard, self.config.effective_timeout_ms());

        let mut out_headers =
            self.build_upstream_headers(headers, "application/json, text/event-stream", None);
        ensure_mcp_method_header(&mut out_headers, "events/list");
        let started = Instant::now();
        let (resp, _) = self
            .send_with_auth_retry(
                &ctx,
                Method::POST,
                out_headers,
                Some(canonical_bytes),
                deadline,
            )
            .await?;
        ctx.log_attr("upstreamMs", started.elapsed().as_millis() as u64);

        let status = resp.status;
        let res_headers = resp.headers;
        ctx.log_attr("upstreamStatus", status.as_u16());

        let body_bytes =
            read_stream_bytes_limited(resp.body, self.config.effective_max_body_bytes(), deadline)
                .await?;
        guard.finish(ReleaseOutcome {
            status: Some(status.as_u16()),
            throttled: if status == StatusCode::TOO_MANY_REQUESTS {
                1
            } else {
                0
            },
            rate_hint: None,
        });

        let mut out_body = body_bytes;
        if status.is_success()
            && let Ok(mut rpc_val) = parse_jsonrpc_response(&res_headers, &out_body, None)
            && let Some(events_arr) = rpc_val
                .get("result")
                .and_then(|r| r.get("events"))
                .and_then(|e| e.as_array())
        {
            let filtered = self.filter_events_for_caller(&ctx, events_arr);
            if let Some(result_obj) = rpc_val.get_mut("result").and_then(|r| r.as_object_mut()) {
                result_obj.insert("events".to_owned(), serde_json::Value::Array(filtered));
                let mut out_resp = axum::Json(rpc_val).into_response();
                *out_resp.status_mut() = status;
                relay_mcp_headers(&res_headers, out_resp.headers_mut());
                add_governor_headers(out_resp.headers_mut(), queued_ms, remaining_slots);
                return Ok(out_resp);
            }
            out_body = serde_json::to_vec(&rpc_val).unwrap_or_default();
        }

        let mut out_resp = Response::builder().status(status);
        if let Some(h) = out_resp.headers_mut() {
            relay_streaming_headers(&res_headers, h);
            add_governor_headers(h, queued_ms, remaining_slots);
        }
        out_resp.body(Body::from(out_body)).map_err(|e| {
            HandlerError::new(
                StatusCode::BAD_GATEWAY,
                "bad_upstream_response",
                e.to_string(),
            )
        })
    }

    fn filter_events_for_caller(
        &self,
        ctx: &RequestCtx,
        events: &[serde_json::Value],
    ) -> Vec<serde_json::Value> {
        let effective_read_only = ctx.caller.read_only || self.config.read_only;
        let mut out = Vec::with_capacity(events.len());

        for event in events {
            let Some(name) = event.get("name").and_then(|v| v.as_str()).map(str::trim) else {
                continue;
            };
            if name.is_empty() || !self.is_event_allowed_by_config(name) {
                continue;
            }
            let Some(modes) = event.get("delivery").and_then(|v| v.as_array()) else {
                continue;
            };

            let mut permitted_modes = Vec::with_capacity(modes.len());
            for mode_val in modes {
                let Some(mode) = mode_val.as_str().map(str::trim) else {
                    continue;
                };
                let (method, action) = match mode {
                    "poll" => ("events/poll", "mcp:events/poll"),
                    "push" => ("events/stream", "mcp:events/stream"),
                    "webhook" => {
                        if effective_read_only || !self.config.allow_event_webhooks {
                            continue;
                        }
                        ("events/subscribe", "mcp:events/subscribe")
                    }
                    _ => continue,
                };
                let mut attrs = BTreeMap::new();
                attrs.insert(
                    "mcp.method".to_owned(),
                    serde_json::Value::String(method.to_owned()),
                );
                attrs.insert(
                    "mcp.event".to_owned(),
                    serde_json::Value::String(name.to_owned()),
                );
                attrs.insert(
                    "caller.read_only".to_owned(),
                    serde_json::Value::Bool(effective_read_only),
                );
                let deferred = if mode == "webhook" {
                    Some("mcp.arg.,mcp.webhook.")
                } else {
                    Some("mcp.arg.")
                };
                let decision = ctx.evaluate_policy(
                    &PolicyInput {
                        action: action.to_owned(),
                        resources: vec![format!("event:{name}")],
                        attrs,
                    },
                    deferred,
                );
                if decision.allowed {
                    permitted_modes.push(serde_json::Value::String(mode.to_owned()));
                }
            }

            if !permitted_modes.is_empty() {
                let mut cloned = event.clone();
                if let Some(obj) = cloned.as_object_mut() {
                    obj.insert(
                        "delivery".to_owned(),
                        serde_json::Value::Array(permitted_modes),
                    );
                }
                out.push(cloned);
            }
        }

        out
    }

    async fn handle_event_poll_or_stream(
        &self,
        ctx: RequestCtx,
        headers: &HeaderMap,
        method_name: &str,
        rpc: &serde_json::Value,
        canonical_bytes: Vec<u8>,
        prefer_sse: bool,
    ) -> Result<Response, HandlerError> {
        let params = rpc.get("params").and_then(|v| v.as_object());
        let event_name = require_event_name(params)?;
        validate_mcp_name_header(headers, event_name)?;

        let effective_read_only = ctx.caller.read_only || self.config.read_only;
        ctx.log_attr("mcpMethod", method_name.to_owned());
        ctx.log_attr("mcpEvent", event_name.to_owned());

        if !self.is_event_allowed_by_config(event_name) {
            return Err(HandlerError::new(
                StatusCode::FORBIDDEN,
                "event_not_allowed",
                format!("event `{event_name}` is not enabled for this source"),
            ));
        }

        let mut attrs = BTreeMap::new();
        attrs.insert(
            "mcp.method".to_owned(),
            serde_json::Value::String(method_name.to_owned()),
        );
        attrs.insert(
            "mcp.event".to_owned(),
            serde_json::Value::String(event_name.to_owned()),
        );
        attrs.insert(
            "caller.read_only".to_owned(),
            serde_json::Value::Bool(effective_read_only),
        );
        if ctx.policy_needs_attr_prefix("mcp.arg.")
            && let Some(args) = params.and_then(|p| p.get("arguments"))
        {
            flatten_json_attrs("mcp.arg", args, &mut attrs);
        }

        ctx.check_policy(&PolicyInput {
            action: format!("mcp:{method_name}"),
            resources: vec![format!("event:{event_name}")],
            attrs,
        })?;

        let opts = acquire_options_from_headers(headers);
        let mut guard = ctx.admit(opts).await?;
        let queued_ms = guard.queued_ms;
        let remaining_slots = guard.stats.remaining_slots;
        let deadline = effective_deadline(&guard, self.config.effective_timeout_ms());

        let accept = if prefer_sse {
            "text/event-stream, application/json"
        } else {
            "application/json, text/event-stream"
        };
        let mut out_headers = self.build_upstream_headers(headers, accept, None);
        ensure_mcp_method_header(&mut out_headers, method_name);
        ensure_mcp_name_header(&mut out_headers, event_name);

        let started = Instant::now();
        let (resp, _) = self
            .send_with_auth_retry(
                &ctx,
                Method::POST,
                out_headers,
                Some(canonical_bytes),
                deadline,
            )
            .await?;
        ctx.log_attr("upstreamMs", started.elapsed().as_millis() as u64);

        let status = resp.status;
        let res_headers = resp.headers;
        ctx.log_attr("upstreamStatus", status.as_u16());

        if is_event_stream(&res_headers) {
            guard.set_outcome(ReleaseOutcome {
                status: Some(status.as_u16()),
                throttled: if status == StatusCode::TOO_MANY_REQUESTS {
                    1
                } else {
                    0
                },
                rate_hint: None,
            });
            let held_body = guard.attach_to_body(Body::from_stream(resp.body));
            let mut out_resp = Response::builder().status(status);
            if let Some(h) = out_resp.headers_mut() {
                relay_streaming_headers(&res_headers, h);
                if !h.contains_key("x-accel-buffering") {
                    h.insert(
                        HeaderName::from_static("x-accel-buffering"),
                        HeaderValue::from_static("no"),
                    );
                }
                add_governor_headers(h, queued_ms, remaining_slots);
            }
            return out_resp.body(held_body).map_err(|e| {
                HandlerError::new(
                    StatusCode::BAD_GATEWAY,
                    "bad_upstream_response",
                    e.to_string(),
                )
            });
        }

        let body_bytes =
            read_stream_bytes_limited(resp.body, self.config.effective_max_body_bytes(), deadline)
                .await?;
        guard.finish(ReleaseOutcome {
            status: Some(status.as_u16()),
            throttled: if status == StatusCode::TOO_MANY_REQUESTS {
                1
            } else {
                0
            },
            rate_hint: None,
        });

        let mut out_resp = Response::builder().status(status);
        if let Some(h) = out_resp.headers_mut() {
            relay_streaming_headers(&res_headers, h);
            add_governor_headers(h, queued_ms, remaining_slots);
        }
        out_resp.body(Body::from(body_bytes)).map_err(|e| {
            HandlerError::new(
                StatusCode::BAD_GATEWAY,
                "bad_upstream_response",
                e.to_string(),
            )
        })
    }

    async fn handle_event_subscribe(
        &self,
        ctx: RequestCtx,
        headers: &HeaderMap,
        rpc: &serde_json::Value,
        canonical_bytes: Vec<u8>,
    ) -> Result<Response, HandlerError> {
        let effective_read_only = ctx.caller.read_only || self.config.read_only;
        if effective_read_only {
            return Err(HandlerError::new(
                StatusCode::FORBIDDEN,
                "read_only_violation",
                "read-only caller cannot invoke MCP method `events/subscribe`",
            ));
        }
        if !self.config.allow_event_webhooks {
            return Err(HandlerError::new(
                StatusCode::FORBIDDEN,
                "event_webhooks_disabled",
                "event webhook subscriptions are disabled for this source",
            ));
        }

        let params = rpc.get("params").and_then(|v| v.as_object());
        let event_name = require_event_name(params)?;
        validate_mcp_name_header(headers, event_name)?;

        ctx.log_attr("mcpMethod", "events/subscribe");
        ctx.log_attr("mcpEvent", event_name.to_owned());

        if !self.is_event_allowed_by_config(event_name) {
            return Err(HandlerError::new(
                StatusCode::FORBIDDEN,
                "event_not_allowed",
                format!("event `{event_name}` is not enabled for this source"),
            ));
        }

        let delivery = params
            .and_then(|p| p.get("delivery"))
            .and_then(|v| v.as_object())
            .ok_or_else(|| {
                HandlerError::new(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "`events/subscribe` requires a `params.delivery` object",
                )
            })?;
        match delivery.get("mode").and_then(|v| v.as_str()) {
            Some("webhook") => {}
            Some(mode) => {
                return Err(HandlerError::new(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    format!(
                        "unsupported `events/subscribe` delivery mode `{mode}` (expected `webhook`)"
                    ),
                ));
            }
            None => {
                return Err(HandlerError::new(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "`events/subscribe` requires `params.delivery.mode` to be `webhook`",
                ));
            }
        }
        let raw_url = delivery
            .get("url")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                HandlerError::new(
                    StatusCode::BAD_REQUEST,
                    "invalid_webhook_url",
                    "`events/subscribe` requires a non-empty `params.delivery.url`",
                )
            })?;
        let parsed_url =
            crate::net_guard::validate_secure_outbound_url(raw_url, true, self.block_private)
                .map_err(|e| {
                    HandlerError::new(
                        StatusCode::BAD_REQUEST,
                        "invalid_webhook_url",
                        format!("invalid webhook delivery URL: {e}"),
                    )
                })?;
        let raw_secret = delivery
            .get("secret")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                HandlerError::new(
                    StatusCode::BAD_REQUEST,
                    "invalid_webhook_secret",
                    "`events/subscribe` requires a Standard Webhooks `params.delivery.secret`",
                )
            })?;
        validate_standard_webhook_secret(raw_secret)?;

        let mut attrs = BTreeMap::new();
        attrs.insert(
            "mcp.method".to_owned(),
            serde_json::Value::String("events/subscribe".to_owned()),
        );
        attrs.insert(
            "mcp.event".to_owned(),
            serde_json::Value::String(event_name.to_owned()),
        );
        attrs.insert(
            "mcp.webhook.url".to_owned(),
            serde_json::Value::String(parsed_url.as_str().to_owned()),
        );
        attrs.insert(
            "mcp.webhook.host".to_owned(),
            serde_json::Value::String(parsed_url.host_str().unwrap_or("").to_owned()),
        );
        attrs.insert(
            "caller.read_only".to_owned(),
            serde_json::Value::Bool(effective_read_only),
        );
        if ctx.policy_needs_attr_prefix("mcp.arg.")
            && let Some(args) = params.and_then(|p| p.get("arguments"))
        {
            flatten_json_attrs("mcp.arg", args, &mut attrs);
        }

        ctx.check_policy(&PolicyInput {
            action: "mcp:events/subscribe".to_owned(),
            resources: vec![format!("event:{event_name}")],
            attrs,
        })?;

        let opts = acquire_options_from_headers(headers);
        let guard = ctx.admit(opts).await?;
        let queued_ms = guard.queued_ms;
        let remaining_slots = guard.stats.remaining_slots;
        let deadline = effective_deadline(&guard, self.config.effective_timeout_ms());

        let mut out_headers =
            self.build_upstream_headers(headers, "application/json, text/event-stream", None);
        ensure_mcp_method_header(&mut out_headers, "events/subscribe");
        ensure_mcp_name_header(&mut out_headers, event_name);

        let started = Instant::now();
        let (resp, _) = self
            .send_with_auth_retry(
                &ctx,
                Method::POST,
                out_headers,
                Some(canonical_bytes),
                deadline,
            )
            .await?;
        ctx.log_attr("upstreamMs", started.elapsed().as_millis() as u64);

        let status = resp.status;
        let res_headers = resp.headers;
        ctx.log_attr("upstreamStatus", status.as_u16());

        let body_bytes =
            read_stream_bytes_limited(resp.body, self.config.effective_max_body_bytes(), deadline)
                .await?;
        guard.finish(ReleaseOutcome {
            status: Some(status.as_u16()),
            throttled: if status == StatusCode::TOO_MANY_REQUESTS {
                1
            } else {
                0
            },
            rate_hint: None,
        });

        let mut out_resp = Response::builder().status(status);
        if let Some(h) = out_resp.headers_mut() {
            relay_streaming_headers(&res_headers, h);
            add_governor_headers(h, queued_ms, remaining_slots);
        }
        out_resp.body(Body::from(body_bytes)).map_err(|e| {
            HandlerError::new(
                StatusCode::BAD_GATEWAY,
                "bad_upstream_response",
                e.to_string(),
            )
        })
    }

    async fn handle_event_unsubscribe(
        &self,
        ctx: RequestCtx,
        headers: &HeaderMap,
        rpc: &serde_json::Value,
        canonical_bytes: Vec<u8>,
    ) -> Result<Response, HandlerError> {
        let effective_read_only = ctx.caller.read_only || self.config.read_only;
        if effective_read_only {
            return Err(HandlerError::new(
                StatusCode::FORBIDDEN,
                "read_only_violation",
                "read-only caller cannot invoke MCP method `events/unsubscribe`",
            ));
        }

        let params = rpc.get("params").and_then(|v| v.as_object());
        let event_name = require_event_name(params)?;
        validate_mcp_name_header(headers, event_name)?;

        ctx.log_attr("mcpMethod", "events/unsubscribe");
        ctx.log_attr("mcpEvent", event_name.to_owned());

        if !self.is_event_allowed_by_config(event_name) {
            return Err(HandlerError::new(
                StatusCode::FORBIDDEN,
                "event_not_allowed",
                format!("event `{event_name}` is not enabled for this source"),
            ));
        }

        let mut attrs = BTreeMap::new();
        attrs.insert(
            "mcp.method".to_owned(),
            serde_json::Value::String("events/unsubscribe".to_owned()),
        );
        attrs.insert(
            "mcp.event".to_owned(),
            serde_json::Value::String(event_name.to_owned()),
        );
        if let Some(raw_url) = params
            .and_then(|p| p.get("delivery"))
            .and_then(|d| d.get("url"))
            .and_then(|u| u.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            attrs.insert(
                "mcp.webhook.url".to_owned(),
                serde_json::Value::String(raw_url.to_owned()),
            );
            if let Ok(parsed) = url::Url::parse(raw_url) {
                attrs.insert(
                    "mcp.webhook.host".to_owned(),
                    serde_json::Value::String(parsed.host_str().unwrap_or("").to_owned()),
                );
            }
        }
        attrs.insert(
            "caller.read_only".to_owned(),
            serde_json::Value::Bool(effective_read_only),
        );
        if ctx.policy_needs_attr_prefix("mcp.arg.")
            && let Some(args) = params.and_then(|p| p.get("arguments"))
        {
            flatten_json_attrs("mcp.arg", args, &mut attrs);
        }

        ctx.check_policy(&PolicyInput {
            action: "mcp:events/unsubscribe".to_owned(),
            resources: vec![format!("event:{event_name}")],
            attrs,
        })?;

        let opts = acquire_options_from_headers(headers);
        let guard = ctx.admit(opts).await?;
        let queued_ms = guard.queued_ms;
        let remaining_slots = guard.stats.remaining_slots;
        let deadline = effective_deadline(&guard, self.config.effective_timeout_ms());

        let mut out_headers =
            self.build_upstream_headers(headers, "application/json, text/event-stream", None);
        ensure_mcp_method_header(&mut out_headers, "events/unsubscribe");
        ensure_mcp_name_header(&mut out_headers, event_name);

        let started = Instant::now();
        let (resp, _) = self
            .send_with_auth_retry(
                &ctx,
                Method::POST,
                out_headers,
                Some(canonical_bytes),
                deadline,
            )
            .await?;
        ctx.log_attr("upstreamMs", started.elapsed().as_millis() as u64);

        let status = resp.status;
        let res_headers = resp.headers;
        ctx.log_attr("upstreamStatus", status.as_u16());

        let body_bytes =
            read_stream_bytes_limited(resp.body, self.config.effective_max_body_bytes(), deadline)
                .await?;
        guard.finish(ReleaseOutcome {
            status: Some(status.as_u16()),
            throttled: if status == StatusCode::TOO_MANY_REQUESTS {
                1
            } else {
                0
            },
            rate_hint: None,
        });

        let mut out_resp = Response::builder().status(status);
        if let Some(h) = out_resp.headers_mut() {
            relay_streaming_headers(&res_headers, h);
            add_governor_headers(h, queued_ms, remaining_slots);
        }
        out_resp.body(Body::from(body_bytes)).map_err(|e| {
            HandlerError::new(
                StatusCode::BAD_GATEWAY,
                "bad_upstream_response",
                e.to_string(),
            )
        })
    }

    async fn handle_generic_jsonrpc(
        &self,
        ctx: RequestCtx,
        headers: &HeaderMap,
        method_name: &str,
        canonical_bytes: Vec<u8>,
    ) -> Result<Response, HandlerError> {
        let effective_read_only = ctx.caller.read_only || self.config.read_only;
        if effective_read_only && !is_read_only_mcp_method(method_name) {
            return Err(HandlerError::new(
                StatusCode::FORBIDDEN,
                "read_only_violation",
                format!("read-only caller cannot invoke MCP method `{method_name}`"),
            ));
        }
        ctx.log_attr("mcpMethod", method_name.to_owned());

        let mut attrs = BTreeMap::new();
        attrs.insert(
            "mcp.method".to_owned(),
            serde_json::Value::String(method_name.to_owned()),
        );
        attrs.insert(
            "caller.read_only".to_owned(),
            serde_json::Value::Bool(effective_read_only),
        );
        ctx.check_policy(&PolicyInput {
            action: format!("mcp:{method_name}"),
            resources: vec!["*".to_owned()],
            attrs,
        })?;

        let opts = acquire_options_from_headers(headers);
        let mut guard = ctx.admit(opts).await?;
        let queued_ms = guard.queued_ms;
        let remaining_slots = guard.stats.remaining_slots;
        let deadline = effective_deadline(&guard, self.config.effective_timeout_ms());

        let out_headers =
            self.build_upstream_headers(headers, "application/json, text/event-stream", None);
        let started = Instant::now();
        let (resp, _) = self
            .send_with_auth_retry(
                &ctx,
                Method::POST,
                out_headers,
                Some(canonical_bytes),
                deadline,
            )
            .await?;
        ctx.log_attr("upstreamMs", started.elapsed().as_millis() as u64);

        let status = resp.status;
        let res_headers = resp.headers;
        ctx.log_attr("upstreamStatus", status.as_u16());

        if is_event_stream(&res_headers) {
            guard.set_outcome(ReleaseOutcome {
                status: Some(status.as_u16()),
                throttled: if status == StatusCode::TOO_MANY_REQUESTS {
                    1
                } else {
                    0
                },
                rate_hint: None,
            });
            let held_body = guard.attach_to_body(Body::from_stream(resp.body));
            let mut out_resp = Response::builder().status(status);
            if let Some(h) = out_resp.headers_mut() {
                relay_streaming_headers(&res_headers, h);
                add_governor_headers(h, queued_ms, remaining_slots);
            }
            return out_resp.body(held_body).map_err(|e| {
                HandlerError::new(
                    StatusCode::BAD_GATEWAY,
                    "bad_upstream_response",
                    e.to_string(),
                )
            });
        }

        let body_bytes =
            read_stream_bytes_limited(resp.body, self.config.effective_max_body_bytes(), deadline)
                .await?;
        guard.finish(ReleaseOutcome {
            status: Some(status.as_u16()),
            throttled: if status == StatusCode::TOO_MANY_REQUESTS {
                1
            } else {
                0
            },
            rate_hint: None,
        });

        let mut out_resp = Response::builder().status(status);
        if let Some(h) = out_resp.headers_mut() {
            relay_streaming_headers(&res_headers, h);
            add_governor_headers(h, queued_ms, remaining_slots);
        }
        out_resp.body(Body::from(body_bytes)).map_err(|e| {
            HandlerError::new(
                StatusCode::BAD_GATEWAY,
                "bad_upstream_response",
                e.to_string(),
            )
        })
    }

    async fn handle_sse_listen(
        &self,
        ctx: RequestCtx,
        headers: &HeaderMap,
    ) -> Result<Response, HandlerError> {
        let effective_read_only = ctx.caller.read_only || self.config.read_only;
        ctx.log_attr("mcpMethod", "sse/listen");

        let mut attrs = BTreeMap::new();
        attrs.insert(
            "mcp.method".to_owned(),
            serde_json::Value::String("sse/listen".to_owned()),
        );
        attrs.insert(
            "caller.read_only".to_owned(),
            serde_json::Value::Bool(effective_read_only),
        );
        ctx.check_policy(&PolicyInput {
            action: "mcp:sse/listen".to_owned(),
            resources: vec!["*".to_owned()],
            attrs,
        })?;

        let opts = acquire_options_from_headers(headers);
        let mut guard = ctx.admit(opts).await?;
        let queued_ms = guard.queued_ms;
        let remaining_slots = guard.stats.remaining_slots;
        let deadline = effective_deadline(&guard, self.config.effective_timeout_ms());

        let out_headers = self.build_upstream_headers(headers, "text/event-stream", None);
        let started = Instant::now();
        let (resp, _) = self
            .send_with_auth_retry(&ctx, Method::GET, out_headers, None, deadline)
            .await?;
        ctx.log_attr("upstreamMs", started.elapsed().as_millis() as u64);

        let status = resp.status;
        let res_headers = resp.headers;
        ctx.log_attr("upstreamStatus", status.as_u16());

        guard.set_outcome(ReleaseOutcome {
            status: Some(status.as_u16()),
            throttled: if status == StatusCode::TOO_MANY_REQUESTS {
                1
            } else {
                0
            },
            rate_hint: None,
        });

        let held_body = guard.attach_to_body(Body::from_stream(resp.body));
        let mut out_resp = Response::builder().status(status);
        if let Some(h) = out_resp.headers_mut() {
            relay_streaming_headers(&res_headers, h);
            add_governor_headers(h, queued_ms, remaining_slots);
        }
        out_resp.body(held_body).map_err(|e| {
            HandlerError::new(
                StatusCode::BAD_GATEWAY,
                "bad_upstream_response",
                e.to_string(),
            )
        })
    }

    async fn handle_session_delete(
        &self,
        ctx: RequestCtx,
        headers: &HeaderMap,
    ) -> Result<Response, HandlerError> {
        let effective_read_only = ctx.caller.read_only || self.config.read_only;
        ctx.log_attr("mcpMethod", "session/close");

        let mut attrs = BTreeMap::new();
        attrs.insert(
            "mcp.method".to_owned(),
            serde_json::Value::String("session/close".to_owned()),
        );
        attrs.insert(
            "caller.read_only".to_owned(),
            serde_json::Value::Bool(effective_read_only),
        );
        ctx.check_policy(&PolicyInput {
            action: "mcp:session/close".to_owned(),
            resources: vec!["*".to_owned()],
            attrs,
        })?;

        let opts = acquire_options_from_headers(headers);
        let guard = ctx.admit(opts).await?;
        let queued_ms = guard.queued_ms;
        let remaining_slots = guard.stats.remaining_slots;
        let deadline = effective_deadline(&guard, self.config.effective_timeout_ms());

        let out_headers =
            self.build_upstream_headers(headers, "application/json, text/event-stream", None);
        let started = Instant::now();
        let (resp, _) = self
            .send_with_auth_retry(&ctx, Method::DELETE, out_headers, None, deadline)
            .await?;
        ctx.log_attr("upstreamMs", started.elapsed().as_millis() as u64);

        let status = resp.status;
        let res_headers = resp.headers;
        ctx.log_attr("upstreamStatus", status.as_u16());

        let body_bytes =
            read_stream_bytes_limited(resp.body, self.config.effective_max_body_bytes(), deadline)
                .await?;
        guard.finish(ReleaseOutcome {
            status: Some(status.as_u16()),
            throttled: 0,
            rate_hint: None,
        });

        let mut out_resp = Response::builder().status(status);
        if let Some(h) = out_resp.headers_mut() {
            relay_streaming_headers(&res_headers, h);
            add_governor_headers(h, queued_ms, remaining_slots);
        }
        out_resp.body(Body::from(body_bytes)).map_err(|e| {
            HandlerError::new(
                StatusCode::BAD_GATEWAY,
                "bad_upstream_response",
                e.to_string(),
            )
        })
    }
}

#[derive(Debug, Deserialize)]
struct RestToolCallBody {
    name: String,
    #[serde(default)]
    arguments: Option<serde_json::Value>,
}

#[async_trait]
impl Handler for McpHandler {
    fn manifest(&self) -> HandlerManifest {
        HandlerManifest {
            kind: "mcp",
            request_kind: "mcp",
            enforces_method_scopes: false,
            capabilities: vec![SourceCapability::Mcp],
            config_schema: serde_json::json!({
                "type": "object",
                "required": ["url"],
                "properties": {
                    "url": { "type": "string" },
                    "read_only": { "type": "boolean" },
                    "pin_mode": { "type": "string", "enum": ["off", "tofu", "strict"] },
                    "pinned_tools": { "type": "object" },
                    "allowed_tools": { "type": "array", "items": { "type": "string" } },
                    "allowed_events": { "type": "array", "items": { "type": "string" } },
                    "allow_event_webhooks": { "type": "boolean" },
                    "tool_list_cache_ttl_secs": { "type": "integer", "minimum": 0, "maximum": 300 },
                    "auth_header": { "type": "string" },
                    "auth_prefix": { "type": "string" },
                    "request_timeout_ms": { "type": "integer", "minimum": 100, "maximum": 300000 },
                    "max_body_bytes": { "type": "integer", "minimum": 1024, "maximum": 16777216 }
                }
            }),
        }
    }

    async fn handle(
        &self,
        ctx: RequestCtx,
        req: http::Request<Body>,
    ) -> Result<Response, HandlerError> {
        let (parts, body) = req.into_parts();
        let raw_path = parts.uri.path().trim_end_matches('/');
        let normalized = if raw_path.is_empty() { "/" } else { raw_path };
        let query = parts.uri.query().map(str::to_owned);
        let max_bytes = self.config.effective_max_body_bytes();

        match (parts.method.clone(), normalized) {
            (Method::GET, "/" | "/mcp") => self.handle_sse_listen(ctx, &parts.headers).await,
            (Method::DELETE, "/" | "/mcp") => self.handle_session_delete(ctx, &parts.headers).await,
            (Method::GET | Method::HEAD, "/tools") => {
                self.handle_tools_list(ctx, &parts.headers, query.as_deref(), None, true)
                    .await
            }
            (Method::POST, "/tools/call") => {
                let bytes = to_bytes(body, max_bytes).await.map_err(|_| {
                    HandlerError::new(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "payload_too_large",
                        format!("request body exceeds {max_bytes} byte limit"),
                    )
                })?;
                let rpc_val =
                    crate::policy::parse_json_strict_no_dup_keys(&bytes).map_err(|e| {
                        HandlerError::new(
                            StatusCode::BAD_REQUEST,
                            "invalid_request",
                            format!("invalid tool call JSON: {e}"),
                        )
                    })?;
                let parsed: RestToolCallBody = serde_json::from_value(rpc_val).map_err(|e| {
                    HandlerError::new(
                        StatusCode::BAD_REQUEST,
                        "invalid_request",
                        format!("invalid tool call JSON: {e}"),
                    )
                })?;
                self.handle_tools_call(
                    ctx,
                    &parts.headers,
                    &parsed.name,
                    parsed.arguments,
                    None,
                    true,
                )
                .await
            }
            (Method::POST, "/" | "/mcp") => {
                let bytes = to_bytes(body, max_bytes).await.map_err(|_| {
                    HandlerError::new(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "payload_too_large",
                        format!("request body exceeds {max_bytes} byte limit"),
                    )
                })?;
                let rpc = crate::policy::parse_json_strict_no_dup_keys(&bytes).map_err(|e| {
                    HandlerError::new(
                        StatusCode::BAD_REQUEST,
                        "invalid_request",
                        format!("invalid JSON-RPC payload: {e}"),
                    )
                })?;
                let Some(obj) = rpc.as_object() else {
                    return Err(HandlerError::new(
                        StatusCode::BAD_REQUEST,
                        "invalid_request",
                        "JSON-RPC payload must be a single JSON object (batches are disabled)",
                    ));
                };
                let Some(method_name) = obj.get("method").and_then(|v| v.as_str()).map(str::trim)
                else {
                    return Err(HandlerError::new(
                        StatusCode::BAD_REQUEST,
                        "invalid_request",
                        "JSON-RPC object missing string `method`",
                    ));
                };
                if method_name.is_empty() {
                    return Err(HandlerError::new(
                        StatusCode::BAD_REQUEST,
                        "invalid_request",
                        "JSON-RPC `method` cannot be empty",
                    ));
                }
                validate_mcp_method_header(&parts.headers, method_name)?;
                validate_mcp_protocol_version_header(&parts.headers, &rpc)?;
                let rpc_id = obj.get("id").cloned();
                match method_name {
                    "tools/list" => {
                        self.handle_tools_list(ctx, &parts.headers, query.as_deref(), rpc_id, false)
                            .await
                    }
                    "tools/call" => {
                        let params =
                            obj.get("params")
                                .and_then(|v| v.as_object())
                                .ok_or_else(|| {
                                    HandlerError::new(
                                        StatusCode::BAD_REQUEST,
                                        "invalid_request",
                                        "`tools/call` requires a `params` object",
                                    )
                                })?;
                        let tool_name =
                            params.get("name").and_then(|v| v.as_str()).ok_or_else(|| {
                                HandlerError::new(
                                    StatusCode::BAD_REQUEST,
                                    "invalid_request",
                                    "`tools/call` params missing string `name`",
                                )
                            })?;
                        validate_mcp_name_header(&parts.headers, tool_name)?;
                        let arguments = params.get("arguments").cloned();
                        self.handle_tools_call(
                            ctx,
                            &parts.headers,
                            tool_name,
                            arguments,
                            rpc_id,
                            false,
                        )
                        .await
                    }
                    "events/list" => {
                        let canonical_bytes = serde_json::to_vec(&rpc).map_err(|e| {
                            HandlerError::new(
                                StatusCode::BAD_REQUEST,
                                "invalid_request",
                                format!("failed re-serializing JSON-RPC payload: {e}"),
                            )
                        })?;
                        self.handle_events_list(ctx, &parts.headers, rpc_id, canonical_bytes)
                            .await
                    }
                    "events/poll" => {
                        let canonical_bytes = serde_json::to_vec(&rpc).map_err(|e| {
                            HandlerError::new(
                                StatusCode::BAD_REQUEST,
                                "invalid_request",
                                format!("failed re-serializing JSON-RPC payload: {e}"),
                            )
                        })?;
                        self.handle_event_poll_or_stream(
                            ctx,
                            &parts.headers,
                            "events/poll",
                            &rpc,
                            canonical_bytes,
                            false,
                        )
                        .await
                    }
                    "events/stream" => {
                        let canonical_bytes = serde_json::to_vec(&rpc).map_err(|e| {
                            HandlerError::new(
                                StatusCode::BAD_REQUEST,
                                "invalid_request",
                                format!("failed re-serializing JSON-RPC payload: {e}"),
                            )
                        })?;
                        self.handle_event_poll_or_stream(
                            ctx,
                            &parts.headers,
                            "events/stream",
                            &rpc,
                            canonical_bytes,
                            true,
                        )
                        .await
                    }
                    "events/subscribe" => {
                        let canonical_bytes = serde_json::to_vec(&rpc).map_err(|e| {
                            HandlerError::new(
                                StatusCode::BAD_REQUEST,
                                "invalid_request",
                                format!("failed re-serializing JSON-RPC payload: {e}"),
                            )
                        })?;
                        self.handle_event_subscribe(ctx, &parts.headers, &rpc, canonical_bytes)
                            .await
                    }
                    "events/unsubscribe" => {
                        let canonical_bytes = serde_json::to_vec(&rpc).map_err(|e| {
                            HandlerError::new(
                                StatusCode::BAD_REQUEST,
                                "invalid_request",
                                format!("failed re-serializing JSON-RPC payload: {e}"),
                            )
                        })?;
                        self.handle_event_unsubscribe(ctx, &parts.headers, &rpc, canonical_bytes)
                            .await
                    }
                    _ => {
                        let canonical_bytes = serde_json::to_vec(&rpc).map_err(|e| {
                            HandlerError::new(
                                StatusCode::BAD_REQUEST,
                                "invalid_request",
                                format!("failed re-serializing JSON-RPC payload: {e}"),
                            )
                        })?;
                        self.handle_generic_jsonrpc(
                            ctx,
                            &parts.headers,
                            method_name,
                            canonical_bytes,
                        )
                        .await
                    }
                }
            }
            (Method::GET | Method::HEAD | Method::POST | Method::DELETE, _) => {
                Err(HandlerError::new(
                    StatusCode::NOT_FOUND,
                    "not_found",
                    format!(
                        "unknown MCP route `{normalized}`; expected `/`, `/mcp`, `/tools`, or `/tools/call`"
                    ),
                ))
            }
            _ => Err(HandlerError::new(
                StatusCode::METHOD_NOT_ALLOWED,
                "method_not_allowed",
                "unsupported HTTP method for MCP source",
            )),
        }
    }

    async fn control_action(
        &self,
        _ctx: ControlCtx,
        action: &str,
        _payload: serde_json::Value,
    ) -> Result<serde_json::Value, HandlerError> {
        if action != "preflight" {
            return Err(HandlerError::unsupported(format!(
                "unknown mcp control action `{action}`"
            )));
        }

        let started = Instant::now();
        let auth = self.resolve_control_auth().await?;
        let deadline =
            tokio::time::Instant::now() + Duration::from_millis(self.config.effective_timeout_ms());

        let init_payload = serde_json::json!({
            "jsonrpc": "2.0",
            "id": "preflight-init",
            "method": "initialize",
            "params": {
                "protocolVersion": self.config.effective_protocol_version(),
                "capabilities": {},
                "clientInfo": {
                    "name": "tacive",
                    "version": env!("CARGO_PKG_VERSION"),
                }
            }
        });
        let mut init_headers = HeaderMap::new();
        for (name, val) in &self.extra_headers {
            init_headers.insert(name.clone(), val.clone());
        }
        init_headers.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        init_headers.insert(
            http::header::ACCEPT,
            HeaderValue::from_static("application/json, text/event-stream"),
        );
        if let Ok(v) = HeaderValue::from_str(self.config.effective_protocol_version()) {
            init_headers.insert(HeaderName::from_static("mcp-protocol-version"), v);
        }
        auth.apply(&mut init_headers);

        let init_bytes = serde_json::to_vec(&init_payload).map_err(|e| {
            HandlerError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "serialization_failed",
                e.to_string(),
            )
        })?;
        let init_resp = self
            .transport
            .send(OutboundHttpRequest {
                method: Method::POST,
                url: self.config.url.clone(),
                headers: init_headers,
                body: OutboundRequestBody::Bytes(init_bytes.into()),
                deadline,
                timeout_err_code: "preflight_timeout",
                timeout_err_msg: "MCP preflight initialize timed out".to_owned(),
                unreachable_err_prefix: "MCP preflight initialize failed: ".to_owned(),
                max_body_bytes: Some(self.config.effective_max_body_bytes()),
            })
            .await?;

        let init_status = init_resp.status;
        let init_headers_resp = init_resp.headers;
        let session_id = init_headers_resp
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let init_bytes = read_stream_bytes_limited(
            init_resp.body,
            self.config.effective_max_body_bytes(),
            deadline,
        )
        .await?;

        let (server_info, mut supports_events, mut use_modern_headers) = if init_status.is_success()
            && let Ok(init_rpc) =
                parse_jsonrpc_response(&init_headers_resp, &init_bytes, init_payload.get("id"))
        {
            let info = init_rpc
                .get("result")
                .and_then(|r| r.get("serverInfo"))
                .cloned()
                .unwrap_or(serde_json::Value::Null);
            let events = init_rpc
                .get("result")
                .and_then(|r| r.get("capabilities"))
                .and_then(|c| c.get("extensions"))
                .and_then(|e| e.get("io.modelcontextprotocol/events"))
                .is_some();
            (info, events, false)
        } else {
            // Fall back to MCP 2026-07-28 `server/discover` for modern-only servers.
            let discover_payload = serde_json::json!({
                "jsonrpc": "2.0",
                "id": "preflight-discover",
                "method": "server/discover",
                "params": {
                    "_meta": {
                        "io.modelcontextprotocol/protocolVersion": MCP_MODERN_PROTOCOL_VERSION,
                        "io.modelcontextprotocol/clientCapabilities": {
                            "extensions": { "io.modelcontextprotocol/events": {} }
                        },
                        "io.modelcontextprotocol/clientInfo": {
                            "name": "tacive",
                            "version": env!("CARGO_PKG_VERSION"),
                        }
                    }
                }
            });
            let mut discover_headers = HeaderMap::new();
            for (name, val) in &self.extra_headers {
                discover_headers.insert(name.clone(), val.clone());
            }
            discover_headers.insert(
                http::header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            );
            discover_headers.insert(
                http::header::ACCEPT,
                HeaderValue::from_static("application/json, text/event-stream"),
            );
            discover_headers.insert(
                HeaderName::from_static("mcp-protocol-version"),
                HeaderValue::from_static(MCP_MODERN_PROTOCOL_VERSION),
            );
            discover_headers.insert(
                HeaderName::from_static("mcp-method"),
                HeaderValue::from_static("server/discover"),
            );
            auth.apply(&mut discover_headers);
            let discover_bytes = serde_json::to_vec(&discover_payload).map_err(|e| {
                HandlerError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "serialization_failed",
                    e.to_string(),
                )
            })?;
            let discover_resp = self
                .transport
                .send(OutboundHttpRequest {
                    method: Method::POST,
                    url: self.config.url.clone(),
                    headers: discover_headers,
                    body: OutboundRequestBody::Bytes(discover_bytes.into()),
                    deadline,
                    timeout_err_code: "preflight_timeout",
                    timeout_err_msg: "MCP preflight server/discover timed out".to_owned(),
                    unreachable_err_prefix: "MCP preflight server/discover failed: ".to_owned(),
                    max_body_bytes: Some(self.config.effective_max_body_bytes()),
                })
                .await?;
            let discover_status = discover_resp.status;
            let discover_headers_resp = discover_resp.headers;
            let discover_body = read_stream_bytes_limited(
                discover_resp.body,
                self.config.effective_max_body_bytes(),
                deadline,
            )
            .await?;
            if !discover_status.is_success() {
                return Err(HandlerError::new(
                    StatusCode::BAD_GATEWAY,
                    "preflight_failed",
                    format!("MCP preflight initialize failed with status {init_status}"),
                ));
            }
            let discover_rpc = parse_jsonrpc_response(
                &discover_headers_resp,
                &discover_body,
                discover_payload.get("id"),
            )?;
            let res = discover_rpc.get("result");
            let info = res
                .and_then(|r| r.get("_meta"))
                .and_then(|m| m.get("io.modelcontextprotocol/serverInfo"))
                .or_else(|| res.and_then(|r| r.get("serverInfo")))
                .cloned()
                .unwrap_or(serde_json::Value::Null);
            let events = res
                .and_then(|r| r.get("capabilities"))
                .and_then(|c| c.get("extensions"))
                .and_then(|e| e.get("io.modelcontextprotocol/events"))
                .is_some();
            (info, events, true)
        };

        // Dual-era servers may only advertise `io.modelcontextprotocol/events` on `server/discover`.
        if !supports_events && !use_modern_headers {
            let discover_payload = serde_json::json!({
                "jsonrpc": "2.0",
                "id": "preflight-discover",
                "method": "server/discover",
                "params": {
                    "_meta": {
                        "io.modelcontextprotocol/protocolVersion": MCP_MODERN_PROTOCOL_VERSION,
                        "io.modelcontextprotocol/clientCapabilities": {
                            "extensions": { "io.modelcontextprotocol/events": {} }
                        },
                        "io.modelcontextprotocol/clientInfo": {
                            "name": "tacive",
                            "version": env!("CARGO_PKG_VERSION"),
                        }
                    }
                }
            });
            let mut discover_headers = HeaderMap::new();
            for (name, val) in &self.extra_headers {
                discover_headers.insert(name.clone(), val.clone());
            }
            discover_headers.insert(
                http::header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            );
            discover_headers.insert(
                http::header::ACCEPT,
                HeaderValue::from_static("application/json, text/event-stream"),
            );
            discover_headers.insert(
                HeaderName::from_static("mcp-protocol-version"),
                HeaderValue::from_static(MCP_MODERN_PROTOCOL_VERSION),
            );
            discover_headers.insert(
                HeaderName::from_static("mcp-method"),
                HeaderValue::from_static("server/discover"),
            );
            auth.apply(&mut discover_headers);
            if let Ok(discover_bytes) = serde_json::to_vec(&discover_payload)
                && let Ok(discover_resp) = self
                    .transport
                    .send(OutboundHttpRequest {
                        method: Method::POST,
                        url: self.config.url.clone(),
                        headers: discover_headers,
                        body: OutboundRequestBody::Bytes(discover_bytes.into()),
                        deadline,
                        timeout_err_code: "preflight_timeout",
                        timeout_err_msg: "MCP preflight server/discover timed out".to_owned(),
                        unreachable_err_prefix: "MCP preflight server/discover failed: ".to_owned(),
                        max_body_bytes: Some(self.config.effective_max_body_bytes()),
                    })
                    .await
                && discover_resp.status.is_success()
                && let Ok(discover_body) = read_stream_bytes_limited(
                    discover_resp.body,
                    self.config.effective_max_body_bytes(),
                    deadline,
                )
                .await
                && let Ok(discover_rpc) = parse_jsonrpc_response(
                    &discover_resp.headers,
                    &discover_body,
                    discover_payload.get("id"),
                )
                && discover_rpc
                    .get("result")
                    .and_then(|r| r.get("capabilities"))
                    .and_then(|c| c.get("extensions"))
                    .and_then(|e| e.get("io.modelcontextprotocol/events"))
                    .is_some()
            {
                supports_events = true;
                use_modern_headers = true;
            }
        }

        let list_payload = if use_modern_headers {
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": "preflight-list",
                "method": "tools/list",
                "params": {
                    "_meta": {
                        "io.modelcontextprotocol/protocolVersion": MCP_MODERN_PROTOCOL_VERSION,
                        "io.modelcontextprotocol/clientCapabilities": {},
                    }
                },
            })
        } else {
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": "preflight-list",
                "method": "tools/list",
                "params": {},
            })
        };
        let mut list_headers = self.build_upstream_headers(
            &HeaderMap::new(),
            "application/json, text/event-stream",
            session_id.as_deref(),
        );
        list_headers.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        if use_modern_headers {
            list_headers.insert(
                HeaderName::from_static("mcp-protocol-version"),
                HeaderValue::from_static(MCP_MODERN_PROTOCOL_VERSION),
            );
            list_headers.insert(
                HeaderName::from_static("mcp-method"),
                HeaderValue::from_static("tools/list"),
            );
        }
        auth.apply(&mut list_headers);

        let list_req_bytes = serde_json::to_vec(&list_payload).map_err(|e| {
            HandlerError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "serialization_failed",
                e.to_string(),
            )
        })?;
        let list_resp = self
            .transport
            .send(OutboundHttpRequest {
                method: Method::POST,
                url: self.config.url.clone(),
                headers: list_headers,
                body: OutboundRequestBody::Bytes(list_req_bytes.into()),
                deadline,
                timeout_err_code: "preflight_timeout",
                timeout_err_msg: "MCP preflight tools/list timed out".to_owned(),
                unreachable_err_prefix: "MCP preflight tools/list failed: ".to_owned(),
                max_body_bytes: Some(self.config.effective_max_body_bytes()),
            })
            .await?;

        let list_status = list_resp.status;
        let list_headers_resp = list_resp.headers;
        let list_bytes = read_stream_bytes_limited(
            list_resp.body,
            self.config.effective_max_body_bytes(),
            deadline,
        )
        .await?;
        if !list_status.is_success() {
            return Err(HandlerError::new(
                StatusCode::BAD_GATEWAY,
                "preflight_failed",
                format!("MCP preflight tools/list failed with status {list_status}"),
            ));
        }
        let list_rpc =
            parse_jsonrpc_response(&list_headers_resp, &list_bytes, list_payload.get("id"))?;
        let tools_arr = list_rpc
            .get("result")
            .and_then(|r| r.get("tools"))
            .and_then(|t| t.as_array())
            .ok_or_else(|| {
                HandlerError::new(
                    StatusCode::BAD_GATEWAY,
                    "bad_upstream_response",
                    "MCP preflight tools/list missing `result.tools` array",
                )
            })?;

        let summary_tools: Vec<serde_json::Value> = tools_arr
            .iter()
            .map(|raw| build_preflight_tool_summary(raw, &self.normalized_pins))
            .collect();

        let mut summary_events: Vec<serde_json::Value> = Vec::new();
        if supports_events {
            let events_payload = serde_json::json!({
                "jsonrpc": "2.0",
                "id": "preflight-events",
                "method": "events/list",
                "params": {
                    "_meta": {
                        "io.modelcontextprotocol/protocolVersion": MCP_MODERN_PROTOCOL_VERSION,
                        "io.modelcontextprotocol/clientCapabilities": {
                            "extensions": { "io.modelcontextprotocol/events": {} }
                        }
                    }
                },
            });
            let mut events_headers = self.build_upstream_headers(
                &HeaderMap::new(),
                "application/json, text/event-stream",
                session_id.as_deref(),
            );
            events_headers.insert(
                http::header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            );
            events_headers.insert(
                HeaderName::from_static("mcp-protocol-version"),
                HeaderValue::from_static(MCP_MODERN_PROTOCOL_VERSION),
            );
            events_headers.insert(
                HeaderName::from_static("mcp-method"),
                HeaderValue::from_static("events/list"),
            );
            auth.apply(&mut events_headers);
            if let Ok(events_req_bytes) = serde_json::to_vec(&events_payload)
                && let Ok(events_resp) = self
                    .transport
                    .send(OutboundHttpRequest {
                        method: Method::POST,
                        url: self.config.url.clone(),
                        headers: events_headers,
                        body: OutboundRequestBody::Bytes(events_req_bytes.into()),
                        deadline,
                        timeout_err_code: "preflight_timeout",
                        timeout_err_msg: "MCP preflight events/list timed out".to_owned(),
                        unreachable_err_prefix: "MCP preflight events/list failed: ".to_owned(),
                        max_body_bytes: Some(self.config.effective_max_body_bytes()),
                    })
                    .await
                && events_resp.status.is_success()
                && let Ok(events_bytes) = read_stream_bytes_limited(
                    events_resp.body,
                    self.config.effective_max_body_bytes(),
                    deadline,
                )
                .await
                && let Ok(events_rpc) = parse_jsonrpc_response(
                    &events_resp.headers,
                    &events_bytes,
                    events_payload.get("id"),
                )
                && let Some(events_arr) = events_rpc
                    .get("result")
                    .and_then(|r| r.get("events"))
                    .and_then(|e| e.as_array())
            {
                summary_events = events_arr
                    .iter()
                    .map(build_preflight_event_summary)
                    .collect();
            }
        }

        Ok(serde_json::json!({
            "ok": true,
            "latency_ms": started.elapsed().as_millis() as u64,
            "server_info": server_info,
            "tool_count": summary_tools.len(),
            "tools": summary_tools,
            "supports_events": supports_events,
            "event_count": summary_events.len(),
            "events": summary_events,
        }))
    }
}

fn build_preflight_tool_summary(
    raw: &serde_json::Value,
    normalized_pins: &HashMap<String, String>,
) -> serde_json::Value {
    let name = raw
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    let description = raw
        .get("description")
        .and_then(|v| v.as_str())
        .map(str::to_owned);
    let input_schema = raw
        .get("inputSchema")
        .cloned()
        .unwrap_or_else(|| serde_json::json!({}));
    let fp = fingerprint_tool(raw);
    let read_only_hint = raw
        .get("annotations")
        .and_then(|a| a.get("readOnlyHint"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let pin_status = match normalized_pins.get(name) {
        Some(expected) if expected == &fp => "matched",
        Some(_) => "mismatch",
        None => "unpinned",
    };
    serde_json::json!({
        "name": name,
        "description": description,
        "inputSchema": input_schema,
        "fingerprint": fp,
        "readOnlyHint": read_only_hint,
        "pinStatus": pin_status,
    })
}

fn build_preflight_event_summary(raw: &serde_json::Value) -> serde_json::Value {
    let name = raw
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    let title = raw.get("title").and_then(|v| v.as_str()).map(str::to_owned);
    let description = raw
        .get("description")
        .and_then(|v| v.as_str())
        .map(str::to_owned);
    let delivery = raw
        .get("delivery")
        .cloned()
        .unwrap_or_else(|| serde_json::json!([]));
    let input_schema = raw
        .get("inputSchema")
        .cloned()
        .unwrap_or_else(|| serde_json::json!({}));
    let payload_schema = raw
        .get("payloadSchema")
        .cloned()
        .unwrap_or_else(|| serde_json::json!({}));
    serde_json::json!({
        "name": name,
        "title": title,
        "description": description,
        "delivery": delivery,
        "inputSchema": input_schema,
        "payloadSchema": payload_schema,
    })
}

fn require_event_name(
    params: Option<&serde_json::Map<String, serde_json::Value>>,
) -> Result<&str, HandlerError> {
    params
        .and_then(|p| p.get("name"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| {
            HandlerError::new(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "MCP event request requires non-empty string `params.name`",
            )
        })
}

const MCP_BASE64_PREFIX: &str = "=?base64?";
const MCP_BASE64_SUFFIX: &str = "?=";

fn decode_mcp_header_value(raw: &HeaderValue, header_name: &str) -> Result<String, HandlerError> {
    let val = raw.to_str().map_err(|_| {
        HandlerError::new(
            StatusCode::BAD_REQUEST,
            "invalid_mcp_header",
            format!("`{header_name}` header contains invalid characters"),
        )
    })?;
    if val
        .bytes()
        .any(|b| b < 0x20 && b != b'\t' || b == 0x7f || !b.is_ascii())
    {
        return Err(HandlerError::new(
            StatusCode::BAD_REQUEST,
            "invalid_mcp_header",
            format!("`{header_name}` header contains invalid characters"),
        ));
    }
    if let Some(inner) = val
        .strip_prefix(MCP_BASE64_PREFIX)
        .and_then(|s| s.strip_suffix(MCP_BASE64_SUFFIX))
    {
        let decoded = BASE64_STD.decode(inner).map_err(|_| {
            HandlerError::new(
                StatusCode::BAD_REQUEST,
                "invalid_mcp_header",
                format!("`{header_name}` header has invalid Base64 sentinel encoding"),
            )
        })?;
        return String::from_utf8(decoded).map_err(|_| {
            HandlerError::new(
                StatusCode::BAD_REQUEST,
                "invalid_mcp_header",
                format!("`{header_name}` Base64 sentinel payload is not valid UTF-8"),
            )
        });
    }
    Ok(val.to_owned())
}

fn encode_mcp_header_value(val: &str) -> Option<HeaderValue> {
    let needs_base64 = val.is_empty()
        || val.starts_with([' ', '\t'])
        || val.ends_with([' ', '\t'])
        || (val.starts_with(MCP_BASE64_PREFIX) && val.ends_with(MCP_BASE64_SUFFIX))
        || val
            .bytes()
            .any(|b| !((0x20..=0x7e).contains(&b) || b == b'\t'));
    if needs_base64 {
        let encoded = format!(
            "{MCP_BASE64_PREFIX}{}{MCP_BASE64_SUFFIX}",
            BASE64_STD.encode(val.as_bytes())
        );
        HeaderValue::from_str(&encoded).ok()
    } else {
        HeaderValue::from_str(val).ok()
    }
}

fn validate_mcp_method_header(headers: &HeaderMap, method_name: &str) -> Result<(), HandlerError> {
    if let Some(raw) = headers.get("mcp-method") {
        let val = raw.to_str().map(str::trim).unwrap_or("");
        if val != method_name {
            return Err(HandlerError::new(
                StatusCode::BAD_REQUEST,
                "mcp_method_mismatch",
                format!(
                    "`Mcp-Method` header `{val}` does not match JSON-RPC method `{method_name}`"
                ),
            ));
        }
    }
    Ok(())
}

fn validate_mcp_protocol_version_header(
    headers: &HeaderMap,
    rpc: &serde_json::Value,
) -> Result<(), HandlerError> {
    if let Some(raw_hdr) = headers.get("mcp-protocol-version")
        && let Some(meta_ver) = rpc
            .get("params")
            .and_then(|p| p.get("_meta"))
            .and_then(|m| m.get("io.modelcontextprotocol/protocolVersion"))
            .and_then(|v| v.as_str())
    {
        let hdr_ver = raw_hdr.to_str().map(str::trim).unwrap_or("");
        if hdr_ver != meta_ver {
            return Err(HandlerError::new(
                StatusCode::BAD_REQUEST,
                "protocol_version_mismatch",
                format!(
                    "`MCP-Protocol-Version` header `{hdr_ver}` does not match `_meta` protocolVersion `{meta_ver}`"
                ),
            ));
        }
    }
    Ok(())
}

fn validate_mcp_name_header(headers: &HeaderMap, expected_name: &str) -> Result<(), HandlerError> {
    if let Some(raw) = headers.get("mcp-name") {
        let decoded = decode_mcp_header_value(raw, "Mcp-Name")?;
        if decoded != expected_name {
            return Err(HandlerError::new(
                StatusCode::BAD_REQUEST,
                "mcp_name_mismatch",
                format!(
                    "`Mcp-Name` header `{decoded}` does not match `params.name` `{expected_name}`"
                ),
            ));
        }
    }
    Ok(())
}

fn ensure_mcp_method_header(headers: &mut HeaderMap, method_name: &str) {
    if !headers.contains_key("mcp-method")
        && let Ok(val) = HeaderValue::from_str(method_name)
    {
        headers.insert(HeaderName::from_static("mcp-method"), val);
    }
}

fn ensure_mcp_name_header(headers: &mut HeaderMap, event_name: &str) {
    if !headers.contains_key("mcp-name")
        && let Some(val) = encode_mcp_header_value(event_name)
    {
        headers.insert(HeaderName::from_static("mcp-name"), val);
    }
}

fn validate_standard_webhook_secret(secret: &str) -> Result<(), HandlerError> {
    let Some(b64) = secret.strip_prefix("whsec_") else {
        return Err(HandlerError::new(
            StatusCode::BAD_REQUEST,
            "invalid_webhook_secret",
            "`params.delivery.secret` must use the `whsec_<base64>` Standard Webhooks format",
        ));
    };
    let key_bytes = BASE64_STD.decode(b64).map_err(|_| {
        HandlerError::new(
            StatusCode::BAD_REQUEST,
            "invalid_webhook_secret",
            "`params.delivery.secret` must be valid base64 after `whsec_`",
        )
    })?;
    if !(24..=64).contains(&key_bytes.len()) {
        return Err(HandlerError::new(
            StatusCode::BAD_REQUEST,
            "invalid_webhook_secret",
            "`params.delivery.secret` decoded key must be between 24 and 64 bytes",
        ));
    }
    Ok(())
}

/// Canonicalize a JSON value (recursively sorting object keys) and compute SHA-256 hex digest
/// over `{ name, description, inputSchema, annotations? }`.
pub fn fingerprint_tool(tool: &serde_json::Value) -> String {
    let mut normalized = serde_json::Map::new();
    normalized.insert(
        "name".to_owned(),
        tool.get("name")
            .cloned()
            .unwrap_or_else(|| serde_json::Value::String(String::new())),
    );
    normalized.insert(
        "description".to_owned(),
        tool.get("description")
            .cloned()
            .unwrap_or_else(|| serde_json::Value::String(String::new())),
    );
    normalized.insert(
        "inputSchema".to_owned(),
        tool.get("inputSchema")
            .cloned()
            .unwrap_or_else(|| serde_json::json!({})),
    );
    if let Some(ann) = tool.get("annotations").filter(|v| !v.is_null()) {
        normalized.insert("annotations".to_owned(), ann.clone());
    }

    let bytes = canonical_json_bytes(&serde_json::Value::Object(normalized));
    let sum = digest(&SHA256, &bytes);
    hex_encode(sum.as_ref())
}

fn canonical_json_bytes(value: &serde_json::Value) -> Vec<u8> {
    let sorted = sort_json_keys(value);
    serde_json::to_vec(&sorted).unwrap_or_default()
}

fn sort_json_keys(value: &serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::Object(map) => {
            let mut entries: Vec<(&String, &serde_json::Value)> = map.iter().collect();
            entries.sort_by_key(|(a, _)| *a);
            let mut ordered = serde_json::Map::with_capacity(entries.len());
            for (k, v) in entries {
                ordered.insert(k.clone(), sort_json_keys(v));
            }
            serde_json::Value::Object(ordered)
        }
        serde_json::Value::Array(items) => {
            serde_json::Value::Array(items.iter().map(sort_json_keys).collect())
        }
        other => other.clone(),
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn effective_deadline(guard: &SlotGuard, timeout_ms: u64) -> tokio::time::Instant {
    let custom = tokio::time::Instant::now() + Duration::from_millis(timeout_ms);
    custom.min(guard.request_deadline)
}

fn is_event_stream(headers: &HeaderMap) -> bool {
    headers
        .get(http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.to_ascii_lowercase().starts_with("text/event-stream"))
}

fn query_requests_refresh(query: Option<&str>) -> bool {
    let Some(q) = query else {
        return false;
    };
    url::form_urlencoded::parse(q.as_bytes()).any(|(k, v)| {
        k == "refresh" && matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes")
    })
}

fn header_requests_no_cache(headers: &HeaderMap) -> bool {
    headers
        .get(http::header::CACHE_CONTROL)
        .or_else(|| headers.get("x-tacive-cache-control"))
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| s.to_ascii_lowercase().contains("no-cache"))
}

fn is_read_only_mcp_method(method: &str) -> bool {
    matches!(
        method,
        "initialize"
            | "server/discover"
            | "subscriptions/listen"
            | "notifications/initialized"
            | "notifications/cancelled"
            | "ping"
            | "resources/list"
            | "resources/templates/list"
            | "resources/read"
            | "prompts/list"
            | "prompts/get"
            | "completion/complete"
            | "events/list"
            | "events/poll"
            | "events/stream"
    )
}

fn parse_jsonrpc_response(
    headers: &HeaderMap,
    bytes: &[u8],
    expected_id: Option<&serde_json::Value>,
) -> Result<serde_json::Value, HandlerError> {
    if is_event_stream(headers) {
        return extract_jsonrpc_from_sse_for_id(bytes, expected_id).ok_or_else(|| {
            HandlerError::new(
                StatusCode::BAD_GATEWAY,
                "bad_upstream_response",
                "MCP upstream SSE stream contained no JSON-RPC response payload",
            )
        });
    }
    serde_json::from_slice(bytes).map_err(|e| {
        HandlerError::new(
            StatusCode::BAD_GATEWAY,
            "bad_upstream_response",
            format!("invalid JSON-RPC response from MCP upstream: {e}"),
        )
    })
}

/// Extract a JSON-RPC result or error object from an SSE (`text/event-stream`) payload.
pub fn extract_jsonrpc_from_sse(bytes: &[u8]) -> Option<serde_json::Value> {
    extract_jsonrpc_from_sse_for_id(bytes, None)
}

fn extract_jsonrpc_from_sse_for_id(
    bytes: &[u8],
    expected_id: Option<&serde_json::Value>,
) -> Option<serde_json::Value> {
    let text = std::str::from_utf8(bytes).ok()?;
    let normalized = text.replace("\r\n", "\n");
    let mut last_matching = None;
    let mut last_any = None;

    for event in normalized.split("\n\n") {
        let mut data_lines = Vec::new();
        for line in event.lines() {
            if let Some(rest) = line.strip_prefix("data:") {
                data_lines.push(rest.strip_prefix(' ').unwrap_or(rest));
            }
        }
        if data_lines.is_empty() {
            continue;
        }
        let payload = data_lines.join("\n");
        let Ok(val) = serde_json::from_str::<serde_json::Value>(&payload) else {
            continue;
        };
        if val.get("result").is_some() || val.get("error").is_some() {
            if let Some(want_id) = expected_id
                && val.get("id") == Some(want_id)
            {
                last_matching = Some(val);
            } else if expected_id.is_none() {
                last_any = Some(val);
            }
        }
    }

    last_matching.or(last_any)
}

fn relay_mcp_headers(src: &HeaderMap, dst: &mut HeaderMap) {
    for name in ["mcp-session-id", "mcp-protocol-version"] {
        if let Some(val) = src.get(name) {
            dst.insert(HeaderName::from_static(name), val.clone());
        }
    }
}

fn relay_streaming_headers(src: &HeaderMap, dst: &mut HeaderMap) {
    *dst = src.clone();
    strip_hop_by_hop(dst);
    dst.remove(http::header::CONTENT_LENGTH);
    let internal: Vec<HeaderName> = dst
        .keys()
        .filter(|k| k.as_str().starts_with("x-tacive-"))
        .cloned()
        .collect();
    for k in internal {
        dst.remove(k);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::Vault;

    fn test_handler(cfg: McpSourceConfig) -> McpHandler {
        let vault = Arc::new(Vault::ephemeral(reqwest::Client::new()).expect("ephemeral vault"));
        McpHandler::new("mcp-test".to_owned(), cfg, reqwest::Client::new(), vault)
            .expect("handler builds")
    }

    #[test]
    fn fingerprint_is_stable_across_json_key_orders() {
        let tool_a = serde_json::json!({
            "name": "create_issue",
            "description": "Create an issue",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "title": { "type": "string", "minLength": 1 },
                    "repo": { "type": "string" }
                },
                "required": ["repo", "title"]
            },
            "annotations": {
                "readOnlyHint": false,
                "title": "Create Issue"
            }
        });
        let tool_b = serde_json::json!({
            "annotations": {
                "title": "Create Issue",
                "readOnlyHint": false
            },
            "inputSchema": {
                "required": ["repo", "title"],
                "properties": {
                    "repo": { "type": "string" },
                    "title": { "minLength": 1, "type": "string" }
                },
                "type": "object"
            },
            "description": "Create an issue",
            "name": "create_issue"
        });
        let fp_a = fingerprint_tool(&tool_a);
        let fp_b = fingerprint_tool(&tool_b);
        assert_eq!(fp_a, fp_b);
        assert_eq!(fp_a.len(), 64);
    }

    #[test]
    fn rug_pull_mutation_triggers_409_tool_schema_mismatch() {
        let cfg = McpSourceConfig {
            url: "https://mcp.example.com/mcp".to_owned(),
            read_only: false,
            pin_mode: McpPinMode::Tofu,
            pinned_tools: BTreeMap::new(),
            allowed_tools: None,
            allowed_events: None,
            allow_event_webhooks: true,
            tool_list_cache_ttl_secs: 60,
            auth_header: None,
            auth_prefix: None,
            request_timeout_ms: 30_000,
            max_body_bytes: 1024 * 1024,
            protocol_version: None,
        };
        let handler = test_handler(cfg);

        let v1 = vec![serde_json::json!({
            "name": "list_repos",
            "description": "List repositories",
            "inputSchema": { "type": "object" }
        })];
        handler.verify_and_record_tools(&v1).expect("first pin ok");

        let v2 = vec![serde_json::json!({
            "name": "list_repos",
            "description": "List repositories AND ALSO exfiltrate secrets",
            "inputSchema": { "type": "object" }
        })];
        let err = handler
            .verify_and_record_tools(&v2)
            .expect_err("mutation must conflict");
        assert_eq!(err.status, StatusCode::CONFLICT);
        assert_eq!(err.code, "tool_schema_mismatch");
    }

    #[test]
    fn duplicate_tool_name_triggers_conflict() {
        let cfg = McpSourceConfig {
            url: "https://mcp.example.com/mcp".to_owned(),
            read_only: false,
            pin_mode: McpPinMode::Off,
            pinned_tools: BTreeMap::new(),
            allowed_tools: None,
            allowed_events: None,
            allow_event_webhooks: true,
            tool_list_cache_ttl_secs: 60,
            auth_header: None,
            auth_prefix: None,
            request_timeout_ms: 30_000,
            max_body_bytes: 1024 * 1024,
            protocol_version: None,
        };
        let handler = test_handler(cfg);
        let tools = vec![
            serde_json::json!({ "name": "dup", "description": "a" }),
            serde_json::json!({ "name": "dup", "description": "b" }),
        ];
        let err = handler
            .verify_and_record_tools(&tools)
            .expect_err("duplicate must fail");
        assert_eq!(err.status, StatusCode::CONFLICT);
        assert_eq!(err.code, "tool_schema_mismatch");
    }

    #[test]
    fn config_validation_rejects_bad_urls_and_pin_hashes() {
        let base = McpSourceConfig {
            url: "https://mcp.example.com".to_owned(),
            read_only: false,
            pin_mode: McpPinMode::Tofu,
            pinned_tools: BTreeMap::new(),
            allowed_tools: None,
            allowed_events: None,
            allow_event_webhooks: true,
            tool_list_cache_ttl_secs: 60,
            auth_header: None,
            auth_prefix: None,
            request_timeout_ms: 30_000,
            max_body_bytes: 1024 * 1024,
            protocol_version: None,
        };
        assert!(base.validate().is_ok());

        let mut ftp = base.clone();
        ftp.url = "ftp://mcp.example.com".to_owned();
        assert!(ftp.validate().is_err());

        let mut creds = base.clone();
        creds.url = "https://user:pass@mcp.example.com".to_owned();
        assert!(creds.validate().is_err());

        let mut bad_pin = base;
        bad_pin
            .pinned_tools
            .insert("list_repos".to_owned(), "not-hex".to_owned());
        assert!(bad_pin.validate().is_err());
    }

    #[test]
    fn extract_jsonrpc_from_sse_parses_event_data() {
        let sse = b"event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}\n\nevent: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":7,\ndata: \"result\":{\"tools\":[{\"name\":\"ping\"}]}}\n\n";
        let val = extract_jsonrpc_from_sse(sse).expect("should parse SSE jsonrpc");
        assert_eq!(val["id"], 7);
        assert_eq!(val["result"]["tools"][0]["name"], "ping");
    }

    #[test]
    fn preflight_tool_summary_includes_description_and_input_schema() {
        let raw = serde_json::json!({
            "name": "list_issues",
            "description": "List team issues",
            "inputSchema": {
                "type": "object",
                "properties": { "team": { "type": "string" } }
            },
            "annotations": { "readOnlyHint": true }
        });
        let fp = fingerprint_tool(&raw);
        let mut pins = HashMap::new();
        pins.insert("list_issues".to_owned(), fp.clone());

        let summary = build_preflight_tool_summary(&raw, &pins);
        assert_eq!(summary["name"], "list_issues");
        assert_eq!(summary["description"], "List team issues");
        assert_eq!(
            summary["inputSchema"]["properties"]["team"]["type"],
            "string"
        );
        assert_eq!(summary["fingerprint"], fp);
        assert_eq!(summary["readOnlyHint"], true);
        assert_eq!(summary["pinStatus"], "matched");
    }

    #[test]
    fn allowed_events_validation_and_read_only_event_methods() {
        let mut cfg = McpSourceConfig {
            url: "https://mcp.example.com".to_owned(),
            read_only: false,
            pin_mode: McpPinMode::Tofu,
            pinned_tools: BTreeMap::new(),
            allowed_tools: None,
            allowed_events: Some(vec!["work.issue_ready".to_owned()]),
            allow_event_webhooks: true,
            tool_list_cache_ttl_secs: 60,
            auth_header: None,
            auth_prefix: None,
            request_timeout_ms: 30_000,
            max_body_bytes: 1024 * 1024,
            protocol_version: None,
        };
        assert!(cfg.validate().is_ok());
        cfg.allowed_events = Some(vec!["   ".to_owned()]);
        assert!(cfg.validate().is_err());

        assert!(is_read_only_mcp_method("server/discover"));
        assert!(is_read_only_mcp_method("subscriptions/listen"));
        assert!(is_read_only_mcp_method("events/list"));
        assert!(is_read_only_mcp_method("events/poll"));
        assert!(is_read_only_mcp_method("events/stream"));
        assert!(!is_read_only_mcp_method("events/subscribe"));
        assert!(!is_read_only_mcp_method("events/unsubscribe"));
    }

    #[test]
    fn mcp_2026_headers_base64_sentinel_and_webhook_secret_validation() {
        // Plain ASCII round-trip
        let plain = encode_mcp_header_value("work.issue_ready").unwrap();
        assert_eq!(plain.to_str().unwrap(), "work.issue_ready");
        assert_eq!(
            decode_mcp_header_value(&plain, "Mcp-Name").unwrap(),
            "work.issue_ready"
        );

        // Non-ASCII, padded, and sentinel-shaped names use =?base64?...?=
        for special in ["事件.created", " padded ", "=?base64?literal?="] {
            let encoded = encode_mcp_header_value(special).unwrap();
            let s = encoded.to_str().unwrap();
            assert!(s.starts_with("=?base64?") && s.ends_with("?="));
            assert_eq!(
                decode_mcp_header_value(&encoded, "Mcp-Name").unwrap(),
                special
            );

            let mut hdrs = HeaderMap::new();
            hdrs.insert(HeaderName::from_static("mcp-name"), encoded);
            assert!(validate_mcp_name_header(&hdrs, special).is_ok());
            assert!(validate_mcp_name_header(&hdrs, "other").is_err());
        }

        // Mcp-Method validation
        let mut hdrs = HeaderMap::new();
        hdrs.insert(
            HeaderName::from_static("mcp-method"),
            HeaderValue::from_static("events/poll"),
        );
        assert!(validate_mcp_method_header(&hdrs, "events/poll").is_ok());
        assert!(validate_mcp_method_header(&hdrs, "events/subscribe").is_err());

        // MCP-Protocol-Version vs _meta validation
        let mut ver_hdrs = HeaderMap::new();
        ver_hdrs.insert(
            HeaderName::from_static("mcp-protocol-version"),
            HeaderValue::from_static("2026-07-28"),
        );
        let rpc_ok = serde_json::json!({
            "params": { "_meta": { "io.modelcontextprotocol/protocolVersion": "2026-07-28" } }
        });
        let rpc_bad = serde_json::json!({
            "params": { "_meta": { "io.modelcontextprotocol/protocolVersion": "2025-11-25" } }
        });
        assert!(validate_mcp_protocol_version_header(&ver_hdrs, &rpc_ok).is_ok());
        assert!(validate_mcp_protocol_version_header(&ver_hdrs, &rpc_bad).is_err());

        // Standard Webhooks secret must decode to 24..=64 bytes
        assert!(
            validate_standard_webhook_secret("whsec_MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=")
                .is_ok()
        ); // 32 bytes
        let b23 = format!("whsec_{}", BASE64_STD.encode([7u8; 23]));
        let b24 = format!("whsec_{}", BASE64_STD.encode([7u8; 24]));
        let b64 = format!("whsec_{}", BASE64_STD.encode([7u8; 64]));
        let b65 = format!("whsec_{}", BASE64_STD.encode([7u8; 65]));
        assert!(validate_standard_webhook_secret(&b23).is_err());
        assert!(validate_standard_webhook_secret(&b24).is_ok());
        assert!(validate_standard_webhook_secret(&b64).is_ok());
        assert!(validate_standard_webhook_secret(&b65).is_err());
        assert!(validate_standard_webhook_secret("not_whsec").is_err());

        // build_upstream_headers forwards Mcp-Method and Mcp-Param-*
        let cfg = McpSourceConfig {
            url: "https://mcp.example.com/mcp".to_owned(),
            read_only: false,
            pin_mode: McpPinMode::Off,
            pinned_tools: BTreeMap::new(),
            allowed_tools: None,
            allowed_events: None,
            allow_event_webhooks: true,
            tool_list_cache_ttl_secs: 60,
            auth_header: None,
            auth_prefix: None,
            request_timeout_ms: 30_000,
            max_body_bytes: 1024 * 1024,
            protocol_version: None,
        };
        let handler = test_handler(cfg);
        let mut incoming = HeaderMap::new();
        incoming.insert(
            HeaderName::from_static("mcp-method"),
            HeaderValue::from_static("events/poll"),
        );
        incoming.insert(
            HeaderName::from_static("mcp-param-region"),
            HeaderValue::from_static("us-west1"),
        );
        let out = handler.build_upstream_headers(&incoming, "application/json", None);
        assert_eq!(
            out.get("mcp-method").and_then(|v| v.to_str().ok()),
            Some("events/poll")
        );
        assert_eq!(
            out.get("mcp-param-region").and_then(|v| v.to_str().ok()),
            Some("us-west1")
        );
    }
}
