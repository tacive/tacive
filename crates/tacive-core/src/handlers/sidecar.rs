//! Multi-protocol [`SidecarHandler`] bridging registered HTTP/UDS sidecars across
//! `http`, `sql` (JDBC), and `mcp` modes behind `tacive`'s envelope, policy engine,
//! Vault, and Governor.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use axum::body::{Body, to_bytes};
use axum::response::{IntoResponse, Response};
use futures_util::TryStreamExt;
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use serde::{Deserialize, Serialize};
use tacive_sdk::{
    ControlCtx, Handler, HandlerError, HandlerManifest, PolicyInput, RateHint, ReleaseOutcome,
    RequestCtx, SourceCapability,
};
use uuid::Uuid;

use crate::handlers::db::{
    ActiveCancelEntry, CancelRegistrationGuard, MAX_DB_BODY_BYTES, QueryRequestBody, RowFormat,
    add_governor_headers, caller_owner_key, parse_cancel_request, parse_local_cancel_payload,
    register_cancel, scoped_cancel_key, validate_query_id,
};
use crate::handlers::http::{
    MAX_POLICY_BODY_BYTES, acquire_options_from_headers, build_http_policy_input,
    read_reqwest_bytes_limited, sanitize_outbound_headers, strip_hop_by_hop,
};
use crate::handlers::mcp::{McpHandler, McpPinMode, McpSourceConfig};
use crate::handlers::sql_policy::{analyze_sql, build_sql_policy_input};
use crate::sidecars::{RegisteredSidecar, SidecarMode};
use crate::vault::Vault;

const DEFAULT_SCHEMA: &str = "public";
const DEFAULT_MAX_ROWS: usize = 10_000;
const MIN_MAX_ROWS: usize = 1;
const MAX_MAX_ROWS: usize = 100_000;
const MAX_FEEDBACK_LOG_ATTRS_BYTES: usize = 4_096;
const MAX_FEEDBACK_LOG_ATTR_KEYS: usize = 16;

/// Optional MCP behavior overrides when a source targets a `mode = "mcp"` sidecar.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SidecarMcpOptions {
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub pin_mode: Option<McpPinMode>,
    #[serde(default)]
    pub pinned_tools: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub allowed_tools: Option<Vec<String>>,
    #[serde(default)]
    pub allowed_events: Option<Vec<String>>,
    #[serde(default)]
    pub allow_event_webhooks: Option<bool>,
    #[serde(default)]
    pub tool_list_cache_ttl_secs: Option<u64>,
    #[serde(default)]
    pub auth_header: Option<String>,
    #[serde(default)]
    pub auth_prefix: Option<String>,
    #[serde(default)]
    pub protocol_version: Option<String>,
}

/// Source-level settings under `source.settings` when `handler = "sidecar"`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SidecarSourceConfig {
    pub sidecar: String,
    #[serde(default)]
    pub read_only: bool,
    #[serde(default)]
    pub default_schema: Option<String>,
    #[serde(default)]
    pub max_rows: Option<usize>,
    #[serde(default)]
    pub mcp: Option<SidecarMcpOptions>,
    #[serde(default = "default_empty_obj")]
    pub config: serde_json::Value,
}

fn default_empty_obj() -> serde_json::Value {
    serde_json::json!({})
}

impl SidecarSourceConfig {
    /// Validate sidecar reference name and source bounds.
    pub fn validate(&self) -> Result<(), String> {
        if self.sidecar.trim().is_empty() {
            return Err("sidecar `sidecar` reference name cannot be empty".to_owned());
        }
        if let Some(mcp) = &self.mcp
            && let Some(path) = &mcp.path
        {
            let trimmed = path.trim();
            if trimmed.is_empty() || !trimmed.starts_with('/') {
                return Err("sidecar `mcp.path` must start with `/`".to_owned());
            }
        }
        Ok(())
    }

    fn effective_default_schema(&self) -> &str {
        self.default_schema
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_SCHEMA)
    }

    fn effective_max_rows(&self) -> usize {
        self.max_rows
            .unwrap_or(DEFAULT_MAX_ROWS)
            .clamp(MIN_MAX_ROWS, MAX_MAX_ROWS)
    }
}

#[derive(Debug, Default, Deserialize)]
struct SidecarSecret {
    token: Option<String>,
}

/// Handler delegating traffic over HTTP or Unix Domain Socket to an operator-registered sidecar.
pub struct SidecarHandler {
    source_id: String,
    settings: SidecarSourceConfig,
    sidecar: Arc<RegisteredSidecar>,
    vault: Arc<Vault>,
    mcp_delegate: Option<McpHandler>,
    active_cancels: Arc<Mutex<HashMap<String, ActiveCancelEntry<()>>>>,
}

impl SidecarHandler {
    /// Construct and validate a sidecar-backed handler bound to a registered sidecar runtime.
    pub fn new(
        source_id: String,
        settings: SidecarSourceConfig,
        sidecar: Arc<RegisteredSidecar>,
        vault: Arc<Vault>,
    ) -> Result<Self, String> {
        settings.validate()?;

        let mcp_delegate = if sidecar.mode == SidecarMode::Mcp {
            let mcp_opts = settings.mcp.clone().unwrap_or_default();
            let path = mcp_opts
                .path
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("/mcp");
            let mut mcp_cfg = McpSourceConfig {
                url: sidecar.endpoint_url(path),
                read_only: settings.read_only,
                pin_mode: mcp_opts.pin_mode.unwrap_or_default(),
                pinned_tools: mcp_opts.pinned_tools.unwrap_or_default(),
                allowed_tools: mcp_opts.allowed_tools,
                allowed_events: mcp_opts.allowed_events,
                allow_event_webhooks: mcp_opts.allow_event_webhooks.unwrap_or(true),
                tool_list_cache_ttl_secs: mcp_opts.tool_list_cache_ttl_secs.unwrap_or(60),
                auth_header: mcp_opts.auth_header,
                auth_prefix: mcp_opts.auth_prefix,
                request_timeout_ms: sidecar.request_timeout_ms,
                max_body_bytes: sidecar.max_body_bytes,
                protocol_version: mcp_opts.protocol_version,
            };
            if !mcp_cfg.url.starts_with("http://") && !mcp_cfg.url.starts_with("https://") {
                mcp_cfg.url = sidecar.endpoint_url("/mcp");
            }
            let mut extra_headers = Vec::new();
            if let Some((name, val)) = sidecar.auth_header() {
                extra_headers.push((name.clone(), val.clone()));
            }
            if let Ok(src_val) = HeaderValue::from_str(&source_id) {
                extra_headers.push((HeaderName::from_static("x-tacive-source-id"), src_val));
            }
            Some(
                McpHandler::new(
                    source_id.clone(),
                    mcp_cfg,
                    sidecar.client.clone(),
                    Arc::clone(&vault),
                )?
                .with_extra_headers(extra_headers),
            )
        } else {
            None
        };

        Ok(Self {
            source_id,
            settings,
            sidecar,
            vault,
            mcp_delegate,
            active_cancels: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    async fn resolve_optional_http_token(
        &self,
        ctx: &RequestCtx,
    ) -> Result<(Option<String>, bool), HandlerError> {
        match ctx.secret::<SidecarSecret>().await {
            Ok(s) => {
                if let Some(tok) = s.token.as_deref().map(str::trim).filter(|v| !v.is_empty()) {
                    return Ok((Some(tok.to_owned()), false));
                }
            }
            Err(err) if err.code == "credential_missing" => {}
            Err(err) => return Err(err),
        }

        match ctx.oauth2_token().await {
            Ok(tok) => Ok((Some(tok), true)),
            Err(err) if err.code == "oauth2_token_missing" => Ok((None, false)),
            Err(err) => Err(err),
        }
    }

    async fn handle_http_mode(
        &self,
        ctx: RequestCtx,
        req: http::Request<Body>,
    ) -> Result<Response, HandlerError> {
        let (parts, body) = req.into_parts();
        let req_path = parts.uri.path();
        if req_path == "/_tacive" || req_path.starts_with("/_tacive/") {
            return Err(HandlerError::new(
                StatusCode::FORBIDDEN,
                "forbidden",
                "internal sidecar control endpoints cannot be called via data plane",
            ));
        }
        let needs_policy_body = ctx.policy_needs_attr_prefix("http.json.")
            || ctx.policy_needs_attr_prefix("request.body_bytes");
        let has_body = !matches!(parts.method, Method::GET | Method::HEAD);

        let (buffered_body, stream_body): (Option<bytes::Bytes>, Option<Body>) = if !has_body {
            (None, None)
        } else if needs_policy_body {
            let bytes = to_bytes(body, MAX_POLICY_BODY_BYTES).await.map_err(|_| {
                HandlerError::new(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "payload_too_large",
                    format!("request body exceeds {MAX_POLICY_BODY_BYTES} byte limit"),
                )
            })?;
            (Some(bytes), None)
        } else {
            (None, Some(body))
        };

        let policy_input = build_http_policy_input(
            &parts.method,
            &parts.uri,
            &parts.headers,
            buffered_body.as_deref(),
            needs_policy_body,
        );
        ctx.check_policy(&policy_input)?;

        let opts = acquire_options_from_headers(&parts.headers);
        let mut guard = ctx.admit(opts).await?;
        let queued_ms = guard.queued_ms;
        let remaining_slots = guard.stats.remaining_slots;
        let deadline = effective_sidecar_deadline(&guard, self.sidecar.request_timeout_ms);

        let path_and_query = parts.uri.path_and_query().map_or("/", |pq| pq.as_str());
        let target_url = self.sidecar.endpoint_url(path_and_query);
        let can_retry = buffered_body.is_some() || !has_body;

        let mut base_headers = sanitize_outbound_headers(&parts.headers);
        base_headers.remove(http::header::AUTHORIZATION);
        if let Some((auth_hdr, _)) = self.sidecar.auth_header() {
            base_headers.remove(auth_hdr);
        }
        self.sidecar.apply_auth(&mut base_headers);
        if let Ok(val) = HeaderValue::from_str(&self.source_id) {
            base_headers.insert(HeaderName::from_static("x-tacive-source-id"), val);
        }
        base_headers.insert(
            HeaderName::from_static("x-tacive-read-only"),
            HeaderValue::from_static(if ctx.caller.read_only || self.settings.read_only {
                "true"
            } else {
                "false"
            }),
        );
        let remaining_ms = deadline
            .saturating_duration_since(tokio::time::Instant::now())
            .as_millis() as u64;
        if let Ok(val) = HeaderValue::from_str(&remaining_ms.to_string()) {
            base_headers.insert(HeaderName::from_static("x-tacive-deadline-ms"), val);
        }
        if let Some(sub) = ctx.caller.subject.as_deref()
            && let Ok(val) = HeaderValue::from_str(sub)
        {
            base_headers.insert(HeaderName::from_static("x-tacive-caller-subject"), val);
        }

        let started = Instant::now();
        let mut stream_body = stream_body;
        let mut refreshed_401 = false;

        let resp = loop {
            let mut req_headers = base_headers.clone();
            let (vault_tok, is_oauth2) = self.resolve_optional_http_token(&ctx).await?;
            if let Some(tok) = vault_tok
                && let Ok(val) = HeaderValue::from_str(&tok)
            {
                req_headers.insert(HeaderName::from_static("x-tacive-secret-token"), val);
            }

            let req_body = if let Some(bytes) = &buffered_body {
                reqwest::Body::from(bytes.clone())
            } else if let Some(b) = stream_body.take() {
                reqwest::Body::wrap_stream(b.into_data_stream())
            } else {
                reqwest::Body::default()
            };

            let sent = tokio::time::timeout_at(
                deadline,
                self.sidecar
                    .client
                    .request(parts.method.clone(), &target_url)
                    .headers(req_headers)
                    .body(req_body)
                    .send(),
            )
            .await
            .map_err(|_| {
                HandlerError::new(
                    StatusCode::GATEWAY_TIMEOUT,
                    "sidecar_timeout",
                    format!(
                        "sidecar `{}` did not respond before timeout",
                        self.sidecar.name
                    ),
                )
            })?
            .map_err(|err| {
                let sanitized = err.without_url();
                HandlerError::new(
                    StatusCode::BAD_GATEWAY,
                    "sidecar_unreachable",
                    format!(
                        "sidecar `{}` request failed: {sanitized}",
                        self.sidecar.name
                    ),
                )
            })?;

            if sent.status() == StatusCode::UNAUTHORIZED
                && !refreshed_401
                && is_oauth2
                && can_retry
                && ctx.invalidate_oauth2_token().await
            {
                refreshed_401 = true;
                drop(sent);
                continue;
            }
            break sent;
        };

        ctx.log_attr("upstreamMs", started.elapsed().as_millis() as u64);
        let status = resp.status();
        let mut res_headers = resp.headers().clone();
        ctx.log_attr("upstreamStatus", status.as_u16());

        let (outcome, sidecar_attrs) = parse_sidecar_feedback(&res_headers, status);
        if let Some(attrs_val) = sidecar_attrs {
            ctx.log_attr("sidecarAttrs", attrs_val);
        }
        guard.set_outcome(outcome);

        strip_sidecar_internal_headers(&mut res_headers);
        add_governor_headers(&mut res_headers, queued_ms, remaining_slots);

        let stream = resp.bytes_stream().map_err(std::io::Error::other);
        let held_body = guard.attach_to_body(Body::from_stream(stream));
        let mut out_resp = Response::builder().status(status);
        if let Some(h) = out_resp.headers_mut() {
            *h = res_headers;
        }
        out_resp.body(held_body).map_err(|e| {
            HandlerError::new(
                StatusCode::BAD_GATEWAY,
                "bad_sidecar_response",
                e.to_string(),
            )
        })
    }

    async fn handle_sql_mode(
        &self,
        ctx: RequestCtx,
        req: http::Request<Body>,
    ) -> Result<Response, HandlerError> {
        let method = req.method().clone();
        let raw_path = req.uri().path().trim_end_matches('/');
        let normalized = if raw_path.is_empty() { "/" } else { raw_path };

        match (method, normalized) {
            (Method::POST, "/" | "/query") => self.handle_sql_query(ctx, req).await,
            (Method::GET, "/structure") => self.handle_sql_structure(ctx, req).await,
            (Method::POST, "/cancel") => self.handle_sql_cancel(ctx, req).await,
            (Method::GET | Method::POST, _) => Err(HandlerError::new(
                StatusCode::NOT_FOUND,
                "not_found",
                format!(
                    "unknown SQL sidecar route `{normalized}`; expected `/query`, `/structure`, or `/cancel`"
                ),
            )),
            _ => Err(HandlerError::new(
                StatusCode::METHOD_NOT_ALLOWED,
                "method_not_allowed",
                "unsupported HTTP method for SQL sidecar route",
            )),
        }
    }

    async fn handle_sql_query(
        &self,
        ctx: RequestCtx,
        req: http::Request<Body>,
    ) -> Result<Response, HandlerError> {
        let (parts, body) = req.into_parts();
        let body_bytes = to_bytes(body, MAX_DB_BODY_BYTES).await.map_err(|_| {
            HandlerError::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                "payload_too_large",
                format!("query payload exceeds {MAX_DB_BODY_BYTES} byte limit"),
            )
        })?;
        let parsed: QueryRequestBody = serde_json::from_slice(&body_bytes).map_err(|e| {
            HandlerError::new(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                format!("invalid query JSON: {e}"),
            )
        })?;
        let (items, is_batch) = parsed.to_items()?;
        let effective_read_only = ctx.caller.read_only || self.settings.read_only;
        let default_schema = self.settings.effective_default_schema();

        let mut ops = Vec::with_capacity(items.len());
        for item in &items {
            let analysis = analyze_sql(self.sidecar.sql_dialect, &item.sql, default_schema)?;
            if effective_read_only && !analysis.is_read_only {
                return Err(HandlerError::new(
                    StatusCode::FORBIDDEN,
                    "read_only_violation",
                    format!(
                        "read-only caller or source cannot execute `{}` query",
                        analysis.operation
                    ),
                ));
            }
            let policy_input = build_sql_policy_input(self.sidecar.sql_dialect.as_str(), &analysis);
            ctx.check_policy(&policy_input)?;
            ops.push(analysis.operation);
        }

        let query_id = match parsed.query_id.as_deref() {
            Some(raw) => validate_query_id(raw)?.to_owned(),
            None => Uuid::new_v4().to_string(),
        };

        if let Some(first_op) = ops.first() {
            ctx.log_attr("dbSqlOp", first_op.clone());
            ctx.log_attr("dbReadOnly", effective_read_only);
            ctx.log_attr("queryId", query_id.clone());
        }

        let opts = acquire_options_from_headers(&parts.headers);
        let guard = ctx.admit(opts).await?;
        let queued_ms = guard.queued_ms;
        let remaining_slots = guard.stats.remaining_slots;
        let deadline = effective_sidecar_deadline(&guard, self.sidecar.request_timeout_ms);

        let owner = caller_owner_key(&ctx.caller);
        let cancel_key = scoped_cancel_key(&owner, &query_id);
        let _cancel_guard: CancelRegistrationGuard<()> = register_cancel(
            Arc::clone(&self.active_cancels),
            cancel_key,
            ActiveCancelEntry { handle: (), owner },
        )?;

        let secret = self.vault.get_secret(&self.source_id).await?;
        let max_rows = parsed
            .max_rows
            .unwrap_or_else(|| self.settings.effective_max_rows())
            .clamp(MIN_MAX_ROWS, MAX_MAX_ROWS);
        let row_format = match parsed.row_format {
            RowFormat::Objects => "objects",
            RowFormat::Arrays => "arrays",
        };
        let timeout_ms = deadline
            .saturating_duration_since(tokio::time::Instant::now())
            .as_millis() as u64;

        let rpc_payload = serde_json::json!({
            "sourceId": self.source_id,
            "config": self.settings.config,
            "secret": secret,
            "sql": if is_batch { serde_json::Value::Null } else { serde_json::Value::String(items[0].sql.clone()) },
            "params": if is_batch { serde_json::Value::Array(Vec::new()) } else { serde_json::Value::Array(items[0].params.clone()) },
            "queries": items.iter().map(|i| serde_json::json!({ "sql": i.sql, "params": i.params })).collect::<Vec<_>>(),
            "readOnly": effective_read_only,
            "maxRows": max_rows,
            "rowFormat": row_format,
            "queryId": query_id,
            "timeoutMs": timeout_ms,
        });

        let mut out_headers = HeaderMap::new();
        self.sidecar.apply_auth(&mut out_headers);
        if let Ok(val) = HeaderValue::from_str(&self.source_id) {
            out_headers.insert(HeaderName::from_static("x-tacive-source-id"), val);
        }

        let started = Instant::now();
        let resp = tokio::time::timeout_at(
            deadline,
            self.sidecar
                .client
                .post(self.sidecar.endpoint_url("/query"))
                .headers(out_headers)
                .json(&rpc_payload)
                .send(),
        )
        .await
        .map_err(|_| {
            HandlerError::new(
                StatusCode::GATEWAY_TIMEOUT,
                "sidecar_timeout",
                format!(
                    "SQL sidecar `{}` timed out executing query",
                    self.sidecar.name
                ),
            )
        })?
        .map_err(|err| {
            let sanitized = err.without_url();
            HandlerError::new(
                StatusCode::BAD_GATEWAY,
                "sidecar_unreachable",
                format!(
                    "failed reaching SQL sidecar `{}`: {sanitized}",
                    self.sidecar.name
                ),
            )
        })?;

        ctx.log_attr("upstreamMs", started.elapsed().as_millis() as u64);
        let status = resp.status();
        let res_headers = resp.headers().clone();
        ctx.log_attr("upstreamStatus", status.as_u16());

        let (outcome, sidecar_attrs) = parse_sidecar_feedback(&res_headers, status);
        if let Some(attrs_val) = sidecar_attrs {
            ctx.log_attr("sidecarAttrs", attrs_val);
        }

        let resp_bytes =
            read_reqwest_bytes_limited(resp, self.sidecar.max_body_bytes, deadline).await?;
        guard.finish(outcome);

        if !status.is_success() {
            return Err(map_sidecar_rpc_error(
                status,
                &resp_bytes,
                &self.sidecar.name,
            ));
        }

        let mut out_resp = Response::builder().status(status);
        if let Some(h) = out_resp.headers_mut() {
            h.insert(
                http::header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            );
            add_governor_headers(h, queued_ms, remaining_slots);
        }
        out_resp.body(Body::from(resp_bytes)).map_err(|e| {
            HandlerError::new(
                StatusCode::BAD_GATEWAY,
                "bad_sidecar_response",
                e.to_string(),
            )
        })
    }

    async fn handle_sql_structure(
        &self,
        ctx: RequestCtx,
        req: http::Request<Body>,
    ) -> Result<Response, HandlerError> {
        let (parts, _) = req.into_parts();
        let mut attrs = BTreeMap::new();
        attrs.insert(
            "sql.op".to_owned(),
            serde_json::Value::String("SELECT".to_owned()),
        );
        attrs.insert("sql.read_only".to_owned(), serde_json::Value::Bool(true));
        attrs.insert(
            "sql.dialect".to_owned(),
            serde_json::Value::String(self.sidecar.sql_dialect.as_str().to_owned()),
        );
        ctx.check_policy(&PolicyInput {
            action: "sql:select".to_owned(),
            resources: vec!["information_schema.*".to_owned()],
            attrs,
        })?;

        let opts = acquire_options_from_headers(&parts.headers);
        let guard = ctx.admit(opts).await?;
        let queued_ms = guard.queued_ms;
        let remaining_slots = guard.stats.remaining_slots;
        let deadline = effective_sidecar_deadline(&guard, self.sidecar.request_timeout_ms);

        let secret = self.vault.get_secret(&self.source_id).await?;
        let rpc_payload = serde_json::json!({
            "sourceId": self.source_id,
            "config": self.settings.config,
            "secret": secret,
            "timeoutMs": deadline
                .saturating_duration_since(tokio::time::Instant::now())
                .as_millis() as u64,
        });

        let mut out_headers = HeaderMap::new();
        self.sidecar.apply_auth(&mut out_headers);
        if let Ok(val) = HeaderValue::from_str(&self.source_id) {
            out_headers.insert(HeaderName::from_static("x-tacive-source-id"), val);
        }

        let started = Instant::now();
        let resp = tokio::time::timeout_at(
            deadline,
            self.sidecar
                .client
                .post(self.sidecar.endpoint_url("/structure"))
                .headers(out_headers)
                .json(&rpc_payload)
                .send(),
        )
        .await
        .map_err(|_| {
            HandlerError::new(
                StatusCode::GATEWAY_TIMEOUT,
                "sidecar_timeout",
                format!(
                    "SQL sidecar `{}` timed out reading schema",
                    self.sidecar.name
                ),
            )
        })?
        .map_err(|err| {
            let sanitized = err.without_url();
            HandlerError::new(
                StatusCode::BAD_GATEWAY,
                "sidecar_unreachable",
                format!(
                    "failed reaching SQL sidecar `{}`: {sanitized}",
                    self.sidecar.name
                ),
            )
        })?;

        ctx.log_attr("upstreamMs", started.elapsed().as_millis() as u64);
        let status = resp.status();
        let res_headers = resp.headers().clone();
        ctx.log_attr("upstreamStatus", status.as_u16());

        let (outcome, sidecar_attrs) = parse_sidecar_feedback(&res_headers, status);
        if let Some(attrs_val) = sidecar_attrs {
            ctx.log_attr("sidecarAttrs", attrs_val);
        }
        let resp_bytes =
            read_reqwest_bytes_limited(resp, self.sidecar.max_body_bytes, deadline).await?;
        guard.finish(outcome);

        if !status.is_success() {
            return Err(map_sidecar_rpc_error(
                status,
                &resp_bytes,
                &self.sidecar.name,
            ));
        }

        let filtered_bytes = filter_sidecar_structure_json(
            &ctx,
            self.sidecar.sql_dialect.as_str(),
            self.settings.effective_default_schema(),
            &resp_bytes,
        )
        .unwrap_or_else(|| resp_bytes.clone());

        let mut out_resp = Response::builder().status(status);
        if let Some(h) = out_resp.headers_mut() {
            h.insert(
                http::header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            );
            add_governor_headers(h, queued_ms, remaining_slots);
        }
        out_resp.body(Body::from(filtered_bytes)).map_err(|e| {
            HandlerError::new(
                StatusCode::BAD_GATEWAY,
                "bad_sidecar_response",
                e.to_string(),
            )
        })
    }

    async fn cancel_local_query(
        &self,
        caller_owner: &str,
        qid: &str,
    ) -> Result<bool, HandlerError> {
        let cancel_key = scoped_cancel_key(caller_owner, qid);
        {
            let map = self
                .active_cancels
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let Some(active) = map.get(&cancel_key) else {
                return Ok(false);
            };
            if active.owner != caller_owner {
                return Err(HandlerError::new(
                    StatusCode::FORBIDDEN,
                    "forbidden",
                    "cannot cancel another caller's query",
                ));
            }
        }

        let mut out_headers = HeaderMap::new();
        self.sidecar.apply_auth(&mut out_headers);
        let deadline =
            tokio::time::Instant::now() + Duration::from_millis(self.sidecar.request_timeout_ms);
        let resp = tokio::time::timeout_at(
            deadline,
            self.sidecar
                .client
                .post(self.sidecar.endpoint_url("/cancel"))
                .headers(out_headers)
                .json(&serde_json::json!({
                    "sourceId": self.source_id,
                    "queryId": qid,
                }))
                .send(),
        )
        .await
        .map_err(|_| {
            HandlerError::new(
                StatusCode::GATEWAY_TIMEOUT,
                "sidecar_timeout",
                "sidecar cancel timed out",
            )
        })?
        .map_err(|err| {
            let sanitized = err.without_url();
            HandlerError::new(
                StatusCode::BAD_GATEWAY,
                "sidecar_unreachable",
                format!("sidecar cancel failed: {sanitized}"),
            )
        })?;

        if !resp.status().is_success() {
            return Err(HandlerError::new(
                StatusCode::BAD_GATEWAY,
                "sidecar_cancel_failed",
                format!("sidecar /cancel returned status {}", resp.status()),
            ));
        }

        Ok(true)
    }

    async fn handle_sql_cancel(
        &self,
        ctx: RequestCtx,
        req: http::Request<Body>,
    ) -> Result<Response, HandlerError> {
        let (caller_owner, qid) = parse_cancel_request(&ctx.caller, req).await?;
        let cancelled = if self.cancel_local_query(&caller_owner, &qid).await? {
            true
        } else {
            ctx.forward_cancel(&caller_owner, &qid).await?
        };
        if !cancelled {
            return Err(HandlerError::new(
                StatusCode::NOT_FOUND,
                "query_not_found",
                format!("no active query `{qid}`"),
            ));
        }

        Ok(axum::Json(serde_json::json!({
            "queryId": qid,
            "cancelled": true,
        }))
        .into_response())
    }
}

#[async_trait]
impl Handler for SidecarHandler {
    fn manifest(&self) -> HandlerManifest {
        let (request_kind, capabilities) = match self.sidecar.mode {
            SidecarMode::Http => ("sidecar", vec![SourceCapability::Http]),
            SidecarMode::Sql => (
                "query",
                vec![SourceCapability::SqlQuery, SourceCapability::CsvExport],
            ),
            SidecarMode::Mcp => ("mcp", vec![SourceCapability::Mcp]),
        };
        HandlerManifest {
            kind: "sidecar",
            request_kind,
            enforces_method_scopes: self.sidecar.mode == SidecarMode::Http,
            capabilities,
            config_schema: serde_json::json!({
                "type": "object",
                "required": ["sidecar"],
                "properties": {
                    "sidecar": { "type": "string" },
                    "read_only": { "type": "boolean" },
                    "default_schema": { "type": "string" },
                    "max_rows": { "type": "integer", "minimum": 1, "maximum": 100000 },
                    "mcp": { "type": "object" },
                    "config": { "type": "object" }
                }
            }),
        }
    }

    async fn handle(
        &self,
        ctx: RequestCtx,
        req: http::Request<Body>,
    ) -> Result<Response, HandlerError> {
        match self.sidecar.mode {
            SidecarMode::Mcp => {
                let delegate = self.mcp_delegate.as_ref().ok_or_else(|| {
                    HandlerError::new(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "invalid_sidecar",
                        "MCP delegate missing for MCP sidecar mode",
                    )
                })?;
                delegate.handle(ctx, req).await
            }
            SidecarMode::Http => self.handle_http_mode(ctx, req).await,
            SidecarMode::Sql => self.handle_sql_mode(ctx, req).await,
        }
    }

    async fn control_action(
        &self,
        ctx: ControlCtx,
        action: &str,
        payload: serde_json::Value,
    ) -> Result<serde_json::Value, HandlerError> {
        if !valid_action_slug(action) {
            return Err(HandlerError::new(
                StatusCode::BAD_REQUEST,
                "invalid_action",
                "action must be 1..=64 ASCII alphanumeric characters, `-`, or `_`",
            ));
        }

        if self.sidecar.mode == SidecarMode::Sql && action == "cancel_local_query" {
            let (caller_owner, qid) = parse_local_cancel_payload(payload)?;
            let cancelled = self.cancel_local_query(&caller_owner, &qid).await?;
            return Ok(serde_json::json!({ "cancelled": cancelled }));
        }

        if self.sidecar.mode == SidecarMode::Mcp
            && action == "preflight"
            && let Some(delegate) = &self.mcp_delegate
        {
            return delegate.control_action(ctx, action, payload).await;
        }

        let secret = self.vault.get_secret(&self.source_id).await?;
        let target_path = if self.sidecar.mode == SidecarMode::Sql && action == "preflight" {
            "/preflight".to_owned()
        } else {
            format!("/_tacive/actions/{action}")
        };

        let mut out_headers = HeaderMap::new();
        self.sidecar.apply_auth(&mut out_headers);
        if let Ok(val) = HeaderValue::from_str(&self.source_id) {
            out_headers.insert(HeaderName::from_static("x-tacive-source-id"), val);
        }

        let deadline =
            tokio::time::Instant::now() + Duration::from_millis(self.sidecar.request_timeout_ms);
        let resp = tokio::time::timeout_at(
            deadline,
            self.sidecar
                .client
                .post(self.sidecar.endpoint_url(&target_path))
                .headers(out_headers)
                .json(&serde_json::json!({
                    "sourceId": self.source_id,
                    "config": self.settings.config,
                    "secret": secret,
                    "payload": payload,
                }))
                .send(),
        )
        .await
        .map_err(|_| {
            HandlerError::new(
                StatusCode::GATEWAY_TIMEOUT,
                "sidecar_timeout",
                format!(
                    "sidecar `{}` action `{action}` timed out",
                    self.sidecar.name
                ),
            )
        })?
        .map_err(|err| {
            let sanitized = err.without_url();
            HandlerError::new(
                StatusCode::BAD_GATEWAY,
                "sidecar_unreachable",
                format!(
                    "sidecar `{}` action `{action}` failed: {sanitized}",
                    self.sidecar.name
                ),
            )
        })?;

        let status = resp.status();
        let bytes = read_reqwest_bytes_limited(resp, self.sidecar.max_body_bytes, deadline).await?;
        if status == StatusCode::NOT_FOUND {
            return Err(HandlerError::unsupported(format!(
                "sidecar `{}` does not support action `{action}`",
                self.sidecar.name
            )));
        }
        if !status.is_success() {
            return Err(map_sidecar_rpc_error(status, &bytes, &self.sidecar.name));
        }

        serde_json::from_slice(&bytes).map_err(|e| {
            HandlerError::new(
                StatusCode::BAD_GATEWAY,
                "bad_sidecar_response",
                format!(
                    "sidecar `{}` action `{action}` returned invalid JSON: {e}",
                    self.sidecar.name
                ),
            )
        })
    }
}

fn filter_sidecar_structure_json(
    ctx: &RequestCtx,
    dialect: &str,
    default_schema: &str,
    raw: &[u8],
) -> Option<Vec<u8>> {
    let mut val: serde_json::Value = serde_json::from_slice(raw).ok()?;
    let obj = val.as_object_mut()?;
    let tables = obj.get_mut("tables")?.as_array_mut()?;
    tables.retain(|item| {
        let Some(name) = item.get("name").and_then(|v| v.as_str()) else {
            return false;
        };
        let schema = item
            .get("schema")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or(default_schema);
        let qualified = format!(
            "{}.{}",
            schema.to_ascii_lowercase(),
            name.to_ascii_lowercase()
        );
        let mut attrs = BTreeMap::new();
        attrs.insert("sql.dialect".to_owned(), serde_json::json!(dialect));
        let dec = ctx.evaluate_policy(
            &PolicyInput {
                action: "sql:select".to_owned(),
                resources: vec![qualified],
                attrs,
            },
            None,
        );
        dec.effect != "deny"
    });
    serde_json::to_vec(&val).ok()
}

fn effective_sidecar_deadline(
    guard: &tacive_sdk::SlotGuard,
    timeout_ms: u64,
) -> tokio::time::Instant {
    let custom = tokio::time::Instant::now() + Duration::from_millis(timeout_ms);
    custom.min(guard.request_deadline)
}

pub fn valid_action_slug(action: &str) -> bool {
    !action.is_empty()
        && action.len() <= 64
        && action
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

pub fn parse_sidecar_feedback(
    headers: &HeaderMap,
    status: StatusCode,
) -> (ReleaseOutcome, Option<serde_json::Value>) {
    let throttled_header = headers
        .get("x-tacive-throttled")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    let throttled = if status == StatusCode::TOO_MANY_REQUESTS || throttled_header {
        1
    } else {
        0
    };

    let limit_rpm = headers
        .get("x-tacive-rate-limit-rpm")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u32>().ok());
    let remaining = headers
        .get("x-tacive-rate-remaining")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u32>().ok());
    let reset_ms = headers
        .get("x-tacive-rate-reset-ms")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok());

    let rate_hint = if limit_rpm.is_some() || remaining.is_some() || reset_ms.is_some() {
        Some(RateHint {
            limit_rpm,
            remaining,
            reset_ms,
        })
    } else {
        None
    };

    let sidecar_attrs = headers
        .get("x-tacive-log-attrs")
        .and_then(|v| v.to_str().ok())
        .filter(|s| s.len() <= MAX_FEEDBACK_LOG_ATTRS_BYTES)
        .and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok())
        .filter(|val| {
            val.as_object()
                .is_some_and(|m| m.len() <= MAX_FEEDBACK_LOG_ATTR_KEYS)
        });

    (
        ReleaseOutcome {
            status: Some(status.as_u16()),
            throttled,
            rate_hint,
        },
        sidecar_attrs,
    )
}

fn strip_sidecar_internal_headers(headers: &mut HeaderMap) {
    strip_hop_by_hop(headers);
    headers.remove(http::header::CONTENT_LENGTH);
    let keys: Vec<HeaderName> = headers
        .keys()
        .filter(|k| k.as_str().starts_with("x-tacive-"))
        .cloned()
        .collect();
    for k in keys {
        headers.remove(k);
    }
}

fn map_sidecar_rpc_error(status: StatusCode, bytes: &[u8], sidecar_name: &str) -> HandlerError {
    let parsed_msg = serde_json::from_slice::<serde_json::Value>(bytes)
        .ok()
        .and_then(|v| {
            v.get("message")
                .or_else(|| v.get("error"))
                .and_then(|m| m.as_str())
                .map(str::to_owned)
        })
        .unwrap_or_else(|| format!("sidecar `{sidecar_name}` returned HTTP {status}"));
    let out_status = if status.is_client_error() {
        status
    } else {
        StatusCode::BAD_GATEWAY
    };
    HandlerError::new(out_status, "sidecar_error", parsed_msg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn feedback_header_parser_extracts_rate_hints_and_bounds_log_attrs() {
        let mut headers = HeaderMap::new();
        headers.insert("x-tacive-throttled", HeaderValue::from_static("1"));
        headers.insert("x-tacive-rate-limit-rpm", HeaderValue::from_static("120"));
        headers.insert("x-tacive-rate-remaining", HeaderValue::from_static("9"));
        headers.insert("x-tacive-rate-reset-ms", HeaderValue::from_static("5000"));
        headers.insert(
            "x-tacive-log-attrs",
            HeaderValue::from_static("{\"plugin\":\"py\",\"rows\":3}"),
        );

        let (outcome, attrs) = parse_sidecar_feedback(&headers, StatusCode::OK);
        assert_eq!(outcome.status, Some(200));
        assert_eq!(outcome.throttled, 1);
        let hint = outcome.rate_hint.expect("rate hint parsed");
        assert_eq!(hint.limit_rpm, Some(120));
        assert_eq!(hint.remaining, Some(9));
        assert_eq!(hint.reset_ms, Some(5000));
        assert_eq!(attrs.expect("attrs parsed")["plugin"], "py");

        // Non-object or oversized JSON log-attrs are ignored safely.
        let mut bad_headers = HeaderMap::new();
        bad_headers.insert("x-tacive-log-attrs", HeaderValue::from_static("[1,2,3]"));
        let (outcome2, attrs2) = parse_sidecar_feedback(&bad_headers, StatusCode::OK);
        assert_eq!(outcome2.throttled, 0);
        assert!(attrs2.is_none());
    }

    #[test]
    fn action_slug_and_source_config_validation() {
        assert!(valid_action_slug("preflight"));
        assert!(valid_action_slug("list_drivers"));
        assert!(valid_action_slug("sync-schema-2"));
        assert!(!valid_action_slug(""));
        assert!(!valid_action_slug("../secret"));
        assert!(!valid_action_slug("bad action"));

        let bad = SidecarSourceConfig {
            sidecar: "   ".to_owned(),
            ..Default::default()
        };
        assert!(bad.validate().is_err());

        let bad_mcp_path = SidecarSourceConfig {
            sidecar: "py-mcp".to_owned(),
            mcp: Some(SidecarMcpOptions {
                path: Some("no-leading-slash".to_owned()),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(bad_mcp_path.validate().is_err());
    }

    struct StubCancelForwarder {
        response: Result<bool, HandlerError>,
        calls: Arc<Mutex<Vec<(String, String, String)>>>,
    }

    #[async_trait]
    impl tacive_sdk::QueryCancelForwarder for StubCancelForwarder {
        async fn forward_cancel(
            &self,
            source_id: &str,
            caller_owner: &str,
            query_id: &str,
        ) -> Result<bool, HandlerError> {
            self.calls.lock().unwrap().push((
                source_id.to_owned(),
                caller_owner.to_owned(),
                query_id.to_owned(),
            ));
            self.response.clone()
        }
    }

    struct StubRuntimeHandle {
        forwarder: Arc<dyn tacive_sdk::QueryCancelForwarder>,
    }

    #[async_trait]
    impl tacive_sdk::RuntimeHandle for StubRuntimeHandle {
        async fn admit(
            &self,
            _token_id: Option<&str>,
            _opts: tacive_sdk::AdmitOptions,
        ) -> Result<tacive_sdk::SlotGuard, HandlerError> {
            unreachable!()
        }

        async fn secret_raw(&self) -> Result<Option<serde_json::Value>, HandlerError> {
            Ok(None)
        }

        async fn oauth2_token(&self, _subject: Option<&str>) -> Result<String, HandlerError> {
            unreachable!()
        }

        async fn invalidate_oauth2_token(&self, _subject: Option<&str>) -> bool {
            false
        }

        fn policy_needs_attr_prefix(&self, _prefix: &str) -> bool {
            false
        }

        fn evaluate_policy(
            &self,
            _input: &PolicyInput,
            _deferred_attr_prefix: Option<&str>,
        ) -> tacive_sdk::PolicyDecision {
            unreachable!()
        }

        fn check_policy(
            &self,
            _input: &PolicyInput,
        ) -> Result<tacive_sdk::PolicyDecision, HandlerError> {
            unreachable!()
        }

        fn record_log_attr(&self, _key: &'static str, _value: serde_json::Value) {}

        fn cache_max_ttl_secs(&self) -> u64 {
            0
        }

        async fn cache_get(&self, _key: &str) -> Option<tacive_sdk::CachedResponse> {
            None
        }

        async fn cache_put(&self, _key: &str, _entry: tacive_sdk::CachedResponse) {}

        async fn forward_cancel(
            &self,
            caller_owner: &str,
            query_id: &str,
        ) -> Result<bool, HandlerError> {
            self.forwarder
                .forward_cancel("sql-src", caller_owner, query_id)
                .await
        }
    }

    async fn spawn_cancel_stub_server(expected_hits: Arc<Mutex<Vec<serde_json::Value>>>) -> String {
        use axum::routing::post;
        let app = axum::Router::new().route(
            "/cancel",
            post({
                let hits = Arc::clone(&expected_hits);
                move |axum::Json(payload): axum::Json<serde_json::Value>| async move {
                    hits.lock().unwrap().push(payload);
                    axum::Json(serde_json::json!({ "cancelled": true }))
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        format!("http://{addr}")
    }

    fn build_sql_sidecar_handler(url: String) -> SidecarHandler {
        let reg = crate::SidecarRegistry::new();
        let cfg = crate::SidecarConfig {
            url: Some(url),
            mode: SidecarMode::Sql,
            ..Default::default()
        };
        let registered = reg.register("jdbc-dialer", &cfg).unwrap();
        let vault = Arc::new(crate::Vault::new(
            crate::SecretSealer::ephemeral().unwrap(),
            Arc::new(crate::MemoryVaultStore::default()),
            crate::default_http_client().unwrap(),
        ));
        SidecarHandler::new(
            "sql-src".to_owned(),
            SidecarSourceConfig {
                sidecar: "jdbc-dialer".to_owned(),
                ..Default::default()
            },
            registered,
            vault,
        )
        .unwrap()
    }

    #[tokio::test]
    async fn handle_sql_cancel_delegates_on_miss_and_enforces_owner() {
        let hits = Arc::new(Mutex::new(Vec::new()));
        let url = spawn_cancel_stub_server(Arc::clone(&hits)).await;
        let handler = build_sql_sidecar_handler(url);

        // 1. Forwarder returns true on local miss -> 200 OK
        let calls = Arc::new(Mutex::new(Vec::new()));
        let runtime = Arc::new(StubRuntimeHandle {
            forwarder: Arc::new(StubCancelForwarder {
                response: Ok(true),
                calls: Arc::clone(&calls),
            }),
        });
        let caller = tacive_sdk::CallerIdentity {
            subject: Some("alice".to_owned()),
            ..Default::default()
        };
        let ctx = RequestCtx::new(
            "sql-src".to_owned(),
            caller.clone(),
            Arc::new(serde_json::json!({})),
            runtime,
        );
        let req = http::Request::builder()
            .method(Method::POST)
            .uri("/cancel")
            .body(Body::from(r#"{"query_id":"q-remote"}"#))
            .unwrap();
        let resp = handler.handle(ctx, req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            calls.lock().unwrap().as_slice(),
            &[(
                "sql-src".to_owned(),
                "sub:alice".to_owned(),
                "q-remote".to_owned()
            )]
        );

        // 2. Forwarder returns false -> 404 query_not_found
        let runtime_miss = Arc::new(StubRuntimeHandle {
            forwarder: Arc::new(StubCancelForwarder {
                response: Ok(false),
                calls: Arc::new(Mutex::new(Vec::new())),
            }),
        });
        let ctx_miss = RequestCtx::new(
            "sql-src".to_owned(),
            caller.clone(),
            Arc::new(serde_json::json!({})),
            runtime_miss,
        );
        let req_miss = http::Request::builder()
            .method(Method::POST)
            .uri("/cancel")
            .body(Body::from(r#"{"query_id":"q-missing"}"#))
            .unwrap();
        let err = handler.handle(ctx_miss, req_miss).await.unwrap_err();
        assert_eq!(err.code, "query_not_found");

        // 3. Anonymous caller is rejected with 403 before forwarding
        let anon_calls = Arc::new(Mutex::new(Vec::new()));
        let runtime_anon = Arc::new(StubRuntimeHandle {
            forwarder: Arc::new(StubCancelForwarder {
                response: Ok(true),
                calls: Arc::clone(&anon_calls),
            }),
        });
        let ctx_anon = RequestCtx::new(
            "sql-src".to_owned(),
            tacive_sdk::CallerIdentity::default(),
            Arc::new(serde_json::json!({})),
            runtime_anon,
        );
        let req_anon = http::Request::builder()
            .method(Method::POST)
            .uri("/cancel")
            .body(Body::from(r#"{"query_id":"q-remote"}"#))
            .unwrap();
        let anon_err = handler.handle(ctx_anon, req_anon).await.unwrap_err();
        assert_eq!(anon_err.status, StatusCode::FORBIDDEN);
        assert!(anon_calls.lock().unwrap().is_empty());

        // 4. control_action("cancel_local_query") cancels registered local query only for owning caller
        let _guard = register_cancel(
            Arc::clone(&handler.active_cancels),
            scoped_cancel_key("sub:alice", "q-local"),
            ActiveCancelEntry {
                owner: "sub:alice".to_owned(),
                handle: (),
            },
        )
        .unwrap();
        let ctrl_ctx = ControlCtx {
            source_id: "sql-src".to_owned(),
            config: Arc::new(serde_json::json!({})),
        };
        let wrong_owner = handler
            .control_action(
                ctrl_ctx.clone(),
                "cancel_local_query",
                serde_json::json!({ "callerOwner": "sub:bob", "queryId": "q-local" }),
            )
            .await
            .unwrap();
        assert_eq!(wrong_owner["cancelled"], serde_json::json!(false));
        assert!(hits.lock().unwrap().is_empty());

        let right_owner = handler
            .control_action(
                ctrl_ctx,
                "cancel_local_query",
                serde_json::json!({ "callerOwner": "sub:alice", "queryId": "q-local" }),
            )
            .await
            .unwrap();
        assert_eq!(right_owner["cancelled"], serde_json::json!(true));
        assert_eq!(hits.lock().unwrap().len(), 1);
    }
}
