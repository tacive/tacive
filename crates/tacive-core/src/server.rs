//! Axum HTTP router combining the `/__admin/*` control surface, OAuth Connect
//! callback/login endpoints, and the caller-facing non-bypassable envelope.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use http::{HeaderMap, StatusCode};
use serde::Deserialize;
use tacive_sdk::{
    AccessLogEntry, CallerIdentity, CapacityCoordinator, CapacityGroupConfig, ControlCtx,
    GovernorSnapshot, HandlerError, OAuthCallback, OAuthConnectSpec, PolicyDecision, PolicyInput,
    ResponseCache,
};
use tokio::sync::broadcast::error::RecvError;

use crate::auth::constant_time_eq;
use crate::auth_providers::AuthProviderRegistry;
use crate::config::{SourceConfig, build_source_entry};
use crate::connectors::ConnectorRegistry;
use crate::envelope::{ResolverMode, handle_envelope};
use crate::logs::{
    BatchingLogSink, LiveEvent, LiveMetricsHub, LiveSubscription, LogQueryFilter,
    MAX_LOG_QUERY_LIMIT, RotatingJsonlLogStore,
};
use crate::mcp_server::{
    McpAuthVerifier, McpServerMetrics, http_mcp_delete, http_mcp_get, http_mcp_post,
};
use crate::oauth_connect::{ConnectStartParams, OAuthConnectEngine, sanitize_oauth_error};
use crate::policy::{evaluate_token_allow_only, flatten_json_attrs};
use crate::registry::{AccessLogSink, SourceRegistry};
use crate::sidecars::SidecarRegistry;
use crate::vault::{CodeExchangeParams, Vault};

pub struct AppState {
    pub resolver: ResolverMode,
    pub sources: SourceRegistry,
    pub connectors: Arc<ConnectorRegistry>,
    pub auth_providers: Arc<AuthProviderRegistry>,
    pub sidecars: Arc<SidecarRegistry>,
    pub vault: Arc<Vault>,
    pub response_cache: Arc<dyn ResponseCache>,
    pub capacity: Arc<dyn CapacityCoordinator>,
    pub http_client: reqwest::Client,
    pub oauth_connect: Arc<OAuthConnectEngine>,
    pub public_base_url: Option<String>,
    pub log_sink: Arc<dyn AccessLogSink>,
    pub log_batcher: Option<Arc<BatchingLogSink>>,
    pub log_store: Option<Arc<RotatingJsonlLogStore>>,
    pub live_hub: Arc<LiveMetricsHub>,
    pub admin_token: Option<String>,
    pub mcp_auth: Arc<dyn McpAuthVerifier>,
    pub mcp_metrics: Arc<McpServerMetrics>,
}

impl AppState {
    /// Flush any buffered background access logs cleanly (e.g. on graceful shutdown).
    pub async fn flush_logs(&self) {
        if let Some(batcher) = &self.log_batcher {
            batcher.flush().await;
        }
    }

    /// Query newest-first access logs across persistent rotating JSONL storage (if configured)
    /// or fall back to the bounded in-memory ring buffer.
    pub async fn query_logs(&self, filter: LogQueryFilter, limit: usize) -> Vec<AccessLogEntry> {
        let limit = limit.clamp(1, MAX_LOG_QUERY_LIMIT);
        if let Some(store) = &self.log_store {
            if let Some(batcher) = &self.log_batcher
                && tokio::time::timeout(Duration::from_millis(250), batcher.flush())
                    .await
                    .is_err()
            {
                return self.live_hub.search_recent(&filter, limit);
            }
            return store.query(filter, limit).await;
        }
        self.live_hub.search_recent(&filter, limit)
    }
}

pub fn build_router(state: Arc<AppState>) -> Router {
    let admin_routes = Router::new()
        .route("/__admin/health", get(admin_health))
        .route("/__admin/connectors", get(admin_connectors))
        .route("/__admin/auth-providers", get(admin_auth_providers))
        .route("/__admin/sidecars", get(admin_list_sidecars))
        .route(
            "/__admin/sidecars/{name}/manifest",
            get(admin_sidecar_manifest),
        )
        .route("/__admin/capacity-groups", get(admin_list_capacity_groups))
        .route(
            "/__admin/capacity-groups/{id}",
            get(admin_get_capacity_group)
                .put(admin_upsert_capacity_group)
                .delete(admin_delete_capacity_group),
        )
        .route("/__admin/sources", get(admin_list_sources))
        .route(
            "/__admin/sources/{id}",
            get(admin_source)
                .put(admin_upsert_source)
                .delete(admin_delete_source),
        )
        .route(
            "/__admin/sources/{id}/tokens/revoke",
            post(admin_revoke_token),
        )
        .route(
            "/__admin/sources/{id}/connect/start",
            post(admin_connect_start),
        )
        .route(
            "/__admin/sources/{id}/policy/explain",
            post(admin_policy_explain),
        )
        .route(
            "/__admin/sources/{id}/actions/{action}",
            post(admin_source_action),
        )
        .route(
            "/__admin/sources/{id}/cache",
            delete(admin_purge_source_cache),
        )
        .route("/__admin/sources/{id}/live", get(admin_source_live))
        .route("/__admin/logs/recent", get(admin_recent_logs))
        .route_layer(axum::middleware::from_fn_with_state(
            Arc::clone(&state),
            require_admin_middleware,
        ));

    Router::new()
        .route("/healthz", get(healthz))
        .merge(admin_routes)
        .route("/credentials/connect/login", get(connect_login))
        .route("/credentials/connect/callback", get(connect_callback))
        .route(
            "/mcp",
            post(http_mcp_post)
                .get(http_mcp_get)
                .delete(http_mcp_delete),
        )
        .fallback(handle_envelope)
        .with_state(state)
}

async fn require_admin_middleware(
    State(state): State<Arc<AppState>>,
    req: http::Request<axum::body::Body>,
    next: axum::middleware::Next,
) -> Response {
    if let Err(res) = verify_admin(&state, req.headers()) {
        return res;
    }
    next.run(req).await
}

fn verify_admin(state: &AppState, headers: &HeaderMap) -> Result<(), Response> {
    let Some(expected) = &state.admin_token else {
        return Err(StatusCode::NOT_FOUND.into_response());
    };
    let presented = headers
        .get(http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("");
    if !constant_time_eq(presented.as_bytes(), expected.as_bytes()) {
        return Err(HandlerError::new(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "valid admin bearer token required",
        )
        .into_response());
    }
    Ok(())
}

pub(crate) fn valid_source_id(id: &str) -> bool {
    !id.is_empty()
        && !id.starts_with("__")
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

#[derive(Clone, PartialEq, Eq)]
struct SourceIdentityKey {
    connector: Option<String>,
    handler: Option<String>,
    origins: Vec<tacive_sdk::OriginRoute>,
}

fn admin_mutation_lock(state: &AppState) -> Arc<tokio::sync::Mutex<()>> {
    static LOCKS: OnceLock<std::sync::Mutex<HashMap<usize, Arc<tokio::sync::Mutex<()>>>>> =
        OnceLock::new();
    let map = LOCKS.get_or_init(|| std::sync::Mutex::new(HashMap::new()));
    let key = std::ptr::from_ref(state) as usize;
    let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
    Arc::clone(
        guard
            .entry(key)
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
    )
}

fn source_identity_map() -> &'static std::sync::Mutex<HashMap<(usize, String), SourceIdentityKey>> {
    static META: OnceLock<std::sync::Mutex<HashMap<(usize, String), SourceIdentityKey>>> =
        OnceLock::new();
    META.get_or_init(|| std::sync::Mutex::new(HashMap::new()))
}

fn record_source_identity(state: &AppState, id: &str, cfg: &SourceConfig) {
    let key = (std::ptr::from_ref(state) as usize, id.to_owned());
    let val = SourceIdentityKey {
        connector: cfg.connector.clone(),
        handler: cfg.handler.clone(),
        origins: cfg.explicit_origins(),
    };
    if let Ok(mut guard) = source_identity_map().lock() {
        guard.insert(key, val);
    }
}

fn take_source_identity_changed(state: &AppState, id: &str, cfg: &SourceConfig) -> bool {
    let key = (std::ptr::from_ref(state) as usize, id.to_owned());
    let next = SourceIdentityKey {
        connector: cfg.connector.clone(),
        handler: cfg.handler.clone(),
        origins: cfg.explicit_origins(),
    };
    source_identity_map()
        .lock()
        .ok()
        .and_then(|g| g.get(&key).cloned())
        .is_some_and(|prev| prev != next)
}

fn remove_source_identity(state: &AppState, id: &str) {
    let key = (std::ptr::from_ref(state) as usize, id.to_owned());
    if let Ok(mut guard) = source_identity_map().lock() {
        guard.remove(&key);
    }
}

async fn healthz() -> Response {
    Json(serde_json::json!({
        "ok": true,
    }))
    .into_response()
}

async fn admin_health(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Err(res) = verify_admin(&state, &headers) {
        return res;
    }
    let groups = state.capacity.list_snapshots().await;
    let resolver = match &state.resolver {
        ResolverMode::Path => "path",
        ResolverMode::Subdomain { .. } => "subdomain",
    };
    Json(serde_json::json!({
        "ok": true,
        "version": env!("CARGO_PKG_VERSION"),
        "resolver": resolver,
        "sources": state.sources.ids().len(),
        "sidecars": state.sidecars.summaries().len(),
        "capacityGroups": groups.len(),
        "logPersistence": state.log_store.is_some(),
        "mcp": state.mcp_metrics.snapshot(),
    }))
    .into_response()
}

#[derive(Deserialize)]
struct RecentLogsQuery {
    source: Option<String>,
    status: Option<String>,
    method: Option<String>,
    error: Option<String>,
    q: Option<String>,
    limit: Option<usize>,
}

async fn admin_recent_logs(
    State(state): State<Arc<AppState>>,
    Query(query): Query<RecentLogsQuery>,
    headers: HeaderMap,
) -> Response {
    if let Err(res) = verify_admin(&state, &headers) {
        return res;
    }
    let limit = query.limit.unwrap_or(100).clamp(1, MAX_LOG_QUERY_LIMIT);
    let filter = LogQueryFilter {
        source: query.source,
        status: query.status,
        method: query.method,
        error: query.error,
        q: query.q,
    };
    let entries = state.query_logs(filter, limit).await;
    Json(serde_json::json!({
        "entries": entries,
    }))
    .into_response()
}

async fn admin_connectors(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Err(res) = verify_admin(&state, &headers) {
        return res;
    }
    Json(serde_json::json!({
        "connectors": state.connectors.manifests(),
    }))
    .into_response()
}

async fn admin_auth_providers(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Err(res) = verify_admin(&state, &headers) {
        return res;
    }
    Json(serde_json::json!({
        "authProviders": state.auth_providers.manifests(),
    }))
    .into_response()
}

async fn admin_list_sidecars(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Err(res) = verify_admin(&state, &headers) {
        return res;
    }
    Json(serde_json::json!({
        "sidecars": state.sidecars.summaries(),
    }))
    .into_response()
}

async fn admin_sidecar_manifest(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
    headers: HeaderMap,
) -> Response {
    if let Err(res) = verify_admin(&state, &headers) {
        return res;
    }
    let Some(sidecar) = state.sidecars.get(&name) else {
        return HandlerError::new(
            StatusCode::NOT_FOUND,
            "unknown_sidecar",
            format!("no registered sidecar `{name}`"),
        )
        .into_response();
    };
    match sidecar.fetch_manifest().await {
        Ok(manifest) => Json(serde_json::json!({
            "sidecar": sidecar.name,
            "manifest": manifest,
        }))
        .into_response(),
        Err(err) => err.into_response(),
    }
}

async fn admin_list_sources(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Err(res) = verify_admin(&state, &headers) {
        return res;
    }
    Json(serde_json::json!({
        "sources": state.sources.ids(),
    }))
    .into_response()
}

async fn admin_source(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    if let Err(res) = verify_admin(&state, &headers) {
        return res;
    }
    let Some(source) = state.sources.get(&id) else {
        return HandlerError::new(
            StatusCode::NOT_FOUND,
            "unknown_source",
            format!("no source `{id}`"),
        )
        .into_response();
    };
    match source.governor.snapshot().await {
        Ok(snapshot) => Json(serde_json::json!({
            "sourceId": id,
            "snapshot": snapshot,
        }))
        .into_response(),
        Err(err) => err.into_response(),
    }
}

async fn admin_upsert_source(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(cfg): Json<SourceConfig>,
) -> Response {
    if let Err(res) = verify_admin(&state, &headers) {
        return res;
    }
    if !valid_source_id(&id) {
        return HandlerError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_source_id",
            "source id must contain only ASCII alphanumeric characters, `-`, `_`, or `.` and cannot start with `__`",
        )
        .into_response();
    }
    if let Err(msg) = cfg.reject_env_indirection() {
        return HandlerError::new(StatusCode::UNPROCESSABLE_ENTITY, "validation_error", msg)
            .into_response();
    }

    let lock = admin_mutation_lock(&state);
    let _mutation_guard = lock.lock().await;

    let existing = state.sources.get(&id);
    let updated = existing.is_some();
    let prev_capacity = existing.as_ref().and_then(|s| s.capacity.clone());
    let existing_gov = existing.map(|s| s.governor.clone());
    let identity_changed = updated && take_source_identity_changed(&state, &id, &cfg);

    let entry = match build_source_entry(
        &id,
        &cfg,
        &state.connectors,
        &state.auth_providers,
        &state.sidecars,
        &state.http_client,
        &state.vault,
        Arc::clone(&state.response_cache),
        Arc::clone(&state.capacity),
        existing_gov,
    )
    .await
    {
        Ok(entry) => Arc::new(entry),
        Err(err) => return HandlerError::from(err).into_response(),
    };

    if identity_changed {
        if cfg.secret.is_none() {
            let _ = state.vault.delete_secret(&id).await;
        }
        if cfg.oauth2.is_none() {
            let _ = state.vault.delete_oauth2_grants(&id).await;
        }
    }

    let next_group = entry.capacity.as_ref().map(|c| c.group.clone());
    let snapshot = entry.governor.snapshot().await.ok();
    state.sources.upsert(entry);
    record_source_identity(&state, &id, &cfg);
    if let Some(prev) = prev_capacity
        && next_group.as_deref() != Some(prev.group.as_str())
    {
        state.capacity.unregister_member(&prev.group, &id).await;
    }
    if updated {
        state.response_cache.invalidate_source(&id).await;
    }

    Json(serde_json::json!({
        "sourceId": id,
        "updated": updated,
        "snapshot": snapshot,
    }))
    .into_response()
}

async fn admin_delete_source(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    if let Err(res) = verify_admin(&state, &headers) {
        return res;
    }
    let lock = admin_mutation_lock(&state);
    let _mutation_guard = lock.lock().await;

    let Some(removed) = state.sources.remove(&id) else {
        return HandlerError::new(
            StatusCode::NOT_FOUND,
            "unknown_source",
            format!("no source `{id}`"),
        )
        .into_response();
    };
    remove_source_identity(&state, &id);
    if let Some(cap) = &removed.capacity {
        state.capacity.unregister_member(&cap.group, &id).await;
    }
    state.response_cache.invalidate_source(&id).await;
    if let Err(err) = state.vault.delete_source(&id).await {
        return HandlerError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "vault_error",
            format!("source removed but failed to clear vault: {err}"),
        )
        .into_response();
    }
    Json(serde_json::json!({
        "sourceId": id,
        "deleted": true,
    }))
    .into_response()
}

async fn admin_list_capacity_groups(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    if let Err(res) = verify_admin(&state, &headers) {
        return res;
    }
    Json(serde_json::json!({
        "capacityGroups": state.capacity.list_snapshots().await,
    }))
    .into_response()
}

async fn admin_get_capacity_group(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    if let Err(res) = verify_admin(&state, &headers) {
        return res;
    }
    match state.capacity.snapshot(&id).await {
        Some(snapshot) => Json(serde_json::json!({
            "groupId": id,
            "snapshot": snapshot,
        }))
        .into_response(),
        None => HandlerError::new(
            StatusCode::NOT_FOUND,
            "unknown_capacity_group",
            format!("no capacity group `{id}`"),
        )
        .into_response(),
    }
}

async fn admin_upsert_capacity_group(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(cfg): Json<CapacityGroupConfig>,
) -> Response {
    if let Err(res) = verify_admin(&state, &headers) {
        return res;
    }
    if !valid_source_id(&id) {
        return HandlerError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_capacity_group_id",
            "capacity group id must contain only ASCII alphanumeric characters, `-`, `_`, or `.` and cannot start with `__`",
        )
        .into_response();
    }
    match state.capacity.upsert_group(&id, cfg).await {
        Ok(snapshot) => Json(serde_json::json!({
            "groupId": id,
            "snapshot": snapshot,
        }))
        .into_response(),
        Err(err) => err.into_response(),
    }
}

async fn admin_delete_capacity_group(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    if let Err(res) = verify_admin(&state, &headers) {
        return res;
    }
    match state.capacity.delete_group(&id).await {
        Ok(true) => Json(serde_json::json!({
            "groupId": id,
            "deleted": true,
        }))
        .into_response(),
        Ok(false) => HandlerError::new(
            StatusCode::NOT_FOUND,
            "unknown_capacity_group",
            format!("no capacity group `{id}`"),
        )
        .into_response(),
        Err(err) => err.into_response(),
    }
}

async fn admin_source_action(
    State(state): State<Arc<AppState>>,
    Path((id, action)): Path<(String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(res) = verify_admin(&state, &headers) {
        return res;
    }
    let Some(source) = state.sources.get(&id) else {
        return HandlerError::new(
            StatusCode::NOT_FOUND,
            "unknown_source",
            format!("no source `{id}`"),
        )
        .into_response();
    };
    const MAX_ADMIN_ACTION_BODY_BYTES: usize = 1024 * 1024;
    if body.len() > MAX_ADMIN_ACTION_BODY_BYTES {
        return HandlerError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "payload_too_large",
            format!("action JSON payload exceeds {MAX_ADMIN_ACTION_BODY_BYTES} bytes"),
        )
        .into_response();
    }
    let payload: serde_json::Value = if body.is_empty() {
        serde_json::json!({})
    } else {
        match serde_json::from_slice(&body) {
            Ok(v) => v,
            Err(err) => {
                return HandlerError::new(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    format!("invalid action JSON payload: {err}"),
                )
                .into_response();
            }
        }
    };
    let ctx = ControlCtx {
        source_id: id,
        config: Arc::clone(&source.config),
    };
    match source.handler.control_action(ctx, &action, payload).await {
        Ok(val) => Json(val).into_response(),
        Err(err) => err.into_response(),
    }
}

async fn admin_purge_source_cache(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    if let Err(res) = verify_admin(&state, &headers) {
        return res;
    }
    if state.sources.get(&id).is_none() {
        return HandlerError::new(
            StatusCode::NOT_FOUND,
            "unknown_source",
            format!("no source `{id}`"),
        )
        .into_response();
    }
    state.response_cache.invalidate_source(&id).await;
    Json(serde_json::json!({
        "sourceId": id,
        "purged": true,
    }))
    .into_response()
}

#[derive(Deserialize)]
struct RevokeBody {
    jti: String,
    exp: u64,
}

async fn admin_revoke_token(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(body): Json<RevokeBody>,
) -> Response {
    if let Err(res) = verify_admin(&state, &headers) {
        return res;
    }
    let jti = body.jti.trim();
    if jti.is_empty() {
        return HandlerError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_request",
            "jti cannot be empty",
        )
        .into_response();
    }
    let now_sec = crate::governor::now_ms() / 1000;
    if body.exp.saturating_add(60) < now_sec {
        return HandlerError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "token_already_expired",
            "token expiration is already in the past beyond clock skew",
        )
        .into_response();
    }
    let Some(source) = state.sources.get(&id) else {
        return HandlerError::new(
            StatusCode::NOT_FOUND,
            "unknown_source",
            format!("no source `{id}`"),
        )
        .into_response();
    };
    match source.governor.revoke_token(jti.to_owned(), body.exp).await {
        Ok(()) => Json(serde_json::json!({ "sourceId": id, "revoked": true })).into_response(),
        Err(err) => err.into_response(),
    }
}

#[derive(Debug, Default, Deserialize)]
struct ConnectStartRequest {
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    client_secret: Option<String>,
    #[serde(default)]
    subject: Option<String>,
    #[serde(default)]
    redirect_uri: Option<String>,
    #[serde(default)]
    authorize_url: Option<String>,
    #[serde(default)]
    token_url: Option<String>,
    #[serde(default)]
    scopes: Option<String>,
    #[serde(default)]
    pkce: Option<bool>,
    #[serde(default)]
    oauth_params: Option<bool>,
    #[serde(default)]
    application_id: Option<String>,
}

async fn admin_connect_start(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(req): Json<ConnectStartRequest>,
) -> Response {
    if let Err(res) = verify_admin(&state, &headers) {
        return res;
    }
    let Some(source) = state.sources.get(&id) else {
        return HandlerError::new(
            StatusCode::NOT_FOUND,
            "unknown_source",
            format!("no source `{id}`"),
        )
        .into_response();
    };

    let stored_grant = match state
        .vault
        .get_oauth2_grant(&id, req.subject.as_deref())
        .await
    {
        Ok(Some(g)) => Some(g),
        Ok(None) if req.subject.is_some() => {
            state.vault.get_oauth2_grant(&id, None).await.ok().flatten()
        }
        Ok(None) => None,
        Err(err) => {
            return HandlerError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "vault_error",
                format!("failed reading vault grant: {err}"),
            )
            .into_response();
        }
    };

    let mut spec: OAuthConnectSpec = source.oauth_connect.clone().unwrap_or_default();
    if let Some(u) = req
        .authorize_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        spec.authorize_url = u.to_owned();
    }
    if let Some(u) = req
        .token_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        spec.token_url = u.to_owned();
    } else if let Some(g) = &stored_grant
        && !g.token_url.trim().is_empty()
    {
        spec.token_url = g.token_url.clone();
    }
    if let Some(s) = req.scopes {
        spec.scopes = s;
    }
    if let Some(p) = req.pkce {
        spec.pkce = p;
    }
    if let Some(o) = req.oauth_params {
        spec.oauth_params = o;
    }
    if let Some(app_id) = req
        .application_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        spec.client_param_value = Some(app_id.to_owned());
    }

    if spec.authorize_url.trim().is_empty() || spec.token_url.trim().is_empty() {
        return HandlerError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "oauth_connect_unconfigured",
            "authorize_url and token_url are required to start OAuth Connect",
        )
        .into_response();
    }
    if crate::net_guard::validate_secure_outbound_url(&spec.token_url, true, false).is_err() {
        return HandlerError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_token_url",
            "token_url must be a valid https endpoint (http is only allowed on loopback) without userinfo, fragment, or blocked host",
        )
        .into_response();
    }
    if crate::net_guard::validate_outbound_url(&spec.authorize_url, true, false).is_err() {
        return HandlerError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_authorize_url",
            "authorize_url must be a valid http/https endpoint without userinfo, fragment, or blocked host",
        )
        .into_response();
    }

    let client_id = req
        .client_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| {
            stored_grant
                .as_ref()
                .map(|g| g.client_id.trim().to_owned())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_default();

    let client_secret = req
        .client_secret
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| stored_grant.and_then(|g| g.client_secret));

    let redirect_uri = resolve_redirect_uri(req.redirect_uri.as_deref(), state.as_ref(), &headers);

    match state
        .oauth_connect
        .start(ConnectStartParams {
            source_id: id,
            connector_slug: source.connector_slug.clone(),
            subject: req.subject,
            spec,
            client_id,
            client_secret,
            redirect_uri,
        })
        .await
    {
        Ok(started) => Json(started).into_response(),
        Err(err) => err.into_response(),
    }
}

fn resolve_redirect_uri(
    override_uri: Option<&str>,
    state: &AppState,
    headers: &HeaderMap,
) -> String {
    if let Some(uri) = override_uri.map(str::trim).filter(|s| !s.is_empty()) {
        return uri.to_owned();
    }
    if let Some(base) = &state.public_base_url {
        return format!(
            "{}/credentials/connect/callback",
            base.trim_end_matches('/')
        );
    }
    let raw_host = headers
        .get(http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .unwrap_or("127.0.0.1:8080");
    let valid_host = !raw_host.is_empty()
        && !raw_host.contains(['/', '\\', '?', '#', '@'])
        && !raw_host
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        && url::Url::parse(&format!("http://{raw_host}/")).is_ok();
    let host = if valid_host {
        raw_host
    } else {
        "127.0.0.1:8080"
    };
    format!("http://{host}/credentials/connect/callback")
}

async fn connect_login() -> Response {
    Json(serde_json::json!({
        "status": "login_uri",
        "message": "Start authorization from your source's Connect flow (POST /__admin/sources/{id}/connect/start).",
    }))
    .into_response()
}

async fn connect_callback(
    State(state): State<Arc<AppState>>,
    Query(query): Query<BTreeMap<String, String>>,
) -> Response {
    let Some(state_param) = query.get("state").map(String::as_str) else {
        return HandlerError::new(
            StatusCode::BAD_REQUEST,
            "invalid_or_expired_state",
            "missing OAuth state parameter",
        )
        .into_response();
    };

    let Some(attempt) = state.oauth_connect.take_attempt(state_param).await else {
        return HandlerError::new(
            StatusCode::BAD_REQUEST,
            "invalid_or_expired_state",
            "that connection attempt expired or was already used",
        )
        .into_response();
    };

    if let Some(raw_err) = query.get("error").filter(|s| !s.trim().is_empty()) {
        let code = sanitize_oauth_error(raw_err);
        return HandlerError::new(
            StatusCode::BAD_REQUEST,
            "oauth_provider_denied",
            format!(
                "the provider did not authorize `{}` ({code})",
                attempt.source_id
            ),
        )
        .into_response();
    }

    let connector = attempt
        .connector_slug
        .as_deref()
        .and_then(|slug| state.connectors.get(slug));

    let callback = if let Some(conn) = &connector {
        conn.parse_callback(&query, &attempt.spec)
    } else {
        OAuthCallback::standard(
            &query,
            &attempt.spec.code_param,
            attempt.spec.account_param.as_deref(),
        )
    }
    .map_err(|e| {
        HandlerError::new(
            StatusCode::BAD_REQUEST,
            "invalid_oauth_callback",
            e.to_string(),
        )
    });

    let callback = match callback {
        Ok(cb) => cb,
        Err(err) => return err.into_response(),
    };

    let scope = if attempt.spec.scopes.trim().is_empty() {
        None
    } else {
        Some(attempt.spec.scopes.clone())
    };

    let meta = match state
        .vault
        .exchange_authorization_code(CodeExchangeParams {
            source_id: attempt.source_id.clone(),
            subject: attempt.subject.clone(),
            token_url: attempt.spec.token_url.clone(),
            client_id: attempt.client_id,
            client_secret: attempt.client_secret,
            code: callback.code,
            redirect_uri: attempt.redirect_uri,
            code_verifier: attempt.code_verifier,
            scope,
            extra_params: BTreeMap::new(),
        })
        .await
    {
        Ok(m) => m,
        Err(err) => return err.into_response(),
    };

    let mut origins_updated = false;
    if let Some(conn) = &connector {
        let patch = match conn.on_connected(&meta) {
            Ok(p) => p,
            Err(err) => {
                return HandlerError::new(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "on_connected_failed",
                    err.to_string(),
                )
                .into_response();
            }
        };
        if let Some(new_origins) = patch.origins
            && let Some(current) = state.sources.get(&attempt.source_id)
        {
            match current.with_patched_origins(state.http_client.clone(), new_origins) {
                Ok(patched) => {
                    state.sources.upsert(Arc::new(patched));
                    state
                        .response_cache
                        .invalidate_source(&attempt.source_id)
                        .await;
                    origins_updated = true;
                }
                Err(err) => {
                    return HandlerError::new(
                        StatusCode::UNPROCESSABLE_ENTITY,
                        "invalid_patched_origin",
                        err.to_string(),
                    )
                    .into_response();
                }
            }
        }
    }

    Json(serde_json::json!({
        "connected": true,
        "sourceId": attempt.source_id,
        "accountId": callback.account_id,
        "hasRefreshToken": meta.has_refresh_token,
        "originsUpdated": origins_updated,
    }))
    .into_response()
}

#[derive(Debug, Default, Deserialize)]
struct ExplainPolicyRequest {
    #[serde(default)]
    action: Option<String>,
    #[serde(default)]
    resources: Vec<String>,
    #[serde(default)]
    attrs: BTreeMap<String, serde_json::Value>,
    // HTTP simulator shorthand:
    #[serde(default)]
    method: Option<String>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    query: BTreeMap<String, String>,
    #[serde(default)]
    headers: BTreeMap<String, String>,
    #[serde(default)]
    body: Option<serde_json::Value>,
    // Optional caller identity simulation:
    #[serde(default)]
    subject: Option<String>,
    #[serde(default)]
    ip: Option<String>,
    #[serde(default)]
    read_only: bool,
    #[serde(default)]
    principals: Vec<String>,
    #[serde(default)]
    via: Vec<String>,
    #[serde(default)]
    token_allow: Vec<String>,
    #[serde(default)]
    claims: BTreeMap<String, serde_json::Value>,
}

async fn admin_policy_explain(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(req): Json<ExplainPolicyRequest>,
) -> Response {
    if let Err(res) = verify_admin(&state, &headers) {
        return res;
    }
    let Some(source) = state.sources.get(&id) else {
        return HandlerError::new(
            StatusCode::NOT_FOUND,
            "unknown_source",
            format!("no source `{id}`"),
        )
        .into_response();
    };

    let caller = CallerIdentity {
        subject: req.subject,
        key_id: None,
        key_label: None,
        token_id: None,
        read_only: req.read_only,
        peer_ip: req.ip,
        principals: req.principals,
        via: req.via,
        token_allow: req.token_allow,
        claims: req.claims,
    };

    let mut attrs = req.attrs;
    for (k, v) in req.query {
        attrs.insert(format!("http.query.{k}"), serde_json::Value::String(v));
    }
    for (k, v) in req.headers {
        let lower = k.to_ascii_lowercase();
        attrs.insert(format!("http.header.{lower}"), serde_json::Value::String(v));
    }
    if let Some(body) = &req.body {
        flatten_json_attrs("http.json", body, &mut attrs);
    }

    let action = req.action.unwrap_or_else(|| {
        let m = req.method.as_deref().unwrap_or("GET").to_ascii_uppercase();
        format!("http:{m}")
    });
    let resources = if req.resources.is_empty() {
        vec![req.path.unwrap_or_else(|| "/".to_owned())]
    } else {
        req.resources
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

    Json(serde_json::json!({
        "sourceId": id,
        "decision": decision,
    }))
    .into_response()
}

#[derive(Deserialize)]
struct LiveQuery {
    interval_ms: Option<u64>,
}

async fn admin_source_live(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Query(query): Query<LiveQuery>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    if let Err(res) = verify_admin(&state, &headers) {
        return res;
    }
    if id != "*" && state.sources.get(&id).is_none() {
        return HandlerError::new(
            StatusCode::NOT_FOUND,
            "unknown_source",
            format!("no source `{id}`"),
        )
        .into_response();
    }
    let Some(sub) = state.live_hub.try_subscribe() else {
        return HandlerError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "too_many_subscribers",
            "live subscriber limit reached",
        )
        .into_response();
    };
    let interval_ms = query.interval_ms.unwrap_or(1_000).clamp(250, 10_000);
    ws.on_upgrade(move |socket| handle_live_socket(socket, state, id, sub, interval_ms))
}

async fn handle_live_socket(
    mut socket: WebSocket,
    state: Arc<AppState>,
    id: String,
    mut sub: LiveSubscription,
    interval_ms: u64,
) {
    let mut last_snapshot: Option<GovernorSnapshot> = None;
    if id != "*"
        && let Some(source) = state.sources.get(&id)
        && let Ok(snap) = source.governor.snapshot().await
    {
        last_snapshot = Some(snap.clone());
        let event = LiveEvent::Snapshot {
            source_id: id.clone(),
            snapshot: snap,
        };
        if let Ok(json) = serde_json::to_string(&event)
            && socket.send(Message::Text(json.into())).await.is_err()
        {
            return;
        }
    }

    let mut ticker = tokio::time::interval(Duration::from_millis(interval_ms));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ticker.tick().await;

    loop {
        tokio::select! {
            recv = sub.recv() => {
                match recv {
                    Ok(ev) => {
                        let matches = id == "*" || match &ev {
                            LiveEvent::AccessLog { entry } => entry.source_id == id,
                            LiveEvent::Snapshot { source_id, .. } => source_id == &id,
                            LiveEvent::Lagged { .. } => true,
                        };
                        if matches
                            && let Ok(json) = serde_json::to_string(&ev)
                            && socket.send(Message::Text(json.into())).await.is_err()
                        {
                            break;
                        }
                    }
                    Err(RecvError::Lagged(skipped)) => {
                        let ev = LiveEvent::Lagged { skipped };
                        if let Ok(json) = serde_json::to_string(&ev)
                            && socket.send(Message::Text(json.into())).await.is_err()
                        {
                            break;
                        }
                    }
                    Err(RecvError::Closed) => break,
                }
            }
            _ = ticker.tick(), if id != "*" => {
                let Some(source) = state.sources.get(&id) else {
                    let _ = socket.send(Message::Close(None)).await;
                    break;
                };
                if let Ok(snap) = source.governor.snapshot().await
                    && last_snapshot.as_ref() != Some(&snap)
                {
                    let event = LiveEvent::Snapshot {
                        source_id: id.clone(),
                        snapshot: snap.clone(),
                    };
                    last_snapshot = Some(snap);
                    if let Ok(json) = serde_json::to_string(&event)
                        && socket.send(Message::Text(json.into())).await.is_err()
                    {
                        break;
                    }
                }
            }
            inbound = socket.recv() => {
                match inbound {
                    Some(Ok(Message::Ping(payload))) => {
                        if socket.send(Message::Pong(payload)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                    Some(Ok(_)) => {}
                }
            }
        }
    }
}
