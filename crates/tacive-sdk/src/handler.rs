//! Protocol handler trait, caller identity, error responses, and `RequestCtx`.

use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use axum::body::Body;
use axum::response::{IntoResponse, Response};
use http::{HeaderValue, StatusCode};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::cache::CachedResponse;
use crate::governor::{AdmitOptions, SlotGuard};
use crate::policy::{PolicyDecision, PolicyInput};

/// Composable capability advertised by a protocol handler or configured source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceCapability {
    Http,
    SqlQuery,
    SqlWrite,
    FilesRead,
    FilesWrite,
    DatasetUpload,
    CsvExport,
    Mcp,
    MaterializedViews,
}

impl SourceCapability {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::SqlQuery => "sql_query",
            Self::SqlWrite => "sql_write",
            Self::FilesRead => "files_read",
            Self::FilesWrite => "files_write",
            Self::DatasetUpload => "dataset_upload",
            Self::CsvExport => "csv_export",
            Self::Mcp => "mcp",
            Self::MaterializedViews => "materialized_views",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "http" => Some(Self::Http),
            "sql_query" => Some(Self::SqlQuery),
            "sql_write" => Some(Self::SqlWrite),
            "files_read" => Some(Self::FilesRead),
            "files_write" => Some(Self::FilesWrite),
            "dataset_upload" => Some(Self::DatasetUpload),
            "csv_export" => Some(Self::CsvExport),
            "mcp" => Some(Self::Mcp),
            "materialized_views" => Some(Self::MaterializedViews),
            _ => None,
        }
    }

    /// Returns the Mini-IAM policy protocol namespace governed by this capability, if any.
    pub const fn policy_protocol(self) -> Option<&'static str> {
        match self {
            Self::Http => Some("http"),
            Self::SqlQuery | Self::SqlWrite => Some("sql"),
            Self::FilesRead | Self::FilesWrite => Some("file"),
            Self::Mcp => Some("mcp"),
            Self::DatasetUpload | Self::CsvExport | Self::MaterializedViews => None,
        }
    }
}

impl std::fmt::Display for SourceCapability {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for SourceCapability {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| format!("unknown source capability `{s}`"))
    }
}

/// Verified caller identity attached by the platform AuthZ envelope.
#[derive(Debug, Clone, Default)]
pub struct CallerIdentity {
    pub subject: Option<String>,
    pub key_id: Option<String>,
    pub key_label: Option<String>,
    pub token_id: Option<String>,
    pub read_only: bool,
    pub peer_ip: Option<String>,
    pub principals: Vec<String>,
    pub via: Vec<String>,
    pub token_allow: Vec<String>,
    pub claims: BTreeMap<String, serde_json::Value>,
}

/// Structured error returned by the platform envelope or a handler.
#[derive(Debug, Clone)]
pub struct HandlerError {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: String,
    pub retry_after_ms: Option<u64>,
}

impl HandlerError {
    pub fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            retry_after_ms: None,
        }
    }

    pub fn unsupported(message: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, "unsupported_action", message)
    }

    pub fn retry_after_ms(mut self, ms: u64) -> Self {
        self.retry_after_ms = Some(ms);
        self
    }
}

impl std::fmt::Display for HandlerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({}): {}", self.status, self.code, self.message)
    }
}

impl std::error::Error for HandlerError {}

impl IntoResponse for HandlerError {
    fn into_response(self) -> Response {
        let body = serde_json::json!({
            "error": self.code,
            "message": self.message,
        });
        let mut res = (self.status, axum::Json(body)).into_response();
        if let Some(ms) = self.retry_after_ms {
            let secs = ms.div_ceil(1000).max(1);
            if let Ok(val) = HeaderValue::from_str(&secs.to_string()) {
                res.headers_mut().insert(http::header::RETRY_AFTER, val);
            }
        }
        res
    }
}

/// Metadata describing a protocol handler for UI, validation, and metrics.
#[derive(Debug, Clone, Serialize)]
pub struct HandlerManifest {
    pub kind: &'static str,
    pub request_kind: &'static str,
    pub enforces_method_scopes: bool,
    #[serde(default)]
    pub capabilities: Vec<SourceCapability>,
    pub config_schema: serde_json::Value,
}

/// Optional distributed query-cancel forwarder for multi-node deployments.
///
/// Single-node runtimes leave this unset and only inspect in-process active
/// query maps.
#[async_trait]
pub trait QueryCancelForwarder: Send + Sync + 'static {
    async fn forward_cancel(
        &self,
        source_id: &str,
        caller_owner: &str,
        query_id: &str,
    ) -> Result<bool, HandlerError>;
}

/// Runtime capabilities exposed to handlers via [`RequestCtx`].
///
/// The core runtime implements this trait so handlers never hold raw master
/// keys or bypass token revocation / access logging.
#[async_trait]
pub trait RuntimeHandle: Send + Sync + 'static {
    async fn admit(
        &self,
        token_id: Option<&str>,
        opts: AdmitOptions,
    ) -> Result<SlotGuard, HandlerError>;

    async fn secret_raw(&self) -> Result<Option<serde_json::Value>, HandlerError>;

    async fn oauth2_token(&self, subject: Option<&str>) -> Result<String, HandlerError>;

    async fn invalidate_oauth2_token(&self, subject: Option<&str>) -> bool;

    fn policy_needs_attr_prefix(&self, prefix: &str) -> bool;

    fn evaluate_policy(
        &self,
        input: &PolicyInput,
        deferred_attr_prefix: Option<&str>,
    ) -> PolicyDecision;

    fn check_policy(&self, input: &PolicyInput) -> Result<PolicyDecision, HandlerError>;

    fn record_log_attr(&self, key: &'static str, value: serde_json::Value);

    /// Effective response-cache TTL ceiling for this source (`0` when disabled).
    fn cache_max_ttl_secs(&self) -> u64;

    async fn cache_get(&self, key: &str) -> Option<CachedResponse>;

    async fn cache_put(&self, key: &str, entry: CachedResponse);

    async fn forward_cancel(
        &self,
        _caller_owner: &str,
        _query_id: &str,
    ) -> Result<bool, HandlerError> {
        Ok(false)
    }
}

/// Per-request capability handle passed into [`Handler::handle`].
#[derive(Clone)]
pub struct RequestCtx {
    pub source_id: String,
    pub caller: CallerIdentity,
    pub config: Arc<serde_json::Value>,
    runtime: Arc<dyn RuntimeHandle>,
}

impl RequestCtx {
    pub fn new(
        source_id: String,
        caller: CallerIdentity,
        config: Arc<serde_json::Value>,
        runtime: Arc<dyn RuntimeHandle>,
    ) -> Self {
        Self {
            source_id,
            caller,
            config,
            runtime,
        }
    }

    /// Acquire a concurrency/RPM slot from the source's Governor, checking
    /// token revocation atomically.
    pub async fn admit(&self, opts: AdmitOptions) -> Result<SlotGuard, HandlerError> {
        self.runtime
            .admit(self.caller.token_id.as_deref(), opts)
            .await
    }

    /// Read and deserialize the source's sealed/configured credential secret.
    pub async fn secret<T: DeserializeOwned>(&self) -> Result<T, HandlerError> {
        let raw = self.runtime.secret_raw().await?.ok_or_else(|| {
            HandlerError::new(
                StatusCode::BAD_GATEWAY,
                "credential_missing",
                "source has no configured credential",
            )
        })?;
        serde_json::from_value(raw).map_err(|err| {
            HandlerError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "invalid_credential",
                format!("failed to decode source credential: {err}"),
            )
        })
    }

    /// Obtain a current OAuth2 access token (scoped to `caller.subject` when
    /// per-user grants are enabled).
    pub async fn oauth2_token(&self) -> Result<String, HandlerError> {
        self.runtime
            .oauth2_token(self.caller.subject.as_deref())
            .await
    }

    /// Invalidate a cached OAuth2 access token (e.g. after an upstream 401).
    /// Returns `true` if a refreshable OAuth2 grant existed and was invalidated.
    pub async fn invalidate_oauth2_token(&self) -> bool {
        self.runtime
            .invalidate_oauth2_token(self.caller.subject.as_deref())
            .await
    }

    /// Attach a custom field to the guaranteed access log entry.
    pub fn log_attr(&self, key: &'static str, value: impl Into<serde_json::Value>) {
        self.runtime.record_log_attr(key, value.into());
    }

    /// Return `true` when this source's policy inspects any `when` attribute
    /// starting with `prefix` (e.g. `"http.json."`).
    pub fn policy_needs_attr_prefix(&self, prefix: &str) -> bool {
        self.runtime.policy_needs_attr_prefix(prefix)
    }

    /// Evaluate the caller + source policy without recording decision attributes
    /// in the access log (used when filtering listed items such as MCP tools).
    ///
    /// `deferred_attr_prefix` optionally defers runtime conditions whose keys start
    /// with that prefix (e.g. `"mcp.arg."`) during discovery.
    pub fn evaluate_policy(
        &self,
        input: &PolicyInput,
        deferred_attr_prefix: Option<&str>,
    ) -> PolicyDecision {
        self.runtime.evaluate_policy(input, deferred_attr_prefix)
    }

    /// Evaluate the caller + source policy for a protocol operation.
    pub fn check_policy(&self, input: &PolicyInput) -> Result<PolicyDecision, HandlerError> {
        self.runtime.check_policy(input)
    }

    /// Maximum response-cache TTL allowed for this source (`0` when caching is disabled).
    pub fn cache_max_ttl_secs(&self) -> u64 {
        self.runtime.cache_max_ttl_secs()
    }

    /// Look up a previously cached response by caller-isolated key.
    pub async fn cache_get(&self, key: &str) -> Option<CachedResponse> {
        self.runtime.cache_get(key).await
    }

    /// Store a response in the source's cache backend.
    pub async fn cache_put(&self, key: &str, entry: CachedResponse) {
        self.runtime.cache_put(key, entry).await;
    }

    /// Ask the configured cluster forwarder (if any) to cancel an active query
    /// owned by `caller_owner` on another node.
    pub async fn forward_cancel(
        &self,
        caller_owner: &str,
        query_id: &str,
    ) -> Result<bool, HandlerError> {
        self.runtime.forward_cancel(caller_owner, query_id).await
    }
}

/// Context for optional control-plane UI actions (e.g. connectivity probes).
#[derive(Clone)]
pub struct ControlCtx {
    pub source_id: String,
    pub config: Arc<serde_json::Value>,
}

/// Core protocol handler contract.
///
/// Built-in handlers (`http`, `postgres`, `mysql`, `mcp`, `sidecar`) and
/// community extensions all implement this single trait.
#[async_trait]
pub trait Handler: Send + Sync + 'static {
    fn manifest(&self) -> HandlerManifest;

    /// Returns the dynamic capabilities enabled for a specific source configuration.
    fn capabilities_for_config(&self, _config: &serde_json::Value) -> Vec<SourceCapability> {
        self.manifest().capabilities
    }

    /// Classifies the metering `request_kind` for a specific HTTP method and path.
    ///
    /// Multi-capability handlers override this to distinguish analytical SQL (`"dataset_sql"`)
    /// from lightweight schema or raw file operations (`"schema"` / `"files"`).
    fn request_kind_for_request(&self, _method: &http::Method, _path: &str) -> &'static str {
        self.manifest().request_kind
    }

    async fn handle(
        &self,
        ctx: RequestCtx,
        req: http::Request<Body>,
    ) -> Result<http::Response<Body>, HandlerError>;

    async fn control_action(
        &self,
        _ctx: ControlCtx,
        _action: &str,
        _payload: serde_json::Value,
    ) -> Result<serde_json::Value, HandlerError> {
        Err(HandlerError::unsupported(
            "handler exposes no control action",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::SourceCapability;

    #[test]
    fn source_capability_round_trips_and_maps_policy_protocols() {
        let cases = [
            (SourceCapability::Http, "http", Some("http")),
            (SourceCapability::SqlQuery, "sql_query", Some("sql")),
            (SourceCapability::SqlWrite, "sql_write", Some("sql")),
            (SourceCapability::FilesRead, "files_read", Some("file")),
            (SourceCapability::FilesWrite, "files_write", Some("file")),
            (SourceCapability::DatasetUpload, "dataset_upload", None),
            (SourceCapability::CsvExport, "csv_export", None),
            (SourceCapability::Mcp, "mcp", Some("mcp")),
            (
                SourceCapability::MaterializedViews,
                "materialized_views",
                None,
            ),
        ];

        for (cap, slug, proto) in cases {
            assert_eq!(cap.as_str(), slug);
            assert_eq!(SourceCapability::parse(slug), Some(cap));
            assert_eq!(cap.to_string(), slug);
            assert_eq!(cap.policy_protocol(), proto);
            let encoded = serde_json::to_string(&cap).unwrap();
            assert_eq!(encoded, format!("\"{slug}\""));
            let decoded: SourceCapability = serde_json::from_str(&encoded).unwrap();
            assert_eq!(decoded, cap);
        }
        assert_eq!(SourceCapability::parse("unknown"), None);
    }
}
