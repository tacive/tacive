//! Operator-registered sidecars (`HTTP` or `Unix Domain Socket`) supporting
//! isolated `http`, `sql` (JDBC), and `mcp` plugin processes.
//!
//! Sidecars are registered at startup or programmatically in [`SidecarRegistry`]
//! rather than supplied as raw URLs per source, preventing tenant SSRF in
//! hosted deployments while keeping per-sidecar-class authentication tokens
//! (`token` / `token_env`) separated from individual source credentials.

use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use serde::{Deserialize, Serialize};
use tacive_sdk::HandlerError;

use crate::handlers::http::read_reqwest_bytes_limited;
#[cfg(feature = "sql")]
use crate::handlers::sql_policy::SqlDialectKind;

const DEFAULT_TIMEOUT_MS: u64 = 30_000;
const MIN_TIMEOUT_MS: u64 = 100;
const MAX_TIMEOUT_MS: u64 = 300_000;
const DEFAULT_MAX_BODY_BYTES: usize = 4 * 1024 * 1024;
const MIN_MAX_BODY_BYTES: usize = 1024;
const MAX_MAX_BODY_BYTES: usize = 16 * 1024 * 1024;
const MAX_MANIFEST_BYTES: usize = 256 * 1024;
const DEFAULT_AUTH_HEADER: &str = "x-tacive-sidecar-token";

/// Protocol class handled by a registered sidecar process.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SidecarMode {
    #[default]
    Http,
    Sql,
    Mcp,
}

impl SidecarMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Sql => "sql",
            Self::Mcp => "mcp",
        }
    }
}

/// Static configuration for an operator-registered sidecar under `[sidecars.<name>]`.
#[derive(Clone, Default, Deserialize)]
pub struct SidecarConfig {
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub socket: Option<String>,
    #[serde(default)]
    pub mode: SidecarMode,
    #[serde(default)]
    pub token: Option<String>,
    #[serde(default)]
    pub token_env: Option<String>,
    #[serde(default)]
    pub auth_header: Option<String>,
    #[serde(default)]
    pub auth_prefix: Option<String>,
    #[serde(default = "default_timeout_ms")]
    pub request_timeout_ms: u64,
    #[serde(default = "default_max_body_bytes")]
    pub max_body_bytes: usize,
    #[serde(default)]
    pub sql_dialect: Option<String>,
}

impl std::fmt::Debug for SidecarConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SidecarConfig")
            .field("url", &self.url)
            .field("socket", &self.socket)
            .field("mode", &self.mode)
            .field("token", &self.token.as_ref().map(|_| "[REDACTED]"))
            .field("token_env", &self.token_env)
            .field("auth_header", &self.auth_header)
            .field("auth_prefix", &self.auth_prefix)
            .field("request_timeout_ms", &self.request_timeout_ms)
            .field("max_body_bytes", &self.max_body_bytes)
            .field("sql_dialect", &self.sql_dialect)
            .finish()
    }
}

fn default_timeout_ms() -> u64 {
    DEFAULT_TIMEOUT_MS
}

fn default_max_body_bytes() -> usize {
    DEFAULT_MAX_BODY_BYTES
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SidecarSummary {
    pub name: String,
    pub mode: SidecarMode,
    pub transport: &'static str,
    pub has_token: bool,
    pub request_timeout_ms: u64,
}

/// Validated sidecar transport, auth header, and HTTP/UDS client.
pub struct RegisteredSidecar {
    pub name: String,
    pub mode: SidecarMode,
    #[cfg(feature = "sql")]
    pub sql_dialect: SqlDialectKind,
    pub client: reqwest::Client,
    pub request_timeout_ms: u64,
    pub max_body_bytes: usize,
    base_url: String,
    transport_kind: &'static str,
    auth_header: Option<(HeaderName, HeaderValue)>,
}

impl RegisteredSidecar {
    /// Validate a sidecar definition and construct its isolated client.
    pub fn from_config(name: &str, cfg: &SidecarConfig) -> Result<Self, String> {
        let trimmed_name = name.trim();
        if !valid_sidecar_name(trimmed_name) {
            return Err(format!(
                "invalid sidecar name `{name}`: must be 1..=64 ASCII [a-zA-Z0-9._-] and cannot start with `__`"
            ));
        }

        let url_opt = cfg.url.as_deref().map(str::trim).filter(|s| !s.is_empty());
        let socket_opt = cfg
            .socket
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let (base_url, transport_kind, socket_path) = match (url_opt, socket_opt) {
            (Some(_), Some(_)) => {
                return Err(format!(
                    "sidecar `{trimmed_name}` cannot specify both `url` and `socket`"
                ));
            }
            (None, None) => {
                return Err(format!(
                    "sidecar `{trimmed_name}` must specify either `url` or `socket`"
                ));
            }
            (Some(raw_url), None) => {
                crate::net_guard::validate_outbound_url(raw_url, false, false)
                    .map_err(|e| format!("invalid sidecar `{trimmed_name}` url: {e}"))?;
                (
                    raw_url.trim().trim_end_matches('/').to_owned(),
                    "http",
                    None,
                )
            }
            (None, Some(path)) => {
                if !cfg!(unix) {
                    return Err(format!(
                        "sidecar `{trimmed_name}` unix socket transport is only supported on Unix platforms"
                    ));
                }
                if std::path::Path::new(path)
                    .components()
                    .any(|c| matches!(c, std::path::Component::ParentDir))
                {
                    return Err(format!(
                        "sidecar `{trimmed_name}` socket path cannot contain `..`"
                    ));
                }
                ("http://sidecar.local".to_owned(), "unix", Some(path))
            }
        };

        #[cfg(feature = "sql")]
        let sql_dialect = match cfg
            .sql_dialect
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            None | Some("generic") => SqlDialectKind::Generic,
            Some("postgres" | "postgresql") => SqlDialectKind::Postgres,
            Some("mysql" | "mariadb") => SqlDialectKind::Mysql,
            Some(other) => {
                return Err(format!(
                    "sidecar `{trimmed_name}` invalid `sql_dialect`: `{other}` (expected generic, postgres, or mysql)"
                ));
            }
        };

        let header_name = match cfg
            .auth_header
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => HeaderName::from_bytes(raw.as_bytes())
                .map_err(|e| format!("sidecar `{trimmed_name}` invalid `auth_header`: {e}"))?,
            None => HeaderName::from_static(DEFAULT_AUTH_HEADER),
        };
        let auth_prefix = match cfg.auth_prefix.as_ref() {
            Some(p) => p.clone(),
            None if header_name == http::header::AUTHORIZATION => "Bearer ".to_owned(),
            None => String::new(),
        };

        let resolved_token = resolve_token(cfg.token.as_deref(), cfg.token_env.as_deref());
        let auth_header = match resolved_token {
            Some(tok) => {
                let full = format!("{auth_prefix}{tok}");
                let value = HeaderValue::from_str(&full).map_err(|_| {
                    format!("sidecar `{trimmed_name}` token contains invalid HTTP header bytes")
                })?;
                Some((header_name, value))
            }
            None => None,
        };

        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(10));
        #[cfg(unix)]
        if let Some(path) = socket_path {
            builder = builder.unix_socket(path);
        }
        #[cfg(not(unix))]
        let _ = socket_path;

        let client = builder.build().map_err(|e| {
            format!("failed building HTTP client for sidecar `{trimmed_name}`: {e}")
        })?;

        Ok(Self {
            name: trimmed_name.to_owned(),
            mode: cfg.mode,
            #[cfg(feature = "sql")]
            sql_dialect,
            client,
            request_timeout_ms: cfg.request_timeout_ms.clamp(MIN_TIMEOUT_MS, MAX_TIMEOUT_MS),
            max_body_bytes: cfg
                .max_body_bytes
                .clamp(MIN_MAX_BODY_BYTES, MAX_MAX_BODY_BYTES),
            base_url,
            transport_kind,
            auth_header,
        })
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub fn endpoint_url(&self, path: &str) -> String {
        if path.starts_with('/') {
            format!("{}{path}", self.base_url)
        } else {
            format!("{}/{path}", self.base_url)
        }
    }

    pub fn auth_header(&self) -> Option<&(HeaderName, HeaderValue)> {
        self.auth_header.as_ref()
    }

    pub fn apply_auth(&self, headers: &mut HeaderMap) {
        if let Some((name, val)) = &self.auth_header {
            headers.insert(name.clone(), val.clone());
        }
    }

    pub fn summary(&self) -> SidecarSummary {
        SidecarSummary {
            name: self.name.clone(),
            mode: self.mode,
            transport: self.transport_kind,
            has_token: self.auth_header.is_some(),
            request_timeout_ms: self.request_timeout_ms,
        }
    }

    /// Query `GET /_tacive/manifest` from this sidecar without passing any source secrets.
    pub async fn fetch_manifest(&self) -> Result<serde_json::Value, HandlerError> {
        let mut headers = HeaderMap::new();
        self.apply_auth(&mut headers);
        headers.insert(
            http::header::ACCEPT,
            HeaderValue::from_static("application/json"),
        );

        let deadline = tokio::time::Instant::now() + Duration::from_millis(self.request_timeout_ms);
        let resp = tokio::time::timeout_at(
            deadline,
            self.client
                .get(self.endpoint_url("/_tacive/manifest"))
                .headers(headers)
                .send(),
        )
        .await
        .map_err(|_| {
            HandlerError::new(
                StatusCode::GATEWAY_TIMEOUT,
                "sidecar_timeout",
                format!("sidecar `{}` manifest request timed out", self.name),
            )
        })?
        .map_err(|err| {
            let sanitized = err.without_url();
            HandlerError::new(
                StatusCode::BAD_GATEWAY,
                "sidecar_unreachable",
                format!("failed connecting to sidecar `{}`: {sanitized}", self.name),
            )
        })?;

        let status = resp.status();
        let bytes = read_reqwest_bytes_limited(resp, MAX_MANIFEST_BYTES, deadline).await?;
        if !status.is_success() {
            return Err(HandlerError::new(
                StatusCode::BAD_GATEWAY,
                "sidecar_manifest_error",
                format!(
                    "sidecar `{}` /_tacive/manifest returned HTTP {status}",
                    self.name
                ),
            ));
        }

        serde_json::from_slice(&bytes).map_err(|e| {
            HandlerError::new(
                StatusCode::BAD_GATEWAY,
                "bad_sidecar_response",
                format!(
                    "sidecar `{}` returned invalid manifest JSON: {e}",
                    self.name
                ),
            )
        })
    }
}

/// Thread-safe registry of operator-approved sidecar runtimes.
#[derive(Default)]
pub struct SidecarRegistry {
    inner: RwLock<BTreeMap<String, Arc<RegisteredSidecar>>>,
}

impl SidecarRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Validate and register (or replace) a named sidecar definition.
    pub fn register(
        &self,
        name: &str,
        cfg: &SidecarConfig,
    ) -> Result<Arc<RegisteredSidecar>, String> {
        let entry = Arc::new(RegisteredSidecar::from_config(name, cfg)?);
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        guard.insert(entry.name.clone(), Arc::clone(&entry));
        Ok(entry)
    }

    pub fn get(&self, name: &str) -> Option<Arc<RegisteredSidecar>> {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        guard.get(name.trim()).cloned()
    }

    pub fn summaries(&self) -> Vec<SidecarSummary> {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        guard.values().map(|s| s.summary()).collect()
    }
}

fn valid_sidecar_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && !name.starts_with("__")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn resolve_token(literal: Option<&str>, env_name: Option<&str>) -> Option<String> {
    if let Some(val) = literal.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(val.to_owned());
    }
    if let Some(var) = env_name.map(str::trim).filter(|s| !s.is_empty())
        && let Ok(val) = std::env::var(var)
    {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_owned());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_sidecar_config_and_transport_variants() {
        let empty = SidecarConfig::default();
        assert!(RegisteredSidecar::from_config("jdbc", &empty).is_err());

        let both = SidecarConfig {
            url: Some("http://127.0.0.1:18082".to_owned()),
            socket: Some("/tmp/jdbc.sock".to_owned()),
            ..Default::default()
        };
        assert!(RegisteredSidecar::from_config("jdbc", &both).is_err());

        let creds = SidecarConfig {
            url: Some("http://user:pass@127.0.0.1:18082".to_owned()),
            ..Default::default()
        };
        assert!(RegisteredSidecar::from_config("jdbc", &creds).is_err());

        let bad_dialect = SidecarConfig {
            url: Some("http://127.0.0.1:18082".to_owned()),
            mode: SidecarMode::Sql,
            sql_dialect: Some("oracle-invalid".to_owned()),
            ..Default::default()
        };
        assert!(RegisteredSidecar::from_config("jdbc", &bad_dialect).is_err());

        assert!(
            RegisteredSidecar::from_config(
                "__internal",
                &SidecarConfig {
                    url: Some("http://127.0.0.1:18082".to_owned()),
                    ..Default::default()
                }
            )
            .is_err()
        );
    }

    #[test]
    fn summary_hides_secret_token_and_preserves_metadata() {
        let reg = SidecarRegistry::new();
        let entry = reg
            .register(
                "jdbc",
                &SidecarConfig {
                    url: Some("http://127.0.0.1:18082/".to_owned()),
                    mode: SidecarMode::Sql,
                    token: Some("super-secret-dialer-token".to_owned()),
                    sql_dialect: Some("postgres".to_owned()),
                    ..Default::default()
                },
            )
            .expect("registers cleanly");
        assert_eq!(entry.base_url(), "http://127.0.0.1:18082");
        #[cfg(feature = "sql")]
        assert_eq!(entry.sql_dialect, SqlDialectKind::Postgres);

        let summary_json = serde_json::to_string(&reg.summaries()).expect("serializes");
        assert!(!summary_json.contains("super-secret-dialer-token"));
        assert!(summary_json.contains("\"hasToken\":true"));
        assert!(summary_json.contains("\"transport\":\"http\""));
    }
}
