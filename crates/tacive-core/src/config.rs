//! TOML/JSON configuration loader building [`AppState`] and [`SourceEntry`]s.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context as _;
use http::StatusCode;
use serde::Deserialize;
use tacive_sdk::{
    AuthProviderMode, CapacityCoordinator, CapacityGroupConfig, Handler, HandlerError,
    LogBatcherConfig, MAX_CACHE_TTL_SECS, OriginRoute, ResponseCache, SourceCapacityConfig,
    SourceLimitConfig, SourcePolicy,
};
use thiserror::Error;

use crate::auth::{AccessTokenKey, AuthConfig, IpPolicy};
use crate::auth_providers::AuthProviderRegistry;
use crate::cache::MemoryResponseCache;
use crate::capacity::MemoryCapacityCoordinator;
use crate::cloud_identity::CloudIdentityRuntime;
use crate::connectors::ConnectorRegistry;
use crate::envelope::ResolverMode;
use crate::governor::GovernorHandle;
use crate::handlers::HttpHandler;
#[cfg(feature = "files")]
use crate::handlers::{FileProtocol, FilesHandler, FilesSourceConfig};
#[cfg(feature = "mcp")]
use crate::handlers::{McpHandler, McpSourceConfig};
#[cfg(feature = "mysql")]
use crate::handlers::{MysqlHandler, MysqlSourceConfig};
#[cfg(feature = "postgres")]
use crate::handlers::{PostgresHandler, PostgresSourceConfig};
#[cfg(feature = "sidecar")]
use crate::handlers::{SidecarHandler, SidecarSourceConfig};
use crate::http_auth::{HttpAuthHooks, HttpOutboundAuth};
use crate::logs::{
    BatchingLogSink, LiveMetricsHub, LogQueryFilter, NoopJsonlExporter, RECENT_LOGS_CAPACITY,
    RotatingFileJsonlExporter, RotatingJsonlLogStore, StdoutJsonlExporter,
};
use crate::mcp_server::{
    MAX_MCP_RESPONSE_BYTES_LIMIT, MIN_MCP_RESPONSE_BYTES, McpAuthVerifier, McpServerConfig,
    McpServerMetrics, TokenMcpAuthVerifier,
};
use crate::oauth_connect::OAuthConnectEngine;
use crate::policy::CompiledPolicy;
use crate::registry::{AccessLogSink, SourceEntry, SourceRegistry};
use crate::server::AppState;
use crate::sidecars::{SidecarConfig, SidecarRegistry};
use crate::vault::{
    FileVaultStore, MemoryVaultStore, OAuth2Grant, SecretSealer, Vault, VaultStore,
};

#[derive(Deserialize)]
pub struct TaciveConfig {
    #[serde(default = "default_listen")]
    pub listen: String,
    #[serde(default)]
    pub connectors_dir: Option<String>,
    #[serde(default)]
    pub admin_token: Option<String>,
    #[serde(default)]
    pub admin_token_env: Option<String>,
    #[serde(default)]
    pub credentials_key: Option<String>,
    #[serde(default)]
    pub credentials_key_env: Option<String>,
    #[serde(default)]
    pub vault_path: Option<String>,
    #[serde(default)]
    pub public_base_url: Option<String>,
    #[serde(default)]
    pub block_private_upstreams: bool,
    #[serde(default)]
    pub resolver: ResolverMode,
    #[serde(default)]
    pub logs: LogBatcherConfig,
    #[serde(default)]
    pub mcp: McpServerConfig,
    #[serde(default)]
    pub capacity_groups: BTreeMap<String, CapacityGroupConfig>,
    #[serde(default)]
    pub sidecars: BTreeMap<String, SidecarConfig>,
    #[serde(default)]
    pub sources: BTreeMap<String, SourceConfig>,
}

impl std::fmt::Debug for TaciveConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TaciveConfig")
            .field("listen", &self.listen)
            .field("connectors_dir", &self.connectors_dir)
            .field(
                "admin_token",
                &self.admin_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("admin_token_env", &self.admin_token_env)
            .field(
                "credentials_key",
                &self.credentials_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("credentials_key_env", &self.credentials_key_env)
            .field("vault_path", &self.vault_path)
            .field("public_base_url", &self.public_base_url)
            .field("block_private_upstreams", &self.block_private_upstreams)
            .field("resolver", &self.resolver)
            .field("logs", &self.logs)
            .field("mcp", &self.mcp)
            .field("capacity_groups", &self.capacity_groups)
            .field("sidecars", &self.sidecars)
            .field("sources", &self.sources)
            .finish()
    }
}

fn default_listen() -> String {
    "127.0.0.1:8080".to_owned()
}

/// Build tacive's hardened outbound HTTP client:
/// - Never follows upstream `3xx` redirects automatically (prevents credential leaks and SSRF hops)
/// - Enforces a 10-second TCP connect timeout
/// - Validates resolved DNS IPs via [`crate::net_guard::SsrfGuardDnsResolver`].
pub fn hardened_http_client(block_private: bool) -> anyhow::Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(10))
        .dns_resolver(Arc::new(crate::net_guard::SsrfGuardDnsResolver::new(
            block_private,
        )))
        .build()?)
}

/// Build tacive's default outbound HTTP client (`block_private = false`).
pub fn default_http_client() -> anyhow::Result<reqwest::Client> {
    hardened_http_client(false)
}

#[derive(Clone, Default, Deserialize)]
pub struct SourceConfig {
    #[serde(default)]
    pub connector: Option<String>,
    #[serde(default)]
    pub handler: Option<String>,
    #[serde(default)]
    pub origin: Option<String>,
    #[serde(default)]
    pub origins: Vec<OriginRoute>,
    #[serde(default)]
    pub auth: Option<HttpOutboundAuth>,
    #[serde(default)]
    pub retry_max: Option<u8>,
    #[serde(default)]
    pub settings: serde_json::Value,
    #[serde(default)]
    pub secret: Option<SecretConfig>,
    #[serde(default)]
    pub oauth2: Option<OAuth2Config>,
    #[serde(default)]
    pub limits: SourceLimitConfig,
    #[serde(default)]
    pub policy: Option<SourcePolicy>,
    #[serde(default)]
    pub allow_anonymous: bool,
    #[serde(default)]
    pub api_keys: Vec<String>,
    #[serde(default)]
    pub api_keys_env: Option<String>,
    #[serde(default)]
    pub token_keys: Vec<TokenKeyConfig>,
    #[serde(default)]
    pub allowed_ips: Vec<String>,
    #[serde(default)]
    pub blocked_ips: Vec<String>,
    #[serde(default)]
    pub auth_providers: Vec<AuthProviderEntryConfig>,
    #[serde(default)]
    pub cache: CacheConfig,
    #[serde(default)]
    pub capacity: Option<SourceCapacityConfig>,
}

impl std::fmt::Debug for SourceConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SourceConfig")
            .field("connector", &self.connector)
            .field("handler", &self.handler)
            .field("origin", &self.origin)
            .field("origins", &self.origins)
            .field("auth", &self.auth)
            .field("retry_max", &self.retry_max)
            .field("settings", &"[REDACTED]")
            .field("secret", &self.secret)
            .field("oauth2", &self.oauth2)
            .field("limits", &self.limits)
            .field("policy", &self.policy)
            .field("allow_anonymous", &self.allow_anonymous)
            .field("api_keys_count", &self.api_keys.len())
            .field("api_keys_env", &self.api_keys_env)
            .field("token_keys_count", &self.token_keys.len())
            .field("allowed_ips", &self.allowed_ips)
            .field("blocked_ips", &self.blocked_ips)
            .field("auth_providers_count", &self.auth_providers.len())
            .field("cache", &self.cache)
            .field("capacity", &self.capacity)
            .finish()
    }
}

impl SourceConfig {
    /// Resolve explicitly configured origin routes from `origins` (falling back to single `origin`).
    pub fn explicit_origins(&self) -> Vec<OriginRoute> {
        let routes: Vec<OriginRoute> = self
            .origins
            .iter()
            .filter_map(|route| {
                let origin = route.origin.trim();
                if origin.is_empty() {
                    return None;
                }
                let path_prefix = route
                    .path_prefix
                    .as_deref()
                    .map(str::trim)
                    .filter(|p| !p.is_empty())
                    .map(str::to_owned);
                Some(OriginRoute {
                    origin: origin.to_owned(),
                    path_prefix,
                })
            })
            .collect();
        if !routes.is_empty() {
            return routes;
        }
        self.origin
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|origin| {
                vec![OriginRoute {
                    origin: origin.to_owned(),
                    path_prefix: None,
                }]
            })
            .unwrap_or_default()
    }

    /// Reject host environment-variable indirection (`*_env` fields), host/cloud secret
    /// references (`env:`, `file:`, `aws-secretsmanager:`, `gcp-secretmanager:`), and ambient
    /// cloud IAM identity auth on dynamic HTTP admin mutations.
    pub fn reject_env_indirection(&self) -> Result<(), String> {
        if self
            .api_keys_env
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
        {
            return Err("`api_keys_env` cannot be set via runtime HTTP API".to_owned());
        }
        if self
            .auth
            .as_ref()
            .is_some_and(HttpOutboundAuth::uses_ambient_cloud_identity)
        {
            return Err(
                "ambient cloud identity auth cannot be configured via runtime HTTP API".to_owned(),
            );
        }
        if let Some(sec) = &self.secret {
            for (field, val) in [
                ("secret.token_env", &sec.token_env),
                ("secret.username_env", &sec.username_env),
                ("secret.password_env", &sec.password_env),
                ("secret.access_key_id_env", &sec.access_key_id_env),
                ("secret.secret_access_key_env", &sec.secret_access_key_env),
                ("secret.session_token_env", &sec.session_token_env),
                ("secret.private_key_env", &sec.private_key_env),
                ("secret.passphrase_env", &sec.passphrase_env),
            ] {
                if val.as_deref().is_some_and(|s| !s.trim().is_empty()) {
                    return Err(format!("`{field}` cannot be set via runtime HTTP API"));
                }
            }
            for (field, val) in [
                ("secret.token", &sec.token),
                ("secret.username", &sec.username),
                ("secret.password", &sec.password),
                ("secret.access_key_id", &sec.access_key_id),
                ("secret.secret_access_key", &sec.secret_access_key),
                ("secret.session_token", &sec.session_token),
                ("secret.private_key", &sec.private_key),
                ("secret.passphrase", &sec.passphrase),
            ] {
                if let Some(raw) = val.as_deref()
                    && matches!(crate::tunnel::SecretRef::parse(raw), Ok(Some(_)) | Err(_))
                {
                    return Err(format!(
                        "`{field}` cannot use host or cloud secret references via runtime HTTP API"
                    ));
                }
            }
        }
        if let Some(oauth) = &self.oauth2 {
            for (field, val) in [
                ("oauth2.client_id_env", &oauth.client_id_env),
                ("oauth2.client_secret_env", &oauth.client_secret_env),
                ("oauth2.refresh_token_env", &oauth.refresh_token_env),
                ("oauth2.access_token_env", &oauth.access_token_env),
            ] {
                if val.as_deref().is_some_and(|s| !s.trim().is_empty()) {
                    return Err(format!("`{field}` cannot be set via runtime HTTP API"));
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct CacheConfig {
    #[serde(default = "default_cache_enabled")]
    pub enabled: bool,
    #[serde(default = "default_cache_max_ttl")]
    pub max_ttl_secs: u64,
}

fn default_cache_enabled() -> bool {
    true
}

fn default_cache_max_ttl() -> u64 {
    MAX_CACHE_TTL_SECS
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            enabled: default_cache_enabled(),
            max_ttl_secs: default_cache_max_ttl(),
        }
    }
}

impl CacheConfig {
    pub fn effective_max_ttl_secs(&self) -> u64 {
        if self.enabled {
            self.max_ttl_secs.min(MAX_CACHE_TTL_SECS)
        } else {
            0
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct AuthProviderEntryConfig {
    pub provider: String,
    #[serde(default)]
    pub mode: AuthProviderMode,
    #[serde(default)]
    pub settings: serde_json::Value,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TokenKeyConfig {
    pub kid: String,
    pub public_key: String,
}

#[derive(Clone, Default, Deserialize)]
pub struct SecretConfig {
    #[serde(default)]
    pub token: Option<String>,
    #[serde(default)]
    pub token_env: Option<String>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub username_env: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub password_env: Option<String>,
    #[serde(default)]
    pub access_key_id: Option<String>,
    #[serde(default)]
    pub access_key_id_env: Option<String>,
    #[serde(default)]
    pub secret_access_key: Option<String>,
    #[serde(default)]
    pub secret_access_key_env: Option<String>,
    #[serde(default)]
    pub session_token: Option<String>,
    #[serde(default)]
    pub session_token_env: Option<String>,
    #[serde(default)]
    pub private_key: Option<String>,
    #[serde(default)]
    pub private_key_env: Option<String>,
    #[serde(default)]
    pub passphrase: Option<String>,
    #[serde(default)]
    pub passphrase_env: Option<String>,
}

impl std::fmt::Debug for SecretConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretConfig")
            .field("token", &self.token.as_ref().map(|_| "[REDACTED]"))
            .field("token_env", &self.token_env)
            .field("username", &self.username)
            .field("username_env", &self.username_env)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("password_env", &self.password_env)
            .field(
                "access_key_id",
                &self.access_key_id.as_ref().map(|_| "[REDACTED]"),
            )
            .field("access_key_id_env", &self.access_key_id_env)
            .field(
                "secret_access_key",
                &self.secret_access_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("secret_access_key_env", &self.secret_access_key_env)
            .field(
                "session_token",
                &self.session_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("session_token_env", &self.session_token_env)
            .field(
                "private_key",
                &self.private_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("private_key_env", &self.private_key_env)
            .field(
                "passphrase",
                &self.passphrase.as_ref().map(|_| "[REDACTED]"),
            )
            .field("passphrase_env", &self.passphrase_env)
            .finish()
    }
}

#[derive(Clone, Default, Deserialize)]
pub struct OAuth2Config {
    #[serde(default)]
    pub token_url: Option<String>,
    #[serde(default)]
    pub client_id: Option<String>,
    #[serde(default)]
    pub client_id_env: Option<String>,
    #[serde(default)]
    pub client_secret: Option<String>,
    #[serde(default)]
    pub client_secret_env: Option<String>,
    #[serde(default)]
    pub refresh_token: Option<String>,
    #[serde(default)]
    pub refresh_token_env: Option<String>,
    #[serde(default)]
    pub access_token: Option<String>,
    #[serde(default)]
    pub access_token_env: Option<String>,
    #[serde(default)]
    pub expires_at_sec: Option<u64>,
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(default)]
    pub grant_type: Option<String>,
    #[serde(default)]
    pub extra_params: BTreeMap<String, String>,
}

impl std::fmt::Debug for OAuth2Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OAuth2Config")
            .field("token_url", &self.token_url)
            .field("client_id", &self.client_id)
            .field("client_id_env", &self.client_id_env)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("client_secret_env", &self.client_secret_env)
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("refresh_token_env", &self.refresh_token_env)
            .field(
                "access_token",
                &self.access_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("access_token_env", &self.access_token_env)
            .field("expires_at_sec", &self.expires_at_sec)
            .field("scope", &self.scope)
            .field("grant_type", &self.grant_type)
            .field("extra_params", &"[REDACTED]")
            .finish()
    }
}

#[derive(Debug, Error)]
pub enum SourceBuildError {
    #[error("{0}")]
    Validation(String),
    #[error(transparent)]
    Internal(#[from] anyhow::Error),
}

impl From<SourceBuildError> for HandlerError {
    fn from(err: SourceBuildError) -> Self {
        match err {
            SourceBuildError::Validation(msg) => {
                HandlerError::new(StatusCode::UNPROCESSABLE_ENTITY, "validation_error", msg)
            }
            SourceBuildError::Internal(err) => HandlerError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "source_config_error",
                err.to_string(),
            ),
        }
    }
}

impl TaciveConfig {
    pub fn from_file(path: impl AsRef<Path>) -> anyhow::Result<Self> {
        let raw = fs::read_to_string(path.as_ref())
            .with_context(|| format!("reading config {}", path.as_ref().display()))?;
        Self::from_toml_str(&raw)
    }

    pub fn from_toml_str(raw: &str) -> anyhow::Result<Self> {
        Ok(toml::from_str(raw)?)
    }

    pub async fn build_state(
        &self,
        base_dir: Option<&Path>,
        log_sink: Option<Arc<dyn AccessLogSink>>,
    ) -> anyhow::Result<Arc<AppState>> {
        self.logs
            .validate()
            .map_err(|msg| anyhow::anyhow!("invalid logs configuration: {msg}"))?;

        let mut connectors = ConnectorRegistry::with_official();
        if let Some(dir) = &self.connectors_dir {
            let resolved_dir = resolve_relative(base_dir, dir);
            connectors.load_dir(resolved_dir)?;
        }

        let admin_token =
            resolve_optional_secret(self.admin_token.as_deref(), self.admin_token_env.as_deref());

        let resolved_key = resolve_optional_secret(
            self.credentials_key.as_deref(),
            self.credentials_key_env.as_deref(),
        );
        if self.vault_path.is_some() && resolved_key.is_none() {
            anyhow::bail!(
                "`vault_path` is configured without a valid `credentials_key` or `credentials_key_env` (generate one with `tacive keygen --credentials-key`)"
            );
        }
        let sealer = match resolved_key {
            Some(b64) => SecretSealer::from_base64(&b64)?,
            None => SecretSealer::ephemeral()?,
        };

        let store: Arc<dyn VaultStore> = match &self.vault_path {
            Some(path) => {
                let resolved_path = resolve_relative(base_dir, path);
                Arc::new(FileVaultStore::open(resolved_path)?)
            }
            None => Arc::new(MemoryVaultStore::default()),
        };

        let http_client = hardened_http_client(self.block_private_upstreams)?;
        let cloud_identity = Arc::new(CloudIdentityRuntime::new()?);
        let secret_ref_resolver = Arc::new(crate::tunnel::SecretRefResolver::new(Some(
            Arc::clone(&cloud_identity),
        )));
        let vault = Arc::new(
            Vault::new(sealer, store, http_client.clone())
                .with_secret_ref_resolver(secret_ref_resolver),
        );
        let auth_providers = AuthProviderRegistry::with_official();
        let response_cache: Arc<dyn ResponseCache> = Arc::new(MemoryResponseCache::new());
        let capacity: Arc<dyn CapacityCoordinator> = Arc::new(MemoryCapacityCoordinator::new());
        let live_hub = Arc::new(LiveMetricsHub::new());
        let (log_sink, log_batcher, log_store) = match log_sink {
            Some(sink) => (sink, None, None),
            None => {
                if let Some(fp) = self.logs.file_path.as_deref() {
                    let resolved_path = resolve_relative(base_dir, fp);
                    let store = Arc::new(RotatingJsonlLogStore::open(
                        resolved_path,
                        self.logs.max_file_bytes,
                        self.logs.max_files,
                    )?);
                    live_hub.seed_recent(
                        store.query_sync(&LogQueryFilter::default(), RECENT_LOGS_CAPACITY),
                    );
                    let exporter: Arc<dyn tacive_sdk::LogBatchExporter> = Arc::new(
                        RotatingFileJsonlExporter::new(Arc::clone(&store), self.logs.stdout),
                    );
                    let batcher = Arc::new(BatchingLogSink::spawn(exporter, self.logs.clone()));
                    let sink: Arc<dyn AccessLogSink> = Arc::clone(&batcher) as _;
                    (sink, Some(batcher), Some(store))
                } else {
                    let exporter: Arc<dyn tacive_sdk::LogBatchExporter> = if self.logs.stdout {
                        Arc::new(StdoutJsonlExporter)
                    } else {
                        Arc::new(NoopJsonlExporter)
                    };
                    let batcher = Arc::new(BatchingLogSink::spawn(exporter, self.logs.clone()));
                    let sink: Arc<dyn AccessLogSink> = Arc::clone(&batcher) as _;
                    (sink, Some(batcher), None)
                }
            }
        };
        let sources = SourceRegistry::new();
        let sidecars = Arc::new(SidecarRegistry::new());
        for (sc_name, sc_cfg) in &self.sidecars {
            sidecars
                .register(sc_name, sc_cfg)
                .map_err(|err| anyhow::anyhow!("configuring sidecar `{sc_name}`: {err}"))?;
        }

        for (group_id, group_cfg) in &self.capacity_groups {
            capacity
                .upsert_group(group_id, group_cfg.clone())
                .await
                .map_err(|err| anyhow::anyhow!("configuring capacity group `{group_id}`: {err}"))?;
        }

        for (id, src_cfg) in &self.sources {
            if !crate::server::valid_source_id(id) {
                anyhow::bail!(
                    "invalid source id `{id}`: must contain only ASCII alphanumeric characters, `-`, `_`, or `.` and cannot start with `__`"
                );
            }
            let entry = build_source_entry_with_cloud_identity(
                id,
                src_cfg,
                &connectors,
                &auth_providers,
                &sidecars,
                &http_client,
                &vault,
                Arc::clone(&response_cache),
                Arc::clone(&capacity),
                None,
                self.block_private_upstreams,
                Some(&cloud_identity),
            )
            .await
            .with_context(|| format!("configuring source `{id}`"))?;
            sources.upsert(Arc::new(entry));
        }

        if !(MIN_MCP_RESPONSE_BYTES..=MAX_MCP_RESPONSE_BYTES_LIMIT)
            .contains(&self.mcp.max_response_bytes)
        {
            anyhow::bail!(
                "mcp.max_response_bytes must be between {MIN_MCP_RESPONSE_BYTES} and {MAX_MCP_RESPONSE_BYTES_LIMIT}"
            );
        }

        Ok(Arc::new(AppState {
            resolver: self.resolver.clone(),
            sources,
            connectors: Arc::new(connectors),
            auth_providers: Arc::new(auth_providers),
            sidecars,
            vault,
            response_cache,
            capacity,
            http_client,
            oauth_connect: Arc::new(OAuthConnectEngine::new()),
            public_base_url: self.public_base_url.clone(),
            log_sink,
            log_batcher,
            log_store,
            live_hub,
            admin_token,
            mcp_auth: Arc::new(TokenMcpAuthVerifier::from_config(&self.mcp))
                as Arc<dyn McpAuthVerifier>,
            mcp_metrics: Arc::new(
                McpServerMetrics::new(self.mcp.enabled)
                    .with_max_response_bytes(self.mcp.max_response_bytes),
            ),
        }))
    }
}

/// Validate a source config, seed any provided secrets into [`Vault`], and
/// build (or reconfigure) a live [`SourceEntry`].
#[allow(clippy::too_many_arguments)]
pub async fn build_source_entry(
    id: &str,
    cfg: &SourceConfig,
    connectors: &ConnectorRegistry,
    auth_providers: &AuthProviderRegistry,
    sidecars: &SidecarRegistry,
    http_client: &reqwest::Client,
    vault: &Arc<Vault>,
    response_cache: Arc<dyn ResponseCache>,
    capacity_coordinator: Arc<dyn CapacityCoordinator>,
    existing_governor: Option<GovernorHandle>,
) -> Result<SourceEntry, SourceBuildError> {
    build_source_entry_with_policy(
        id,
        cfg,
        connectors,
        auth_providers,
        sidecars,
        http_client,
        vault,
        response_cache,
        capacity_coordinator,
        existing_governor,
        false,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn build_source_entry_with_policy(
    id: &str,
    cfg: &SourceConfig,
    connectors: &ConnectorRegistry,
    auth_providers: &AuthProviderRegistry,
    sidecars: &SidecarRegistry,
    http_client: &reqwest::Client,
    vault: &Arc<Vault>,
    response_cache: Arc<dyn ResponseCache>,
    capacity_coordinator: Arc<dyn CapacityCoordinator>,
    existing_governor: Option<GovernorHandle>,
    block_private_upstreams: bool,
) -> Result<SourceEntry, SourceBuildError> {
    build_source_entry_with_cloud_identity(
        id,
        cfg,
        connectors,
        auth_providers,
        sidecars,
        http_client,
        vault,
        response_cache,
        capacity_coordinator,
        existing_governor,
        block_private_upstreams,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn build_source_entry_with_cloud_identity(
    id: &str,
    cfg: &SourceConfig,
    connectors: &ConnectorRegistry,
    auth_providers: &AuthProviderRegistry,
    sidecars: &SidecarRegistry,
    http_client: &reqwest::Client,
    vault: &Arc<Vault>,
    response_cache: Arc<dyn ResponseCache>,
    capacity_coordinator: Arc<dyn CapacityCoordinator>,
    existing_governor: Option<GovernorHandle>,
    block_private_upstreams: bool,
    cloud_identity: Option<&Arc<CloudIdentityRuntime>>,
) -> Result<SourceEntry, SourceBuildError> {
    cfg.limits
        .validate()
        .map_err(SourceBuildError::Validation)?;
    let normalized_capacity = match &cfg.capacity {
        Some(cap) => {
            let group = cap.group.trim().to_owned();
            if group.is_empty() {
                return Err(SourceBuildError::Validation(
                    "capacity.group cannot be empty".to_owned(),
                ));
            }
            Some(SourceCapacityConfig {
                group,
                floor: cap.floor,
            })
        }
        None => None,
    };

    #[cfg(not(feature = "sidecar"))]
    let _ = sidecars;

    let explicit_origins = cfg.explicit_origins();

    let (handler_kind, mut origins, retry_max, oauth_connect_spec, mut http_hooks) = if let Some(
        slug,
    ) =
        &cfg.connector
    {
        let conn = connectors.get(slug).ok_or_else(|| {
                if let Some(feat) = disabled_builtin_feature(slug) {
                    SourceBuildError::Validation(format!(
                        "connector `{slug}` is not enabled in this build (recompile with `--features {feat}`)"
                    ))
                } else {
                    SourceBuildError::Validation(format!("unknown connector `{slug}`"))
                }
            })?;
        let settings = if cfg.settings.is_null() {
            serde_json::json!({})
        } else {
            cfg.settings.clone()
        };
        let resolved = conn
            .resolve(&settings)
            .map_err(|e| SourceBuildError::Validation(e.to_string()))?;
        (
            resolved.handler,
            resolved.origins,
            cfg.retry_max.unwrap_or(resolved.retry_max),
            resolved.oauth_connect,
            resolved.http_hooks,
        )
    } else {
        let kind = cfg.handler.clone().unwrap_or_else(|| "http".to_owned());
        let origins = if kind == "http" {
            if explicit_origins.is_empty() {
                return Err(SourceBuildError::Validation(format!(
                    "source `{id}` needs `origin`, `origins`, or `connector`"
                )));
            }
            explicit_origins.clone()
        } else {
            Vec::new()
        };
        (kind, origins, cfg.retry_max.unwrap_or(0), None, None)
    };

    if cfg.connector.is_some() && !explicit_origins.is_empty() {
        origins = explicit_origins;
    }

    if let Some(auth) = &cfg.auth {
        if cfg.connector.is_some() {
            return Err(SourceBuildError::Validation(
                "cannot specify `auth` alongside a `connector`".to_owned(),
            ));
        }
        if handler_kind != "http" {
            return Err(SourceBuildError::Validation(
                "`auth` is only supported on `http` handler sources".to_owned(),
            ));
        }
        if auth.uses_ambient_cloud_identity() && cloud_identity.is_none() {
            return Err(SourceBuildError::Validation(
                "ambient cloud identity auth is not enabled on this runtime".to_owned(),
            ));
        }
        let mut hooks = HttpAuthHooks::new(auth.clone(), BTreeMap::new())
            .map_err(SourceBuildError::Validation)?;
        if let Some(cloud) = cloud_identity {
            hooks = hooks.with_cloud_identity(Arc::clone(cloud));
        }
        http_hooks = Some(Arc::new(hooks));
    }

    let handler: Arc<dyn Handler> = match handler_kind.as_str() {
        "http" => {
            if let Some(raw_cap) = cfg
                .settings
                .get("max_response_bytes")
                .filter(|v| !v.is_null())
            {
                let Some(n) = raw_cap.as_u64() else {
                    return Err(SourceBuildError::Validation(format!(
                        "http.max_response_bytes must be an integer between {MIN_MCP_RESPONSE_BYTES} and {MAX_MCP_RESPONSE_BYTES_LIMIT}"
                    )));
                };
                if !(MIN_MCP_RESPONSE_BYTES as u64..=MAX_MCP_RESPONSE_BYTES_LIMIT as u64)
                    .contains(&n)
                {
                    return Err(SourceBuildError::Validation(format!(
                        "http.max_response_bytes must be between {MIN_MCP_RESPONSE_BYTES} and {MAX_MCP_RESPONSE_BYTES_LIMIT}"
                    )));
                }
            }
            Arc::new(
                HttpHandler::new_with_policy(
                    http_client.clone(),
                    origins,
                    retry_max,
                    http_hooks.clone(),
                    block_private_upstreams,
                )
                .map_err(|e| SourceBuildError::Validation(e.to_string()))?,
            )
        }
        #[cfg(feature = "postgres")]
        "postgres" => {
            let settings = if cfg.settings.is_null() {
                serde_json::json!({})
            } else {
                cfg.settings.clone()
            };
            let pg_cfg: PostgresSourceConfig = serde_json::from_value(settings).map_err(|e| {
                SourceBuildError::Validation(format!("invalid postgres config: {e}"))
            })?;
            Arc::new(
                PostgresHandler::new_with_policy(
                    id.to_owned(),
                    pg_cfg,
                    Arc::clone(vault),
                    cfg.limits.max_concurrent,
                    block_private_upstreams,
                )
                .map_err(SourceBuildError::Validation)?,
            )
        }
        #[cfg(not(feature = "postgres"))]
        "postgres" => {
            return Err(SourceBuildError::Validation(
                "handler `postgres` is not enabled in this build (recompile with `--features postgres`)"
                    .to_owned(),
            ));
        }
        #[cfg(feature = "mysql")]
        "mysql" => {
            let settings = if cfg.settings.is_null() {
                serde_json::json!({})
            } else {
                cfg.settings.clone()
            };
            let mysql_cfg: MysqlSourceConfig = serde_json::from_value(settings)
                .map_err(|e| SourceBuildError::Validation(format!("invalid mysql config: {e}")))?;
            Arc::new(
                MysqlHandler::new_with_policy(
                    id.to_owned(),
                    mysql_cfg,
                    Arc::clone(vault),
                    cfg.limits.max_concurrent,
                    block_private_upstreams,
                )
                .map_err(SourceBuildError::Validation)?,
            )
        }
        #[cfg(not(feature = "mysql"))]
        "mysql" => {
            return Err(SourceBuildError::Validation(
                "handler `mysql` is not enabled in this build (recompile with `--features mysql`)"
                    .to_owned(),
            ));
        }
        #[cfg(feature = "mcp")]
        "mcp" => {
            let mut settings = if cfg.settings.is_null() {
                serde_json::json!({})
            } else {
                cfg.settings.clone()
            };
            if let Some(obj) = settings.as_object_mut()
                && !obj.get("url").is_some_and(|v| !v.is_null())
                && let Some(origin) = cfg
                    .origin
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            {
                obj.insert(
                    "url".to_owned(),
                    serde_json::Value::String(origin.to_owned()),
                );
            }
            let mcp_cfg: McpSourceConfig = serde_json::from_value(settings)
                .map_err(|e| SourceBuildError::Validation(format!("invalid mcp config: {e}")))?;
            Arc::new(
                McpHandler::new_with_policy(
                    id.to_owned(),
                    mcp_cfg,
                    http_client.clone(),
                    Arc::clone(vault),
                    block_private_upstreams,
                )
                .map_err(SourceBuildError::Validation)?,
            )
        }
        #[cfg(not(feature = "mcp"))]
        "mcp" => {
            return Err(SourceBuildError::Validation(
                "handler `mcp` is not enabled in this build (recompile with `--features mcp`)"
                    .to_owned(),
            ));
        }
        #[cfg(feature = "sidecar")]
        "sidecar" => {
            let settings = if cfg.settings.is_null() {
                serde_json::json!({})
            } else {
                cfg.settings.clone()
            };
            let sc_cfg: SidecarSourceConfig = serde_json::from_value(settings).map_err(|e| {
                SourceBuildError::Validation(format!("invalid sidecar config: {e}"))
            })?;
            sc_cfg.validate().map_err(SourceBuildError::Validation)?;
            let registered = sidecars.get(&sc_cfg.sidecar).ok_or_else(|| {
                SourceBuildError::Validation(format!(
                    "unknown registered sidecar `{}`",
                    sc_cfg.sidecar
                ))
            })?;
            Arc::new(
                SidecarHandler::new(id.to_owned(), sc_cfg, registered, Arc::clone(vault))
                    .map_err(SourceBuildError::Validation)?,
            )
        }
        #[cfg(not(feature = "sidecar"))]
        "sidecar" => {
            return Err(SourceBuildError::Validation(
                "handler `sidecar` is not enabled in this build (recompile with `--features sidecar`)"
                    .to_owned(),
            ));
        }
        #[cfg(feature = "files")]
        "files" => {
            let default_protocol = match cfg.connector.as_deref() {
                Some("s3") => Some(FileProtocol::S3),
                Some("sftp") => Some(FileProtocol::Sftp),
                _ => None,
            };
            let files_cfg = FilesSourceConfig::from_json_value(&cfg.settings, default_protocol)
                .map_err(|e| SourceBuildError::Validation(format!("invalid files config: {e}")))?;
            Arc::new(
                FilesHandler::new_with_policy(
                    id.to_owned(),
                    files_cfg,
                    http_client.clone(),
                    Arc::clone(vault),
                    cfg.limits.max_concurrent,
                    block_private_upstreams,
                )
                .map_err(SourceBuildError::Validation)?,
            )
        }
        #[cfg(not(feature = "files"))]
        "files" => {
            return Err(SourceBuildError::Validation(
                "handler `files` is not enabled in this build (recompile with `--features files`)"
                    .to_owned(),
            ));
        }
        other => {
            return Err(SourceBuildError::Validation(format!(
                "unsupported handler `{other}`"
            )));
        }
    };

    let default_token_url = oauth_connect_spec.as_ref().map(|c| c.token_url.clone());

    let mut api_keys: Vec<Vec<u8>> = cfg.api_keys.iter().map(|k| k.as_bytes().to_vec()).collect();
    if let Some(var) = &cfg.api_keys_env
        && let Ok(raw) = std::env::var(var)
    {
        for k in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            api_keys.push(k.as_bytes().to_vec());
        }
    }

    const MAX_TOKEN_KEYS_PER_SOURCE: usize = 64;
    if cfg.token_keys.len() > MAX_TOKEN_KEYS_PER_SOURCE {
        return Err(SourceBuildError::Validation(format!(
            "source `{id}` defines {} token_keys (maximum {MAX_TOKEN_KEYS_PER_SOURCE})",
            cfg.token_keys.len()
        )));
    }
    let mut token_keys = Vec::with_capacity(cfg.token_keys.len());
    for tk in &cfg.token_keys {
        let parsed = AccessTokenKey::from_base64url(&tk.kid, &tk.public_key).map_err(|e| {
            SourceBuildError::Validation(format!("invalid token key `{}`: {e}", tk.kid))
        })?;
        token_keys.push(parsed);
    }

    let ip_policy = IpPolicy::parse(&cfg.allowed_ips, &cfg.blocked_ips)
        .map_err(|e| SourceBuildError::Validation(format!("invalid IP/CIDR policy: {e}")))?;

    let compiled_policy = match &cfg.policy {
        Some(p) => Some(Arc::new(
            CompiledPolicy::compile(p).map_err(SourceBuildError::Validation)?,
        )),
        None => None,
    };

    const MAX_AUTH_PROVIDERS_PER_SOURCE: usize = 32;
    if cfg.auth_providers.len() > MAX_AUTH_PROVIDERS_PER_SOURCE {
        return Err(SourceBuildError::Validation(format!(
            "source `{id}` defines {} auth_providers (maximum {MAX_AUTH_PROVIDERS_PER_SOURCE})",
            cfg.auth_providers.len()
        )));
    }
    let mut verifiers = Vec::with_capacity(cfg.auth_providers.len());
    for entry in &cfg.auth_providers {
        let factory = auth_providers.get(&entry.provider).ok_or_else(|| {
            SourceBuildError::Validation(format!("unknown auth provider `{}`", entry.provider))
        })?;
        let settings = if entry.settings.is_null() {
            serde_json::json!({})
        } else {
            entry.settings.clone()
        };
        let verifier = factory
            .build(&settings, http_client.clone())
            .map_err(|e| SourceBuildError::Validation(e.to_string()))?;
        verifiers.push((entry.mode, verifier));
    }

    if let Some(cap) = &normalized_capacity {
        capacity_coordinator
            .register_member(&cap.group, id, cap.floor)
            .await
            .map_err(|err| SourceBuildError::Validation(err.message))?;
    }

    if let Some(secret) = &cfg.secret {
        let mut obj = serde_json::Map::new();
        if let Some(tok) =
            resolve_optional_secret(secret.token.as_deref(), secret.token_env.as_deref())
        {
            obj.insert("token".to_owned(), serde_json::Value::String(tok));
        }
        if let Some(user) =
            resolve_optional_secret(secret.username.as_deref(), secret.username_env.as_deref())
        {
            obj.insert("username".to_owned(), serde_json::Value::String(user));
        }
        if let Some(pass) =
            resolve_optional_secret(secret.password.as_deref(), secret.password_env.as_deref())
        {
            obj.insert("password".to_owned(), serde_json::Value::String(pass));
        }
        if let Some(akid) = resolve_optional_secret(
            secret.access_key_id.as_deref(),
            secret.access_key_id_env.as_deref(),
        ) {
            obj.insert("access_key_id".to_owned(), serde_json::Value::String(akid));
        }
        if let Some(sak) = resolve_optional_secret(
            secret.secret_access_key.as_deref(),
            secret.secret_access_key_env.as_deref(),
        ) {
            obj.insert(
                "secret_access_key".to_owned(),
                serde_json::Value::String(sak),
            );
        }
        if let Some(st) = resolve_optional_secret(
            secret.session_token.as_deref(),
            secret.session_token_env.as_deref(),
        ) {
            obj.insert("session_token".to_owned(), serde_json::Value::String(st));
        }
        if let Some(pk) = resolve_optional_secret(
            secret.private_key.as_deref(),
            secret.private_key_env.as_deref(),
        ) {
            obj.insert("private_key".to_owned(), serde_json::Value::String(pk));
        }
        if let Some(pp) = resolve_optional_secret(
            secret.passphrase.as_deref(),
            secret.passphrase_env.as_deref(),
        ) {
            obj.insert("passphrase".to_owned(), serde_json::Value::String(pp));
        }
        if !obj.is_empty() {
            let val = serde_json::Value::Object(obj);
            crate::tunnel::validate_secret_refs_value(&val)
                .map_err(|err| SourceBuildError::Validation(err.safe_message()))?;
            vault.put_secret(id, &val).await?;
        }
    }

    if let Some(oauth) = &cfg.oauth2 {
        let token_url = oauth
            .token_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .or(default_token_url)
            .unwrap_or_default();
        if !token_url.is_empty() {
            crate::net_guard::validate_secure_outbound_url(
                &token_url,
                true,
                block_private_upstreams,
            )
            .map_err(|e| SourceBuildError::Validation(format!("invalid oauth2.token_url: {e}")))?;
        }
        let client_id =
            resolve_optional_secret(oauth.client_id.as_deref(), oauth.client_id_env.as_deref())
                .unwrap_or_default();
        let client_secret = resolve_optional_secret(
            oauth.client_secret.as_deref(),
            oauth.client_secret_env.as_deref(),
        );
        let refresh_token = resolve_optional_secret(
            oauth.refresh_token.as_deref(),
            oauth.refresh_token_env.as_deref(),
        );
        let access_token = resolve_optional_secret(
            oauth.access_token.as_deref(),
            oauth.access_token_env.as_deref(),
        );

        let grant = OAuth2Grant {
            token_url,
            client_id,
            client_secret,
            refresh_token,
            scope: oauth.scope.clone(),
            access_token,
            expires_at_sec: oauth.expires_at_sec,
            grant_type: oauth.grant_type.clone(),
            extra_params: oauth.extra_params.clone(),
        };
        if grant.access_token.is_some()
            || grant.is_refreshable()
            || !grant.client_id.trim().is_empty()
        {
            vault.put_oauth2_grant(id, None, &grant).await?;
        }
    }

    let governor = match existing_governor {
        Some(gov) => {
            if let Err(err) = gov.configure(cfg.limits.clone()).await {
                tracing::warn_placeholder(id, &err);
                GovernorHandle::spawn(cfg.limits.clone())
            } else {
                gov
            }
        }
        None => GovernorHandle::spawn(cfg.limits.clone()),
    };

    let enforces_method_scopes = handler.manifest().enforces_method_scopes;

    Ok(SourceEntry {
        id: id.to_owned(),
        handler,
        config: Arc::new(cfg.settings.clone()),
        governor,
        auth: AuthConfig {
            allow_anonymous: cfg.allow_anonymous,
            api_keys,
            token_keys,
            ip_policy,
            verifiers,
        },
        enforces_method_scopes,
        policy: compiled_policy,
        vault: Arc::clone(vault),
        connector_slug: cfg.connector.clone(),
        oauth_connect: oauth_connect_spec,
        retry_max,
        http_hooks,
        cache_max_ttl_secs: cfg.cache.effective_max_ttl_secs(),
        response_cache,
        capacity: normalized_capacity,
        capacity_coordinator,
        query_cancel_forwarder: None,
    })
}

mod tracing {
    use tacive_sdk::HandlerError;

    pub fn warn_placeholder(id: &str, err: &HandlerError) {
        eprintln!("warning: failed to reconfigure governor for source `{id}`: {err}; spawning new");
    }
}

fn resolve_relative(base_dir: Option<&Path>, raw: &str) -> PathBuf {
    match base_dir {
        Some(base) if Path::new(raw).is_relative() => base.join(raw),
        _ => Path::new(raw).to_path_buf(),
    }
}

pub(crate) fn resolve_optional_secret(
    literal: Option<&str>,
    env_name: Option<&str>,
) -> Option<String> {
    if let Some(val) = literal
        && !val.trim().is_empty()
    {
        return Some(val.to_owned());
    }
    if let Some(var) = env_name
        && let Ok(val) = std::env::var(var)
        && !val.trim().is_empty()
    {
        return Some(val);
    }
    None
}

fn disabled_builtin_feature(slug: &str) -> Option<&'static str> {
    match slug {
        #[cfg(not(feature = "postgres"))]
        "postgres" => Some("postgres"),
        #[cfg(not(feature = "mysql"))]
        "mysql" => Some("mysql"),
        #[cfg(not(feature = "mcp"))]
        "mcp" => Some("mcp"),
        #[cfg(not(feature = "sidecar"))]
        "sidecar" => Some("sidecar"),
        _ => None,
    }
}

#[cfg(test)]
mod config_limit_tests {
    use super::*;

    #[tokio::test]
    async fn rejects_excessive_token_keys_and_auth_providers() {
        let mut cfg = TaciveConfig::from_toml_str(
            r#"
            [sources.demo]
            origin = "https://api.example.com"
            "#,
        )
        .unwrap();
        let src = cfg.sources.get_mut("demo").unwrap();
        src.token_keys = (0..65)
            .map(|i| TokenKeyConfig {
                kid: format!("k{i}"),
                public_key: "AAAA".to_owned(),
            })
            .collect();
        let err = cfg
            .build_state(None, None)
            .await
            .err()
            .expect("expected validation error for >64 token_keys");
        assert!(format!("{err:#}").contains("token_keys"));

        let mut cfg2 = TaciveConfig::from_toml_str(
            r#"
            [sources.demo]
            origin = "https://api.example.com"
            "#,
        )
        .unwrap();
        let src2 = cfg2.sources.get_mut("demo").unwrap();
        src2.auth_providers = (0..33)
            .map(|_| AuthProviderEntryConfig {
                provider: "oidc_jwks".to_owned(),
                mode: AuthProviderMode::default(),
                settings: serde_json::json!({}),
            })
            .collect();
        let err2 = cfg2
            .build_state(None, None)
            .await
            .err()
            .expect("expected validation error for >32 auth_providers");
        assert!(format!("{err2:#}").contains("auth_providers"));
    }
}

#[cfg(all(test, not(feature = "mysql")))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn disabled_mysql_feature_reports_clear_validation_error() {
        let cfg = TaciveConfig::from_toml_str(
            r#"
            [sources.my-db]
            connector = "mysql"
            "#,
        )
        .unwrap();
        let err = match cfg.build_state(None, None).await {
            Ok(_) => panic!("expected mysql disabled validation error"),
            Err(e) => e,
        };
        let msg = format!("{err:#}");
        assert!(
            msg.contains("--features mysql"),
            "expected disabled mysql feature hint, got: {msg}"
        );
    }
}
