//! `tacive-core`: Non-bypassable Tower/Axum envelope, in-process Tokio
//! Governor, caller AuthZ (`tc_at_` / `sv_at_`), connectors, and handlers.

pub mod auth;
pub mod auth_providers;
pub mod cache;
pub mod capacity;
pub mod config;
pub mod connectors;
pub mod envelope;
pub mod governor;
pub mod handlers;
pub mod http_auth;
pub mod logs;
pub mod mcp_server;
pub mod net_guard;
pub mod oauth_connect;
pub mod policy;
pub mod registry;
pub mod runner;
pub mod server;
pub mod sidecars;
pub mod vault;

pub use auth_providers::{AuthProviderFactory, AuthProviderRegistry};
pub use cache::MemoryResponseCache;
pub use capacity::MemoryCapacityCoordinator;

pub use config::{
    CacheConfig, SourceBuildError, SourceConfig, TaciveConfig, build_source_entry,
    build_source_entry_with_policy, default_http_client, hardened_http_client,
};
pub use connectors::ConnectorRegistry;
pub use envelope::ResolverMode;
pub use governor::GovernorHandle;
#[cfg(any(feature = "postgres", feature = "mysql"))]
pub use handlers::DbSslMode;
pub use handlers::HttpHandler;
#[cfg(feature = "mcp")]
pub use handlers::{McpHandler, McpPinMode, McpSourceConfig};
#[cfg(feature = "mysql")]
pub use handlers::{MysqlHandler, MysqlSourceConfig};
#[cfg(feature = "postgres")]
pub use handlers::{PgSslMode, PostgresHandler, PostgresSourceConfig};
#[cfg(feature = "sidecar")]
pub use handlers::{SidecarHandler, SidecarMcpOptions, SidecarSourceConfig};
pub use http_auth::{HttpAuthHooks, HttpOutboundAuth};
pub use logs::{
    BatchingLogSink, BatchingLogStats, LiveEvent, LiveMetricsHub, LogQueryFilter,
    NoopJsonlExporter, RotatingFileJsonlExporter, RotatingJsonlLogStore, StdoutJsonlExporter,
};
pub use mcp_server::{
    McpAuthError, McpAuthVerifier, McpCaller, McpMetricsSnapshot, McpServerConfig,
    McpServerMetrics, TokenMcpAuthVerifier, call_tool_with_headers, handle_jsonrpc_value,
};
pub use oauth_connect::{ConnectStartParams, OAuthConnectEngine};
pub use policy::{
    CompiledPolicy, PolicyDiagnostic, PolicyDiagnosticSeverity, PolicyValidationReport,
    parse_json_strict_no_dup_keys, validate_policy_json, validate_source_policy,
};
pub use registry::{
    AccessLogEntry, AccessLogSink, MemoryAccessLogSink, SourceEntry, SourceRegistry,
    StderrAccessLogSink, StdoutAccessLogSink,
};
pub use runner::{
    HostPattern, IpNet, OutboundByteStream, OutboundHttpRequest, OutboundHttpResponse,
    OutboundHttpTransport, OutboundRequestBody, ReqwestOutboundTransport, RunnerDnsResolver,
    RunnerGuardrails, SecretRef, SecretRefError, TunnelFrame, decode_frame, encode_frame,
    has_secret_refs, load_ca_certificates, read_stream_bytes_limited, resolve_secret_value,
    validate_secret_refs_value,
};
pub use server::{AppState, build_router};
pub use sidecars::{
    RegisteredSidecar, SidecarConfig, SidecarMode, SidecarRegistry, SidecarSummary,
};
pub use tacive_sdk::QueryCancelForwarder;
pub use vault::{
    FileVaultStore, MemoryVaultStore, OAuth2Grant, SealedBlob, SecretSealer, Vault, VaultLockGuard,
    VaultStore,
};
