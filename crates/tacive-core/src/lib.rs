//! `tacive-core`: Non-bypassable Tower/Axum envelope, in-process Tokio
//! Governor, caller AuthZ (`tc_at_` / `sv_at_`), connectors, and handlers.

pub mod auth;
pub mod auth_providers;
pub mod cache;
pub mod capacity;
pub mod cloud_identity;
pub mod config;
pub mod connectors;
#[cfg(feature = "datasets")]
pub mod datasets;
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
pub mod server;
pub mod sidecars;
pub mod tunnel;
pub mod vault;

pub use auth_providers::{AuthProviderFactory, AuthProviderRegistry};
pub use cache::MemoryResponseCache;
pub use capacity::MemoryCapacityCoordinator;
pub use cloud_identity::{AwsCredentials, CloudIdentityRuntime};

pub use config::{
    CacheConfig, SourceBuildError, SourceConfig, TaciveConfig, build_source_entry,
    build_source_entry_with_cloud_identity, build_source_entry_with_policy, default_http_client,
    hardened_http_client,
};
pub use connectors::ConnectorRegistry;
#[cfg(feature = "files")]
pub use connectors::files::{S3FilesConnector, SftpFilesConnector};
pub use envelope::{ResolverMode, dispatch_source_request};
pub use governor::GovernorHandle;
#[cfg(any(feature = "postgres", feature = "mysql"))]
pub use handlers::DbSslMode;
pub use handlers::HttpHandler;
#[cfg(feature = "files")]
pub use handlers::{
    FileProtocol, FilesHandler, FilesSourceConfig, SftpHostResolver, apply_object_security_headers,
};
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
pub use server::{AppState, build_router};
pub use sidecars::{
    RegisteredSidecar, SidecarConfig, SidecarMode, SidecarRegistry, SidecarSummary,
};
pub use tacive_sdk::QueryCancelForwarder;
pub use tunnel::{
    HostPattern, IpNet, OutboundByteStream, OutboundHttpRequest, OutboundHttpResponse,
    OutboundHttpTransport, OutboundRequestBody, ReqwestOutboundTransport, SecretRef,
    SecretRefError, SecretRefResolver, TunnelDnsResolver, TunnelFrame, TunnelGuardrails,
    decode_frame, encode_frame, has_cloud_secret_refs, has_secret_refs, load_ca_certificates,
    read_stream_bytes_limited, resolve_secret_value, validate_secret_refs_value,
};
pub use vault::{
    FileVaultStore, MemoryVaultStore, OAuth2Grant, SealedBlob, SecretSealer, Vault, VaultLockGuard,
    VaultStore,
};
