//! `tacive-sdk`: Public plugin traits and types for protocol handlers and source connectors.

pub mod auth;
pub mod cache;
pub mod capacity;
pub mod connector;
pub mod governor;
pub mod handler;
pub mod logs;
pub mod policy;

pub use auth::{AuthProviderManifest, AuthProviderMode, AuthVerifier, VerifiedAuthClaims};
pub use cache::{CachedResponse, MAX_CACHE_ENTRY_BYTES, MAX_CACHE_TTL_SECS, ResponseCache};
pub use capacity::{
    CapacityCoordinator, CapacityGroupConfig, CapacityGroupSnapshot, CapacityMemberSnapshot,
    CapacityPermit, CapacityPermitReleaser, CapacitySeatKind, SourceCapacityConfig,
};
pub use connector::{
    ConnectionPatch, Connector, ConnectorIcon, ConnectorManifest, DbHooks, DbLogin, FormField,
    HttpHooks, OAuthCallback, OAuthConnectSpec, OriginRoute, OutboundHttp, ResolvedSource,
    ResponseFeedback, TokenExchangeMetadata, ValidationError,
};
pub use governor::{
    AdaptiveConfig, AdmitOptions, GovernorSnapshot, GovernorStats, RateHint, ReleaseOutcome,
    RpmMode, SLOT_RENEW_INTERVAL_MS, SLOT_TERM_MS, SlotGuard, SlotReleaser, SourceLimitConfig,
};
pub use handler::{
    CallerIdentity, ControlCtx, Handler, HandlerError, HandlerManifest, QueryCancelForwarder,
    RequestCtx, RuntimeHandle, SourceCapability,
};
pub use logs::{AccessLogEntry, AccessLogSink, LogBatchExporter, LogBatcherConfig};
pub use policy::{
    ConditionOp, GrantEntry, LegacyPolicyRule, PolicyDecision, PolicyEffect, PolicyInput,
    PolicyStatement, SourcePolicy,
};
