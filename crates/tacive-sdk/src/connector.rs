//! Source connector contract and typed protocol hooks (`HttpHooks`, `DbHooks`).

use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use bytes::Bytes;
use http::{HeaderMap, Method, StatusCode};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::governor::RateHint;
use crate::handler::{HandlerError, RequestCtx};

#[derive(Debug, Error)]
pub enum ValidationError {
    #[error("{0}")]
    Invalid(String),
    #[error("invalid connector settings: {0}")]
    Serde(#[from] serde_json::Error),
}

impl ValidationError {
    pub fn new(msg: impl Into<String>) -> Self {
        Self::Invalid(msg.into())
    }
}

/// Setup form field rendered by the control plane UI / validated on resolve.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FormField {
    pub name: String,
    pub label: String,
    #[serde(default = "default_field_kind")]
    pub kind: String,
    #[serde(default)]
    pub required: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub placeholder: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
    #[serde(default)]
    pub options: Vec<(String, String)>,
}

fn default_field_kind() -> String {
    "text".to_owned()
}

/// Monochrome SVG brand mark for a source connector (`fill="currentColor"`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectorIcon {
    #[serde(default = "default_icon_view_box")]
    pub view_box: String,
    pub path: String,
}

fn default_icon_view_box() -> String {
    "0 0 24 24".to_owned()
}

impl ConnectorIcon {
    pub fn simple(path: impl Into<String>) -> Self {
        Self {
            view_box: default_icon_view_box(),
            path: path.into(),
        }
    }

    pub fn new(view_box: impl Into<String>, path: impl Into<String>) -> Self {
        Self {
            view_box: view_box.into(),
            path: path.into(),
        }
    }
}

/// Public metadata describing a source connector.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectorManifest {
    pub slug: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub brand: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<ConnectorIcon>,
    pub handler: String,
    pub summary: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub docs: Option<String>,
    pub needs_login_uri: bool,
    pub managed_app_fields: Vec<String>,
    pub fields: Vec<FormField>,
    pub default_retry_max: u8,
}

/// One pinned upstream origin and optional longest-match path prefix.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OriginRoute {
    pub origin: String,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "pathPrefix")]
    pub path_prefix: Option<String>,
}

/// OAuth 2.0 Connect specification produced by a connector.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthConnectSpec {
    pub authorize_url: String,
    pub token_url: String,
    pub scopes: String,
    pub pkce: bool,
    pub oauth_params: bool,
    pub authorize_params: Vec<(String, String)>,
    pub client_param: String,
    pub client_param_value: Option<String>,
    pub code_param: String,
    pub account_param: Option<String>,
    pub access_token_header: String,
}

impl Default for OAuthConnectSpec {
    fn default() -> Self {
        Self {
            authorize_url: String::new(),
            token_url: String::new(),
            scopes: String::new(),
            pkce: true,
            oauth_params: true,
            authorize_params: Vec::new(),
            client_param: "client_id".to_owned(),
            client_param_value: None,
            code_param: "code".to_owned(),
            account_param: None,
            access_token_header: "authorization".to_owned(),
        }
    }
}

/// Parsed OAuth authorization-code callback parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OAuthCallback {
    pub code: String,
    pub account_id: Option<String>,
}

impl OAuthCallback {
    pub fn standard(
        query: &BTreeMap<String, String>,
        code_param: &str,
        account_param: Option<&str>,
    ) -> Result<Self, ValidationError> {
        let code = query
            .get(code_param)
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                ValidationError::new(format!("missing OAuth callback code `{code_param}`"))
            })?;
        let account_id = account_param
            .and_then(|k| query.get(k))
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        Ok(Self { code, account_id })
    }
}

/// Non-secret metadata surfaced back from the Vault after an OAuth code exchange.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TokenExchangeMetadata {
    pub has_refresh_token: bool,
    pub expires_at: Option<u64>,
    pub scope: Option<String>,
    pub extra: serde_json::Value,
}

/// Optional connection updates applied after `on_connected` (e.g. dynamic origin).
#[derive(Debug, Clone, Default)]
pub struct ConnectionPatch {
    pub origins: Option<Vec<OriginRoute>>,
}

/// Output of [`Connector::resolve`]: pinned origins, OAuth config, and runtime hooks.
#[derive(Clone, Default)]
pub struct ResolvedSource {
    pub handler: String,
    pub origins: Vec<OriginRoute>,
    pub retry_max: u8,
    pub oauth_connect: Option<OAuthConnectSpec>,
    pub http_hooks: Option<Arc<dyn HttpHooks>>,
    pub db_hooks: Option<Arc<dyn DbHooks>>,
}

/// Mutable outbound HTTP request passed to [`HttpHooks::before_send`] on every attempt.
#[derive(Debug, Clone)]
pub struct OutboundHttp {
    pub method: Method,
    pub url: String,
    pub headers: HeaderMap,
    pub body: Option<Bytes>,
}

/// Normalized response evaluation returned by [`HttpHooks::classify_response`].
#[derive(Debug, Clone, Default)]
pub struct ResponseFeedback {
    pub throttled: bool,
    pub retry_after_ms: Option<u64>,
    pub rate_hint: Option<RateHint>,
}

impl ResponseFeedback {
    /// Standard HTTP 429 + `Retry-After` + `x-ratelimit-*` / `anthropic-ratelimit-*` parsing.
    pub fn standard(status: StatusCode, headers: &HeaderMap) -> Self {
        let throttled = status == StatusCode::TOO_MANY_REQUESTS;
        let retry_after_ms = headers
            .get(http::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(parse_retry_after_ms);
        let rate_hint = parse_standard_rate_hint(headers);
        Self {
            throttled,
            retry_after_ms,
            rate_hint,
        }
    }
}

/// Typed HTTP lifecycle hooks attached by an HTTP-based [`Connector`].
#[async_trait]
pub trait HttpHooks: Send + Sync + 'static {
    /// Return `true` only if `before_send` must inspect the full body bytes
    /// (e.g. AWS SigV4 `x-amz-content-sha256`).
    fn needs_buffered_body(&self) -> bool {
        false
    }

    /// Invoked on every attempt (including 429 retries) so signers can mint
    /// fresh timestamps/nonces.
    async fn before_send(
        &self,
        ctx: &RequestCtx,
        req: &mut OutboundHttp,
    ) -> Result<(), HandlerError>;

    /// Non-zero when a connector must inspect small JSON bodies for soft throttles
    /// (e.g. GraphQL `200 OK` `"THROTTLED"`).
    fn peek_response_body_bytes(&self) -> usize {
        0
    }

    fn classify_response(
        &self,
        status: StatusCode,
        headers: &HeaderMap,
        _body_peek: Option<&[u8]>,
    ) -> ResponseFeedback {
        ResponseFeedback::standard(status, headers)
    }
}

/// Ephemeral DB login material returned by [`DbHooks::resolve_login`].
#[derive(Debug, Clone)]
pub struct DbLogin {
    pub username: String,
    pub password: String,
}

/// Typed database lifecycle hooks for connectors such as RDS IAM or Snowflake.
#[async_trait]
pub trait DbHooks: Send + Sync + 'static {
    async fn resolve_login(&self, ctx: &RequestCtx) -> Result<DbLogin, HandlerError>;

    fn ca_bundle(&self) -> Option<&'static [u8]> {
        None
    }
}

/// Self-contained vendor connector unifying setup metadata, OAuth Connect,
/// and runtime protocol hooks.
pub trait Connector: Send + Sync + 'static {
    fn manifest(&self) -> ConnectorManifest;

    fn resolve(&self, inputs: &serde_json::Value) -> Result<ResolvedSource, ValidationError>;

    fn parse_callback(
        &self,
        query: &BTreeMap<String, String>,
        spec: &OAuthConnectSpec,
    ) -> Result<OAuthCallback, ValidationError> {
        OAuthCallback::standard(query, &spec.code_param, spec.account_param.as_deref())
    }

    fn on_connected(
        &self,
        _meta: &TokenExchangeMetadata,
    ) -> Result<ConnectionPatch, ValidationError> {
        Ok(ConnectionPatch::default())
    }
}

fn parse_retry_after_ms(raw: &str) -> Option<u64> {
    let secs: f64 = raw.trim().parse().ok()?;
    if secs.is_finite() && secs >= 0.0 {
        Some((secs * 1000.0).round() as u64)
    } else {
        None
    }
}

fn parse_standard_rate_hint(headers: &HeaderMap) -> Option<RateHint> {
    let limit_rpm = header_u32(headers, "x-ratelimit-limit-requests")
        .or_else(|| header_u32(headers, "x-ratelimit-limit"))
        .or_else(|| header_u32(headers, "anthropic-ratelimit-requests-limit"));
    let remaining = header_u32(headers, "x-ratelimit-remaining-requests")
        .or_else(|| header_u32(headers, "x-ratelimit-remaining"))
        .or_else(|| header_u32(headers, "anthropic-ratelimit-requests-remaining"));
    if limit_rpm.is_none() && remaining.is_none() {
        return None;
    }
    Some(RateHint {
        limit_rpm,
        remaining,
        reset_ms: None,
    })
}

fn header_u32(headers: &HeaderMap, name: &str) -> Option<u32> {
    headers.get(name)?.to_str().ok()?.trim().parse().ok()
}
