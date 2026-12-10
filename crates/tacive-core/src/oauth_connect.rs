//! Platform OAuth Connect redirect engine:
//! - Generates CSPRNG `state` tokens and RFC 7636 PKCE (`S256`) verifiers
//! - Builds provider authorization URLs from [`OAuthConnectSpec`]
//! - Tracks bounded, short-lived, single-use pending connect attempts.

use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http::StatusCode;
use ring::digest::{SHA256, digest};
use ring::rand::{SecureRandom, SystemRandom};
use serde::Serialize;
use tacive_sdk::{HandlerError, OAuthConnectSpec};
use tokio::sync::Mutex;

pub const ATTEMPT_TTL_SECS: u64 = 600;
pub const MAX_PENDING_ATTEMPTS: usize = 4_096;

/// Single-use pending authorization attempt stored between `start` and `callback`.
#[derive(Clone)]
pub struct PendingConnect {
    pub source_id: String,
    pub connector_slug: Option<String>,
    pub subject: Option<String>,
    pub spec: OAuthConnectSpec,
    pub client_id: String,
    pub client_secret: Option<String>,
    pub redirect_uri: String,
    pub code_verifier: Option<String>,
    pub expires_at_sec: u64,
}

impl std::fmt::Debug for PendingConnect {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingConnect")
            .field("source_id", &self.source_id)
            .field("connector_slug", &self.connector_slug)
            .field("subject", &self.subject)
            .field("spec", &self.spec)
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("redirect_uri", &self.redirect_uri)
            .field(
                "code_verifier",
                &self.code_verifier.as_ref().map(|_| "[REDACTED]"),
            )
            .field("expires_at_sec", &self.expires_at_sec)
            .finish()
    }
}

/// Response returned from starting an OAuth Connect attempt.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectStartResult {
    pub source_id: String,
    pub state: String,
    pub authorize_url: String,
    pub redirect_uri: String,
    pub expires_at_sec: u64,
}

/// In-memory manager of short-lived, single-use OAuth Connect state attempts.
#[derive(Default)]
pub struct OAuthConnectEngine {
    attempts: Mutex<HashMap<String, PendingConnect>>,
}

/// Parameters to begin a new single-use OAuth Connect attempt.
#[derive(Clone)]
pub struct ConnectStartParams {
    pub source_id: String,
    pub connector_slug: Option<String>,
    pub subject: Option<String>,
    pub spec: OAuthConnectSpec,
    pub client_id: String,
    pub client_secret: Option<String>,
    pub redirect_uri: String,
}

impl std::fmt::Debug for ConnectStartParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectStartParams")
            .field("source_id", &self.source_id)
            .field("connector_slug", &self.connector_slug)
            .field("subject", &self.subject)
            .field("spec", &self.spec)
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("redirect_uri", &self.redirect_uri)
            .finish()
    }
}

impl OAuthConnectEngine {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn start(
        &self,
        params: ConnectStartParams,
    ) -> Result<ConnectStartResult, HandlerError> {
        let now = now_sec();
        let state = generate_random_b64url(32).map_err(|e| {
            HandlerError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "oauth_connect_error",
                format!("failed generating OAuth state: {e}"),
            )
        })?;

        let (code_verifier, code_challenge) = if params.spec.pkce {
            let (v, c) = generate_pkce().map_err(|e| {
                HandlerError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "oauth_connect_error",
                    format!("failed generating PKCE challenge: {e}"),
                )
            })?;
            (Some(v), Some(c))
        } else {
            (None, None)
        };

        let authorize_url = build_authorize_url(
            &params.spec,
            &params.client_id,
            &params.redirect_uri,
            &state,
            code_challenge.as_deref(),
        )?;

        let expires_at_sec = now + ATTEMPT_TTL_SECS;

        let mut guard = self.attempts.lock().await;
        guard.retain(|_, v| v.expires_at_sec >= now);
        if guard.len() >= MAX_PENDING_ATTEMPTS {
            return Err(HandlerError::new(
                StatusCode::TOO_MANY_REQUESTS,
                "too_many_connect_attempts",
                "too many pending OAuth connection attempts; retry shortly",
            ));
        }

        guard.insert(
            state.clone(),
            PendingConnect {
                source_id: params.source_id.clone(),
                connector_slug: params.connector_slug,
                subject: params.subject,
                spec: params.spec,
                client_id: params.client_id,
                client_secret: params.client_secret,
                redirect_uri: params.redirect_uri.clone(),
                code_verifier,
                expires_at_sec,
            },
        );

        Ok(ConnectStartResult {
            source_id: params.source_id,
            state,
            authorize_url,
            redirect_uri: params.redirect_uri,
            expires_at_sec,
        })
    }

    /// Consume and return a pending attempt if `state` exists and has not expired.
    pub async fn take_attempt(&self, state: &str) -> Option<PendingConnect> {
        let now = now_sec();
        let mut guard = self.attempts.lock().await;
        let attempt = guard.remove(state)?;
        if attempt.expires_at_sec < now {
            return None;
        }
        Some(attempt)
    }
}

/// Build the provider consent/authorization URL from [`OAuthConnectSpec`].
pub fn build_authorize_url(
    spec: &OAuthConnectSpec,
    client_id: &str,
    redirect_uri: &str,
    state: &str,
    code_challenge: Option<&str>,
) -> Result<String, HandlerError> {
    let parsed_redirect = url::Url::parse(redirect_uri).map_err(|e| {
        HandlerError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_redirect_uri",
            format!("invalid redirect_uri: {e}"),
        )
    })?;
    if !matches!(parsed_redirect.scheme(), "http" | "https") {
        return Err(HandlerError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_redirect_uri",
            "redirect_uri must use http or https",
        ));
    }

    let mut parsed = url::Url::parse(&spec.authorize_url).map_err(|e| {
        HandlerError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_authorize_url",
            format!("invalid authorize_url: {e}"),
        )
    })?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(HandlerError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_authorize_url",
            "authorize_url must use http or https",
        ));
    }

    let client_param_name = if spec.client_param.trim().is_empty() {
        "client_id"
    } else {
        spec.client_param.trim()
    };
    let client_value = spec
        .client_param_value
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(client_id.trim());

    {
        let mut qp = parsed.query_pairs_mut();
        if !client_value.is_empty() {
            qp.append_pair(client_param_name, client_value);
        }
        qp.append_pair("redirect_uri", redirect_uri);
        qp.append_pair("state", state);

        if spec.oauth_params {
            qp.append_pair("response_type", "code");
            if !spec.scopes.trim().is_empty() {
                qp.append_pair("scope", spec.scopes.trim());
            }
        }
        if let Some(challenge) = code_challenge {
            qp.append_pair("code_challenge", challenge);
            qp.append_pair("code_challenge_method", "S256");
        }
        for (k, v) in &spec.authorize_params {
            qp.append_pair(k, v);
        }
    }

    Ok(parsed.into())
}

/// Sanitize a provider-supplied OAuth `error` parameter for safe caller messages.
pub fn sanitize_oauth_error(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
        .take(64)
        .collect();
    if cleaned.is_empty() {
        "provider_error".to_owned()
    } else {
        cleaned
    }
}

fn generate_random_b64url(num_bytes: usize) -> Result<String, &'static str> {
    let rng = SystemRandom::new();
    let mut buf = vec![0u8; num_bytes];
    rng.fill(&mut buf).map_err(|_| "SystemRandom failure")?;
    Ok(URL_SAFE_NO_PAD.encode(buf))
}

fn generate_pkce() -> Result<(String, String), &'static str> {
    let verifier = generate_random_b64url(48)?;
    let hashed = digest(&SHA256, verifier.as_bytes());
    let challenge = URL_SAFE_NO_PAD.encode(hashed.as_ref());
    Ok((verifier, challenge))
}

fn now_sec() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn standard_oauth_pkce_and_single_use_state() {
        let engine = OAuthConnectEngine::new();
        let spec = OAuthConnectSpec {
            authorize_url: "https://login.example.com/oauth2/authorize".into(),
            token_url: "https://login.example.com/oauth2/token".into(),
            scopes: "read write".into(),
            pkce: true,
            oauth_params: true,
            authorize_params: vec![("prompt".into(), "consent".into())],
            ..Default::default()
        };

        let started = engine
            .start(ConnectStartParams {
                source_id: "sf-prod".into(),
                connector_slug: None,
                subject: Some("user:9".into()),
                spec,
                client_id: "cid_123".into(),
                client_secret: Some("csec_456".into()),
                redirect_uri: "https://tacive.test/credentials/connect/callback".into(),
            })
            .await
            .unwrap();

        let parsed = url::Url::parse(&started.authorize_url).unwrap();
        let params: HashMap<String, String> = parsed.query_pairs().into_owned().collect();
        assert_eq!(params.get("client_id").map(String::as_str), Some("cid_123"));
        assert_eq!(
            params.get("response_type").map(String::as_str),
            Some("code")
        );
        assert_eq!(params.get("scope").map(String::as_str), Some("read write"));
        assert_eq!(
            params.get("code_challenge_method").map(String::as_str),
            Some("S256")
        );
        assert_eq!(params.get("prompt").map(String::as_str), Some("consent"));

        let attempt = engine.take_attempt(&started.state).await.unwrap();
        let verifier = attempt.code_verifier.unwrap();
        assert_eq!(verifier.len(), 64);
        let expected_challenge = URL_SAFE_NO_PAD.encode(digest(&SHA256, verifier.as_bytes()));
        assert_eq!(
            params.get("code_challenge").map(String::as_str),
            Some(expected_challenge.as_str())
        );

        // Single-use: second take fails
        assert!(engine.take_attempt(&started.state).await.is_none());
    }

    #[tokio::test]
    async fn custom_authorize_url_uses_custom_client_param_and_omits_pkce() {
        let spec = OAuthConnectSpec {
            authorize_url: "https://consent.example.com/apps/authorize/consent".into(),
            token_url: "https://auth.example.com/o2/token".into(),
            scopes: String::new(),
            pkce: false,
            oauth_params: false,
            authorize_params: vec![("version".into(), "beta".into())],
            client_param: "application_id".into(),
            client_param_value: Some("app.demo.123".into()),
            code_param: "custom_oauth_code".into(),
            account_param: Some("account_id".into()),
            access_token_header: "x-custom-access-token".into(),
        };

        let engine = OAuthConnectEngine::new();
        let started = engine
            .start(ConnectStartParams {
                source_id: "custom-de".into(),
                connector_slug: Some("custom-connect".into()),
                subject: None,
                spec,
                client_id: "oauth_client_1".into(),
                client_secret: Some("oauth_secret_1".into()),
                redirect_uri: "https://tacive.test/credentials/connect/callback".into(),
            })
            .await
            .unwrap();

        let parsed = url::Url::parse(&started.authorize_url).unwrap();
        assert_eq!(parsed.host_str(), Some("consent.example.com"));
        let params: HashMap<String, String> = parsed.query_pairs().into_owned().collect();
        assert_eq!(
            params.get("application_id").map(String::as_str),
            Some("app.demo.123")
        );
        assert_eq!(params.get("version").map(String::as_str), Some("beta"));
        assert!(!params.contains_key("response_type"));
        assert!(!params.contains_key("code_challenge"));
        assert!(!params.contains_key("client_id"));
    }

    #[test]
    fn sanitizes_oauth_error_codes() {
        assert_eq!(sanitize_oauth_error("access_denied"), "access_denied");
        assert_eq!(
            sanitize_oauth_error("<script>alert(1)</script>"),
            "scriptalert1script"
        );
        assert_eq!(sanitize_oauth_error("   "), "provider_error");
    }
}
