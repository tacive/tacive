//! Generic OIDC / JWKS JWT verification plugin (`oidc-jwks`).
//!
//! Works for Perimeter Zero-Trust gates (`mode = "required"`, custom assertion header)
//! and Keyless Workload / Agent auth (`mode = "alternative"`, GitHub Actions OIDC,
//! Kubernetes ServiceAccounts, Auth0, Clerk, Okta).

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use http::{HeaderMap, HeaderName, StatusCode};
use jsonwebtoken::jwk::{JwkSet, KeyAlgorithm, PublicKeyUse};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use serde::{Deserialize, Deserializer};
use tacive_sdk::{
    AuthProviderManifest, AuthVerifier, FormField, HandlerError, ValidationError,
    VerifiedAuthClaims,
};
use tokio::sync::{Mutex, RwLock};

use super::AuthProviderFactory;
use crate::policy::flatten_json_attrs;

const MAX_JWKS_BYTES: usize = 256 * 1024;
const JWKS_FETCH_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_CACHE_TTL_SECS: u64 = 300;
const MIN_CACHE_TTL_SECS: u64 = 10;
const MAX_CACHE_TTL_SECS: u64 = 3_600;
const DEFAULT_REFRESH_COOLDOWN_SECS: u64 = 10;

pub struct OidcJwksProvider;

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct OidcJwksConfig {
    pub jwks_url: String,
    pub issuer: Option<String>,
    #[serde(deserialize_with = "deserialize_string_or_vec")]
    pub audience: Vec<String>,
    pub header: Option<String>,
    pub subject_claim: Option<String>,
    pub claim_prefix: Option<String>,
    pub cache_ttl_secs: Option<u64>,
    /// Cooldown between unknown-`kid` refreshes to prevent cache-busting DoS against the IdP.
    pub refresh_cooldown_secs: Option<u64>,
}

pub(crate) fn deserialize_string_or_vec<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany {
        One(String),
        Many(Vec<String>),
    }
    match Option::<OneOrMany>::deserialize(deserializer)? {
        None => Ok(Vec::new()),
        Some(OneOrMany::One(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                Ok(Vec::new())
            } else {
                Ok(vec![trimmed.to_owned()])
            }
        }
        Some(OneOrMany::Many(v)) => Ok(v
            .into_iter()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .collect()),
    }
}

pub(crate) fn parse_optional_header(
    raw: Option<&str>,
) -> Result<Option<HeaderName>, ValidationError> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        Some(name) => Ok(Some(HeaderName::from_bytes(name.as_bytes()).map_err(
            |e| ValidationError::new(format!("invalid header `{name}`: {e}")),
        )?)),
        None => Ok(None),
    }
}

pub(crate) fn validate_claim_prefix(raw: Option<&str>) -> Result<String, ValidationError> {
    let claim_prefix = raw
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("jwt")
        .to_owned();
    if !claim_prefix
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return Err(ValidationError::new(
            "claim_prefix may only contain ASCII alphanumeric characters, `-`, or `_`",
        ));
    }
    let lower_prefix = claim_prefix.to_ascii_lowercase();
    if matches!(
        lower_prefix.as_str(),
        "caller" | "http" | "sql" | "mcp" | "request" | "file"
    ) {
        return Err(ValidationError::new(format!(
            "claim_prefix `{claim_prefix}` collides with reserved Mini-IAM attribute namespace"
        )));
    }
    Ok(claim_prefix)
}

pub(crate) fn extract_jwt_from_headers<'a>(
    custom_header: Option<&HeaderName>,
    headers: &'a HeaderMap,
) -> Option<(&'a str, Vec<HeaderName>)> {
    if let Some(hdr) = custom_header {
        let val = headers.get(hdr).and_then(|v| v.to_str().ok())?.trim();
        if val.is_empty() {
            return None;
        }
        return Some((val, vec![hdr.clone()]));
    }

    if let Some(val) = headers.get("x-tacive-jwt").and_then(|v| v.to_str().ok()) {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            return Some((trimmed, vec![HeaderName::from_static("x-tacive-jwt")]));
        }
    }

    if let Some(auth) = headers
        .get(http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        && let Some(token) = auth
            .strip_prefix("Bearer ")
            .or_else(|| auth.strip_prefix("bearer "))
    {
        let trimmed = token.trim();
        if !trimmed.is_empty() {
            return Some((trimmed, vec![http::header::AUTHORIZATION]));
        }
    }
    None
}

impl AuthProviderFactory for OidcJwksProvider {
    fn manifest(&self) -> AuthProviderManifest {
        AuthProviderManifest {
            slug: "oidc-jwks".to_owned(),
            name: "OIDC / JWKS JWT".to_owned(),
            summary: "Verify asymmetric JWTs from any JWKS endpoint and map claims into Mini-IAM policies.".to_owned(),
            fields: vec![
                FormField {
                    name: "jwks_url".into(),
                    label: "JWKS URL".into(),
                    kind: "url".into(),
                    required: true,
                    default: None,
                    placeholder: Some("https://issuer.example.com/.well-known/jwks.json".into()),
                    hint: Some("Public HTTPS endpoint serving the provider's JSON Web Key Set.".into()),
                    options: Vec::new(),
                },
                FormField {
                    name: "issuer".into(),
                    label: "Expected issuer (`iss`)".into(),
                    kind: "text".into(),
                    required: false,
                    default: None,
                    placeholder: Some("https://issuer.example.com/".into()),
                    hint: None,
                    options: Vec::new(),
                },
                FormField {
                    name: "audience".into(),
                    label: "Expected audience (`aud`)".into(),
                    kind: "text".into(),
                    required: false,
                    default: None,
                    placeholder: None,
                    hint: None,
                    options: Vec::new(),
                },
                FormField {
                    name: "header".into(),
                    label: "Custom JWT header".into(),
                    kind: "text".into(),
                    required: false,
                    default: None,
                    placeholder: Some("cf-access-jwt-assertion".into()),
                    hint: Some("Defaults to X-Tacive-Jwt or Authorization: Bearer when unset.".into()),
                    options: Vec::new(),
                },
            ],
        }
    }

    fn build(
        &self,
        settings: &serde_json::Value,
        http_client: reqwest::Client,
    ) -> Result<Arc<dyn AuthVerifier>, ValidationError> {
        let cfg: OidcJwksConfig = serde_json::from_value(settings.clone())?;
        Ok(Arc::new(OidcJwksVerifier::from_config(cfg, http_client)?))
    }
}

struct CachedJwks {
    jwks: JwkSet,
    fetched_at: Instant,
    last_refresh_attempt: Instant,
}

/// Shared single-flight JWKS fetcher and asymmetric key resolver.
pub(crate) struct JwksKeyCache {
    jwks_url: String,
    cache_ttl: Duration,
    refresh_cooldown: Duration,
    http: reqwest::Client,
    cache: RwLock<Option<CachedJwks>>,
    last_refresh_attempt: Mutex<Option<Instant>>,
    refresh_lock: Mutex<()>,
}

impl JwksKeyCache {
    pub(crate) fn new(
        jwks_url: String,
        cache_ttl_secs: Option<u64>,
        refresh_cooldown_secs: Option<u64>,
        http: reqwest::Client,
    ) -> Result<Self, ValidationError> {
        let trimmed = jwks_url.trim().to_owned();
        crate::net_guard::validate_secure_outbound_url(&trimmed, true, false)
            .map_err(|e| ValidationError::new(format!("invalid jwks_url: {e}")))?;
        let ttl_secs = cache_ttl_secs
            .unwrap_or(DEFAULT_CACHE_TTL_SECS)
            .clamp(MIN_CACHE_TTL_SECS, MAX_CACHE_TTL_SECS);
        let cooldown_secs = refresh_cooldown_secs
            .unwrap_or(DEFAULT_REFRESH_COOLDOWN_SECS)
            .min(300);
        Ok(Self {
            jwks_url: trimmed,
            cache_ttl: Duration::from_secs(ttl_secs),
            refresh_cooldown: Duration::from_secs(cooldown_secs),
            http,
            cache: RwLock::new(None),
            last_refresh_attempt: Mutex::new(None),
            refresh_lock: Mutex::new(()),
        })
    }

    pub(crate) async fn resolve_key(
        &self,
        kid: Option<&str>,
        header_alg: Algorithm,
    ) -> Result<DecodingKey, HandlerError> {
        // Fast path: cached JWKS that is fresh and holds the requested `kid`
        if let Some(key) = self.find_cached_key(kid, header_alg, false).await? {
            return Ok(key);
        }

        // Slow path: single-flight JWKS refresh
        let _guard = self.refresh_lock.lock().await;
        if let Some(key) = self.find_cached_key(kid, header_alg, true).await? {
            return Ok(key);
        }

        let now = Instant::now();
        let cache_is_still_fresh = {
            let guard = self.cache.read().await;
            guard
                .as_ref()
                .is_some_and(|c| now.duration_since(c.fetched_at) < self.cache_ttl)
        };
        {
            let mut last_attempt = self.last_refresh_attempt.lock().await;
            if cache_is_still_fresh
                && let Some(prev) = *last_attempt
                && now.duration_since(prev) < self.refresh_cooldown
            {
                return Err(jwt_rejected("signing key not found in JWKS"));
            }
            *last_attempt = Some(now);
        }

        let jwks = self.fetch_jwks().await?;
        let fetched_at = Instant::now();
        let selected = pick_decoding_key(&jwks, kid, header_alg);

        *self.cache.write().await = Some(CachedJwks {
            jwks,
            fetched_at,
            last_refresh_attempt: fetched_at,
        });

        selected
    }

    async fn find_cached_key(
        &self,
        kid: Option<&str>,
        header_alg: Algorithm,
        allow_cooldown_hit: bool,
    ) -> Result<Option<DecodingKey>, HandlerError> {
        let now = Instant::now();
        let guard = self.cache.read().await;
        let Some(c) = guard.as_ref() else {
            return Ok(None);
        };
        if now.duration_since(c.fetched_at) >= self.cache_ttl {
            return Ok(None);
        }
        match pick_decoding_key(&c.jwks, kid, header_alg) {
            Ok(key) => Ok(Some(key)),
            Err(err) => {
                if allow_cooldown_hit
                    && now.duration_since(c.last_refresh_attempt) < self.refresh_cooldown
                {
                    Err(err)
                } else {
                    Ok(None)
                }
            }
        }
    }

    async fn fetch_jwks(&self) -> Result<JwkSet, HandlerError> {
        let deadline = tokio::time::Instant::now() + JWKS_FETCH_TIMEOUT;
        let req_fut = self
            .http
            .get(&self.jwks_url)
            .header(http::header::ACCEPT, "application/json")
            .send();
        let res = tokio::time::timeout_at(deadline, req_fut)
            .await
            .map_err(|_| {
                HandlerError::new(
                    StatusCode::GATEWAY_TIMEOUT,
                    "jwks_unavailable",
                    "JWKS fetch timed out",
                )
            })?
            .map_err(|e| {
                let sanitized = e.without_url();
                eprintln!("jwks fetch error: {sanitized}");
                HandlerError::new(
                    StatusCode::BAD_GATEWAY,
                    "jwks_unavailable",
                    "failed to fetch JWKS signing keys",
                )
            })?;

        if !res.status().is_success() {
            return Err(HandlerError::new(
                StatusCode::BAD_GATEWAY,
                "jwks_unavailable",
                format!("JWKS endpoint returned HTTP {}", res.status().as_u16()),
            ));
        }

        let bytes = crate::net_guard::read_reqwest_bytes_limited(
            res,
            MAX_JWKS_BYTES,
            deadline,
            "jwks_unavailable",
        )
        .await?;

        serde_json::from_slice::<JwkSet>(&bytes).map_err(|_| {
            HandlerError::new(
                StatusCode::BAD_GATEWAY,
                "jwks_unavailable",
                "invalid JWKS JSON document",
            )
        })
    }
}

/// Caching asymmetric JWKS verifier with single-flight key rotation refresh.
pub struct OidcJwksVerifier {
    jwks: JwksKeyCache,
    issuer: Option<String>,
    audience: Vec<String>,
    custom_header: Option<HeaderName>,
    subject_claim: Option<String>,
    claim_prefix: String,
}

impl OidcJwksVerifier {
    pub fn from_config(
        cfg: OidcJwksConfig,
        http: reqwest::Client,
    ) -> Result<Self, ValidationError> {
        let jwks = JwksKeyCache::new(
            cfg.jwks_url,
            cfg.cache_ttl_secs,
            cfg.refresh_cooldown_secs,
            http,
        )?;
        let custom_header = parse_optional_header(cfg.header.as_deref())?;
        let claim_prefix = validate_claim_prefix(cfg.claim_prefix.as_deref())?;

        Ok(Self {
            jwks,
            issuer: cfg
                .issuer
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
            audience: cfg.audience,
            custom_header,
            subject_claim: cfg
                .subject_claim
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
            claim_prefix,
        })
    }

    fn extract_token<'a>(&self, headers: &'a HeaderMap) -> Option<(&'a str, Vec<HeaderName>)> {
        extract_jwt_from_headers(self.custom_header.as_ref(), headers)
    }
}

#[async_trait]
impl AuthVerifier for OidcJwksVerifier {
    fn kind(&self) -> &'static str {
        "oidc-jwks"
    }

    async fn verify(
        &self,
        headers: &HeaderMap,
        _peer_ip: Option<IpAddr>,
    ) -> Result<VerifiedAuthClaims, HandlerError> {
        let Some((token, headers_to_strip)) = self.extract_token(headers) else {
            return Err(jwt_rejected("missing caller JWT"));
        };

        let header = decode_header(token).map_err(|_| jwt_rejected("malformed JWT header"))?;
        if !is_allowed_asymmetric_alg(header.alg) {
            return Err(jwt_rejected("unsupported JWT signing algorithm"));
        }

        let key = self
            .jwks
            .resolve_key(header.kid.as_deref(), header.alg)
            .await?;

        let mut validation = Validation::new(header.alg);
        validation.validate_exp = true;
        validation.validate_nbf = true;
        validation.leeway = 60;
        if let Some(iss) = &self.issuer {
            validation.set_issuer(&[iss]);
        }
        if !self.audience.is_empty() {
            validation.set_audience(&self.audience);
        } else {
            validation.validate_aud = false;
        }

        let data = decode::<serde_json::Value>(token, &key, &validation)
            .map_err(|e| jwt_rejected(format!("invalid JWT: {e}")))?;

        let subject = match &self.subject_claim {
            Some(claim_name) => data
                .claims
                .get(claim_name)
                .and_then(|v| v.as_str())
                .map(str::to_owned),
            None => data
                .claims
                .get("sub")
                .or_else(|| data.claims.get("email"))
                .and_then(|v| v.as_str())
                .map(str::to_owned),
        };

        let mut claims = BTreeMap::new();
        flatten_json_attrs(&self.claim_prefix, &data.claims, &mut claims);

        Ok(VerifiedAuthClaims {
            subject,
            claims,
            headers_to_strip,
        })
    }
}

fn is_allowed_asymmetric_alg(alg: Algorithm) -> bool {
    matches!(
        alg,
        Algorithm::RS256
            | Algorithm::RS384
            | Algorithm::RS512
            | Algorithm::PS256
            | Algorithm::PS384
            | Algorithm::PS512
            | Algorithm::ES256
            | Algorithm::ES384
            | Algorithm::EdDSA
    )
}

fn pick_decoding_key(
    jwks: &JwkSet,
    kid: Option<&str>,
    header_alg: Algorithm,
) -> Result<DecodingKey, HandlerError> {
    let jwk = match kid {
        Some(k) => jwks
            .find(k)
            .ok_or_else(|| jwt_rejected("signing key not found in JWKS"))?,
        None if jwks.keys.len() == 1 => &jwks.keys[0],
        None => return Err(jwt_rejected("missing `kid` in JWT header")),
    };
    if let Some(use_kind) = &jwk.common.public_key_use
        && *use_kind != PublicKeyUse::Signature
    {
        return Err(jwt_rejected(
            "JWK is not permitted for signature verification",
        ));
    }
    if let Some(jwk_alg) = &jwk.common.key_algorithm
        && !key_alg_matches(*jwk_alg, header_alg)
    {
        return Err(jwt_rejected("JWT algorithm does not match JWK algorithm"));
    }
    DecodingKey::from_jwk(jwk).map_err(|_| jwt_rejected("unsupported JWK format"))
}

fn key_alg_matches(jwk_alg: KeyAlgorithm, jwt_alg: Algorithm) -> bool {
    matches!(
        (jwk_alg, jwt_alg),
        (KeyAlgorithm::RS256, Algorithm::RS256)
            | (KeyAlgorithm::RS384, Algorithm::RS384)
            | (KeyAlgorithm::RS512, Algorithm::RS512)
            | (KeyAlgorithm::PS256, Algorithm::PS256)
            | (KeyAlgorithm::PS384, Algorithm::PS384)
            | (KeyAlgorithm::PS512, Algorithm::PS512)
            | (KeyAlgorithm::ES256, Algorithm::ES256)
            | (KeyAlgorithm::ES384, Algorithm::ES384)
            | (KeyAlgorithm::EdDSA, Algorithm::EdDSA)
    )
}

pub(crate) fn jwt_rejected(msg: impl Into<String>) -> HandlerError {
    HandlerError::new(StatusCode::UNAUTHORIZED, "unauthorized", msg)
}

#[cfg(test)]
mod tests {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    use super::*;

    #[tokio::test]
    async fn rejects_hs256_algorithm_confusion_and_bad_url_schemes() {
        let bad = OidcJwksProvider.build(
            &serde_json::json!({ "jwks_url": "file:///etc/passwd" }),
            reqwest::Client::new(),
        );
        assert!(bad.is_err());

        let verifier = OidcJwksVerifier::from_config(
            OidcJwksConfig {
                jwks_url: "https://issuer.example.com/jwks.json".into(),
                ..Default::default()
            },
            reqwest::Client::new(),
        )
        .unwrap();

        let hs_hdr = URL_SAFE_NO_PAD.encode(br#"{"alg":"HS256","typ":"JWT"}"#);
        let payload = URL_SAFE_NO_PAD.encode(br#"{"sub":"attacker"}"#);
        let sig = URL_SAFE_NO_PAD.encode(b"sig");
        let forged = format!("{hs_hdr}.{payload}.{sig}");

        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::AUTHORIZATION,
            format!("Bearer {forged}").parse().unwrap(),
        );

        let err = verifier.verify(&headers, None).await.unwrap_err();
        assert_eq!(err.status, StatusCode::UNAUTHORIZED);
        assert!(err.message.contains("unsupported JWT signing algorithm"));
    }
}
