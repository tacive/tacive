//! Official `claude-self-hosted` inbound auth provider preset.
//!
//! Cryptographically verifies `CLAUDE_CODE_SESSION_ACCESS_TOKEN` JWTs issued to
//! Claude Code self-hosted environments against Anthropic's public JWKS:
//! - Requires the `sk-ant-cc-` prefix (rejecting `sk-ant-si-` Anthropic-hosted tokens
//!   and bare unprefixed JWTs)
//! - Enforces `ES256` signatures against `https://api.anthropic.com/v1/code/.well-known/jwks.json`
//! - Verifies `iss == "ccr"`, `aud` contains a configured `environment_id` (`ccpool_...`),
//!   and `ccr:role == "session_worker"`
//! - Optional `org_id` (`ccr:org_id`) and `require_user_creator` (`act.sub` starts with `user:`) checks
//! - Maps creator identity (`act.sub` -> `ccr:account_id` -> `sub`) to `caller.subject` and
//!   flattens all claims (`jwt.act.sub`, `jwt.act.email`, `jwt.ccr:session_id`, `jwt.ccr:pool_id`,
//!   `jwt.ccr:org_id`, ...) into Mini-IAM policies.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;

use async_trait::async_trait;
use http::{HeaderMap, HeaderName};
use jsonwebtoken::{Algorithm, Validation, decode, decode_header};
use serde::Deserialize;
use tacive_sdk::{
    AuthProviderManifest, AuthVerifier, FormField, HandlerError, ValidationError,
    VerifiedAuthClaims,
};

use super::AuthProviderFactory;
use super::oidc_jwks::{
    JwksKeyCache, deserialize_string_or_vec, extract_jwt_from_headers, jwt_rejected,
    parse_optional_header, validate_claim_prefix,
};
use crate::policy::flatten_json_attrs;

pub const DEFAULT_CLAUDE_SELF_HOSTED_JWKS_URL: &str =
    "https://api.anthropic.com/v1/code/.well-known/jwks.json";
pub const CLAUDE_SELF_HOSTED_TOKEN_PREFIX: &str = "sk-ant-cc-";
pub const CLAUDE_SELF_HOSTED_ISSUER: &str = "ccr";
pub const CLAUDE_SELF_HOSTED_REQUIRED_ROLE: &str = "session_worker";

pub struct ClaudeSelfHostedProvider;

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct ClaudeSelfHostedConfig {
    /// One or more allowed Claude Code self-hosted environment IDs (`ccpool_...`).
    #[serde(
        alias = "environment_ids",
        alias = "pool_id",
        alias = "pool_ids",
        deserialize_with = "deserialize_string_or_vec"
    )]
    pub environment_id: Vec<String>,
    /// Optional Anthropic organization ID (`ccr:org_id`) required on incoming session tokens.
    pub org_id: Option<String>,
    /// When `true`, reject service-identity / Claude Tag channel sessions (`act.sub` starting
    /// with `agent:`) and accept only user-initiated sessions (`act.sub` starting with `user:`).
    pub require_user_creator: bool,
    /// Optional JWKS endpoint override (defaults to Anthropic's official JWKS endpoint).
    pub jwks_url: Option<String>,
    /// Optional custom header carrying the token (defaults to `X-Tacive-Jwt` or `Authorization: Bearer`).
    pub header: Option<String>,
    /// Prefix for flattened Mini-IAM claims (defaults to `jwt`).
    pub claim_prefix: Option<String>,
    pub cache_ttl_secs: Option<u64>,
    pub refresh_cooldown_secs: Option<u64>,
}

impl AuthProviderFactory for ClaudeSelfHostedProvider {
    fn manifest(&self) -> AuthProviderManifest {
        AuthProviderManifest {
            slug: "claude-self-hosted".to_owned(),
            name: "Claude Code Self-Hosted".to_owned(),
            summary: "Verify `CLAUDE_CODE_SESSION_ACCESS_TOKEN` ES256 JWTs from Claude Code self-hosted runners and map session/creator claims into Mini-IAM.".to_owned(),
            fields: vec![
                FormField {
                    name: "environment_id".into(),
                    label: "Environment ID (`ccpool_...`)".into(),
                    kind: "text".into(),
                    required: true,
                    default: None,
                    placeholder: Some("ccpool_01abc123def456".into()),
                    hint: Some("Copied from claude.ai Organization settings -> Cloud environments. Rejects tokens from any other environment.".into()),
                    options: Vec::new(),
                },
                FormField {
                    name: "org_id".into(),
                    label: "Anthropic organization ID (`ccr:org_id`)".into(),
                    kind: "text".into(),
                    required: false,
                    default: None,
                    placeholder: Some("org_01abc123".into()),
                    hint: Some("Optional defense-in-depth check against the token's `ccr:org_id` claim.".into()),
                    options: Vec::new(),
                },
                FormField {
                    name: "require_user_creator".into(),
                    label: "Require human user creator".into(),
                    kind: "boolean".into(),
                    required: false,
                    default: Some("false".into()),
                    placeholder: None,
                    hint: Some("When enabled, requires `act.sub` to start with `user:` and rejects `agent:` service-identity sessions.".into()),
                    options: Vec::new(),
                },
                FormField {
                    name: "header".into(),
                    label: "Custom token header".into(),
                    kind: "text".into(),
                    required: false,
                    default: None,
                    placeholder: Some("x-claude-session-token".into()),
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
        let cfg: ClaudeSelfHostedConfig = serde_json::from_value(settings.clone())?;
        Ok(Arc::new(ClaudeSelfHostedVerifier::from_config(
            cfg,
            http_client,
        )?))
    }
}

/// Cryptographic verifier for Claude Code self-hosted runner session tokens (`sk-ant-cc-...`).
pub struct ClaudeSelfHostedVerifier {
    jwks: JwksKeyCache,
    environment_ids: Vec<String>,
    org_id: Option<String>,
    require_user_creator: bool,
    custom_header: Option<HeaderName>,
    claim_prefix: String,
}

impl ClaudeSelfHostedVerifier {
    pub fn from_config(
        cfg: ClaudeSelfHostedConfig,
        http: reqwest::Client,
    ) -> Result<Self, ValidationError> {
        if cfg.environment_id.is_empty() {
            return Err(ValidationError::new(
                "claude-self-hosted requires at least one `environment_id` (e.g. `ccpool_...`)",
            ));
        }
        let mut environment_ids = Vec::with_capacity(cfg.environment_id.len());
        for raw_id in cfg.environment_id {
            let env_id = raw_id.trim();
            if env_id.eq_ignore_ascii_case("anthropic-api") {
                return Err(ValidationError::new(
                    "`environment_id` must be a Claude self-hosted environment ID (`ccpool_...`), not `anthropic-api`",
                ));
            }
            if !is_valid_environment_id(env_id) {
                return Err(ValidationError::new(format!(
                    "invalid Claude self-hosted `environment_id` `{env_id}`: expected `ccpool_...`"
                )));
            }
            if !environment_ids.iter().any(|existing| existing == env_id) {
                environment_ids.push(env_id.to_owned());
            }
        }

        let jwks_url = cfg
            .jwks_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_CLAUDE_SELF_HOSTED_JWKS_URL)
            .to_owned();
        let jwks = JwksKeyCache::new(
            jwks_url,
            cfg.cache_ttl_secs,
            cfg.refresh_cooldown_secs,
            http,
        )?;
        let custom_header = parse_optional_header(cfg.header.as_deref())?;
        let claim_prefix = validate_claim_prefix(cfg.claim_prefix.as_deref())?;
        let org_id = cfg
            .org_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        Ok(Self {
            jwks,
            environment_ids,
            org_id,
            require_user_creator: cfg.require_user_creator,
            custom_header,
            claim_prefix,
        })
    }

    fn extract_prefixed_token<'a>(
        &self,
        headers: &'a HeaderMap,
    ) -> Result<(&'a str, Vec<HeaderName>), HandlerError> {
        let Some((raw_val, headers_to_strip)) =
            extract_jwt_from_headers(self.custom_header.as_ref(), headers)
        else {
            return Err(jwt_rejected("missing Claude self-hosted session token"));
        };

        // Allow optional `Bearer ` prefix when callers pass the token in a custom header.
        let normalized = if self.custom_header.is_some() {
            raw_val
                .strip_prefix("Bearer ")
                .or_else(|| raw_val.strip_prefix("bearer "))
                .map(str::trim)
                .unwrap_or(raw_val)
        } else {
            raw_val
        };

        let Some(compact_jwt) = normalized.strip_prefix(CLAUDE_SELF_HOSTED_TOKEN_PREFIX) else {
            return Err(jwt_rejected(
                "not a Claude self-hosted session token (expected `sk-ant-cc-` prefix)",
            ));
        };
        if compact_jwt.is_empty() {
            return Err(jwt_rejected("empty Claude self-hosted session token"));
        }
        Ok((compact_jwt, headers_to_strip))
    }
}

#[async_trait]
impl AuthVerifier for ClaudeSelfHostedVerifier {
    fn kind(&self) -> &'static str {
        "claude-self-hosted"
    }

    async fn verify(
        &self,
        headers: &HeaderMap,
        _peer_ip: Option<IpAddr>,
    ) -> Result<VerifiedAuthClaims, HandlerError> {
        let (compact_jwt, headers_to_strip) = self.extract_prefixed_token(headers)?;

        let header =
            decode_header(compact_jwt).map_err(|_| jwt_rejected("malformed JWT header"))?;
        if header.alg != Algorithm::ES256 {
            return Err(jwt_rejected(
                "Claude self-hosted session tokens must be signed with ES256",
            ));
        }

        let key = self
            .jwks
            .resolve_key(header.kid.as_deref(), Algorithm::ES256)
            .await?;

        let mut validation = Validation::new(Algorithm::ES256);
        validation.validate_exp = true;
        validation.validate_nbf = true;
        validation.leeway = 60;
        validation.set_issuer(&[CLAUDE_SELF_HOSTED_ISSUER]);
        validation.set_audience(&self.environment_ids);

        let data = decode::<serde_json::Value>(compact_jwt, &key, &validation)
            .map_err(|e| jwt_rejected(format!("invalid Claude session JWT: {e}")))?;

        let role = data
            .claims
            .get("ccr:role")
            .and_then(serde_json::Value::as_str);
        if role != Some(CLAUDE_SELF_HOSTED_REQUIRED_ROLE) {
            return Err(jwt_rejected(
                "Claude token is not a `session_worker` session token",
            ));
        }

        if let Some(pool_claim) = data.claims.get("ccr:pool_id") {
            let Some(pool_id) = pool_claim.as_str() else {
                return Err(jwt_rejected("malformed `ccr:pool_id` claim"));
            };
            if !self.environment_ids.iter().any(|id| id == pool_id) {
                return Err(jwt_rejected(
                    "Claude token `ccr:pool_id` does not match configured environment",
                ));
            }
        }

        if let Some(expected_org) = &self.org_id {
            let token_org = data
                .claims
                .get("ccr:org_id")
                .and_then(serde_json::Value::as_str);
            if token_org != Some(expected_org.as_str()) {
                return Err(jwt_rejected(
                    "Claude token `ccr:org_id` does not match configured organization",
                ));
            }
        }

        let act_sub = data
            .claims
            .get("act")
            .and_then(|act| act.get("sub"))
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());

        if self.require_user_creator && !act_sub.is_some_and(|sub| sub.starts_with("user:")) {
            return Err(jwt_rejected(
                "Claude session must be created by a user identity (`act.sub` with `user:` prefix)",
            ));
        }

        let subject = act_sub
            .map(str::to_owned)
            .or_else(|| {
                data.claims
                    .get("ccr:account_id")
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|id| {
                        if id.contains(':') {
                            id.to_owned()
                        } else {
                            format!("user:{id}")
                        }
                    })
            })
            .or_else(|| {
                data.claims
                    .get("sub")
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
            });

        let mut claims = BTreeMap::new();
        flatten_json_attrs(&self.claim_prefix, &data.claims, &mut claims);

        Ok(VerifiedAuthClaims {
            subject,
            claims,
            headers_to_strip,
        })
    }
}

fn is_valid_environment_id(env_id: &str) -> bool {
    let Some(suffix) = env_id.strip_prefix("ccpool_") else {
        return false;
    };
    !suffix.is_empty()
        && suffix.len() <= 128
        && suffix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

#[cfg(test)]
mod tests {
    use std::time::{SystemTime, UNIX_EPOCH};

    use axum::routing::get;
    use axum::{Json, Router};
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use http::StatusCode;
    use ring::rand::SystemRandom;
    use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _};

    use super::*;

    struct TestEs256Signer {
        kid: String,
        key_pair: EcdsaKeyPair,
        jwk: serde_json::Value,
    }

    impl TestEs256Signer {
        fn generate(kid: &str) -> Self {
            let rng = SystemRandom::new();
            let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
                .expect("generate P-256 key");
            let key_pair =
                EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
                    .expect("load P-256 key");
            let pub_bytes = key_pair.public_key().as_ref();
            assert_eq!(pub_bytes.len(), 65);
            assert_eq!(pub_bytes[0], 0x04);
            let x = URL_SAFE_NO_PAD.encode(&pub_bytes[1..33]);
            let y = URL_SAFE_NO_PAD.encode(&pub_bytes[33..65]);
            let jwk = serde_json::json!({
                "kty": "EC",
                "crv": "P-256",
                "kid": kid,
                "use": "sig",
                "alg": "ES256",
                "x": x,
                "y": y,
            });
            Self {
                kid: kid.to_owned(),
                key_pair,
                jwk,
            }
        }

        fn sign_compact(&self, claims: &serde_json::Value) -> String {
            let header = serde_json::json!({
                "alg": "ES256",
                "typ": "JWT",
                "kid": self.kid,
            });
            let hdr_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
            let pay_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap());
            let signing_input = format!("{hdr_b64}.{pay_b64}");
            let rng = SystemRandom::new();
            let sig = self
                .key_pair
                .sign(&rng, signing_input.as_bytes())
                .expect("sign ES256");
            let sig_b64 = URL_SAFE_NO_PAD.encode(sig.as_ref());
            format!("{signing_input}.{sig_b64}")
        }

        fn sign_prefixed(&self, claims: &serde_json::Value) -> String {
            format!(
                "{CLAUDE_SELF_HOSTED_TOKEN_PREFIX}{}",
                self.sign_compact(claims)
            )
        }
    }

    async fn spawn_jwks_server(jwks: serde_json::Value) -> String {
        let app = Router::new().route(
            "/v1/code/.well-known/jwks.json",
            get(move || {
                let body = jwks.clone();
                async move { Json(body) }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        format!("http://{addr}/v1/code/.well-known/jwks.json")
    }

    fn now_epoch() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    fn sample_claims(pool_id: &str, org_id: &str, act_sub: &str) -> serde_json::Value {
        let now = now_epoch();
        serde_json::json!({
            "iss": "ccr",
            "sub": "ccr:session:cse_01testsession",
            "aud": ["anthropic-api", pool_id],
            "iat": now.saturating_sub(10),
            "exp": now + 3600,
            "jti": "jti_01test",
            "ccr:role": "session_worker",
            "ccr:session_id": "cse_01testsession",
            "ccr:pool_id": pool_id,
            "ccr:org_id": org_id,
            "ccr:account_id": "user_01dev",
            "act": {
                "sub": act_sub,
                "email": "dev@acme.test",
                "act": {
                    "sub": "ccr:runner:runner_01",
                    "act": {
                        "sub": format!("ccr:pool:{pool_id}")
                    }
                }
            }
        })
    }

    #[test]
    fn validates_config_rejects_anthropic_api_and_bad_pool_ids() {
        let err = ClaudeSelfHostedProvider
            .build(
                &serde_json::json!({ "environment_id": "anthropic-api" }),
                reqwest::Client::new(),
            )
            .err()
            .expect("rejects anthropic-api");
        assert!(err.to_string().contains("anthropic-api"));

        assert!(
            ClaudeSelfHostedProvider
                .build(
                    &serde_json::json!({ "environment_id": "not_a_pool" }),
                    reqwest::Client::new(),
                )
                .is_err()
        );
        assert!(
            ClaudeSelfHostedProvider
                .build(&serde_json::json!({}), reqwest::Client::new())
                .is_err()
        );
        assert!(
            ClaudeSelfHostedProvider
                .build(
                    &serde_json::json!({ "environment_id": ["ccpool_prod1", "ccpool_stage2"] }),
                    reqwest::Client::new(),
                )
                .is_ok()
        );
    }

    #[tokio::test]
    async fn verifies_valid_es256_session_token_and_enforces_all_security_checks() {
        let signer = TestEs256Signer::generate("kid-claude-1");
        let jwks_url = spawn_jwks_server(serde_json::json!({ "keys": [signer.jwk] })).await;

        let verifier = ClaudeSelfHostedVerifier::from_config(
            ClaudeSelfHostedConfig {
                environment_id: vec!["ccpool_prod123".to_owned()],
                org_id: Some("org_acme".to_owned()),
                require_user_creator: true,
                jwks_url: Some(jwks_url.clone()),
                ..Default::default()
            },
            reqwest::Client::new(),
        )
        .unwrap();

        // 1. Happy path
        let valid_tok = signer.sign_prefixed(&sample_claims(
            "ccpool_prod123",
            "org_acme",
            "user:user_01dev",
        ));
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::AUTHORIZATION,
            format!("Bearer {valid_tok}").parse().unwrap(),
        );
        let verified = verifier.verify(&headers, None).await.unwrap();
        assert_eq!(verified.subject.as_deref(), Some("user:user_01dev"));
        assert_eq!(
            verified.claims.get("jwt.ccr:session_id"),
            Some(&serde_json::json!("cse_01testsession"))
        );
        assert_eq!(
            verified.claims.get("jwt.ccr:pool_id"),
            Some(&serde_json::json!("ccpool_prod123"))
        );
        assert_eq!(
            verified.claims.get("jwt.act.email"),
            Some(&serde_json::json!("dev@acme.test"))
        );
        assert_eq!(verified.headers_to_strip, vec![http::header::AUTHORIZATION]);

        // 2. Rejects Anthropic-hosted `sk-ant-si-` prefix and bare unprefixed JWT
        let compact = signer.sign_compact(&sample_claims(
            "ccpool_prod123",
            "org_acme",
            "user:user_01dev",
        ));
        for bad_tok in [format!("sk-ant-si-{compact}"), compact.clone()] {
            let mut h = HeaderMap::new();
            h.insert(
                http::header::AUTHORIZATION,
                format!("Bearer {bad_tok}").parse().unwrap(),
            );
            let err = verifier.verify(&h, None).await.unwrap_err();
            assert_eq!(err.status, StatusCode::UNAUTHORIZED);
            assert!(err.message.contains("sk-ant-cc-"));
        }

        // 3. Rejects non-session_worker role (e.g. runner token signed by same JWKS)
        let mut runner_claims = sample_claims("ccpool_prod123", "org_acme", "user:user_01dev");
        runner_claims["ccr:role"] = serde_json::json!("runner");
        let mut h = HeaderMap::new();
        h.insert(
            http::header::AUTHORIZATION,
            format!("Bearer {}", signer.sign_prefixed(&runner_claims))
                .parse()
                .unwrap(),
        );
        let err = verifier.verify(&h, None).await.unwrap_err();
        assert_eq!(err.status, StatusCode::UNAUTHORIZED);
        assert!(err.message.contains("session_worker"));

        // 4. Rejects wrong environment audience (even if `anthropic-api` is in aud)
        let other_pool_claims = sample_claims("ccpool_other999", "org_acme", "user:user_01dev");
        let mut h = HeaderMap::new();
        h.insert(
            http::header::AUTHORIZATION,
            format!("Bearer {}", signer.sign_prefixed(&other_pool_claims))
                .parse()
                .unwrap(),
        );
        assert_eq!(
            verifier.verify(&h, None).await.unwrap_err().status,
            StatusCode::UNAUTHORIZED
        );

        // 5. Rejects wrong org_id
        let wrong_org = sample_claims("ccpool_prod123", "org_evil", "user:user_01dev");
        let mut h = HeaderMap::new();
        h.insert(
            http::header::AUTHORIZATION,
            format!("Bearer {}", signer.sign_prefixed(&wrong_org))
                .parse()
                .unwrap(),
        );
        assert_eq!(
            verifier.verify(&h, None).await.unwrap_err().status,
            StatusCode::UNAUTHORIZED
        );

        // 6. Rejects `agent:` service-identity session when `require_user_creator = true`
        let agent_claims = sample_claims("ccpool_prod123", "org_acme", "agent:claude_tag_01");
        let mut h = HeaderMap::new();
        h.insert(
            http::header::AUTHORIZATION,
            format!("Bearer {}", signer.sign_prefixed(&agent_claims))
                .parse()
                .unwrap(),
        );
        let err = verifier.verify(&h, None).await.unwrap_err();
        assert_eq!(err.status, StatusCode::UNAUTHORIZED);
        assert!(err.message.contains("user:"));

        // 7. Accepts `agent:` session when `require_user_creator = false`
        let allow_agent_verifier = ClaudeSelfHostedVerifier::from_config(
            ClaudeSelfHostedConfig {
                environment_id: vec!["ccpool_prod123".to_owned()],
                jwks_url: Some(jwks_url),
                require_user_creator: false,
                ..Default::default()
            },
            reqwest::Client::new(),
        )
        .unwrap();
        let agent_verified = allow_agent_verifier.verify(&h, None).await.unwrap();
        assert_eq!(
            agent_verified.subject.as_deref(),
            Some("agent:claude_tag_01")
        );

        // 8. Rejects non-ES256 algorithms
        let hs_hdr = URL_SAFE_NO_PAD.encode(br#"{"alg":"HS256","typ":"JWT"}"#);
        let pay = URL_SAFE_NO_PAD.encode(br#"{"iss":"ccr"}"#);
        let sig = URL_SAFE_NO_PAD.encode(b"sig");
        let mut h = HeaderMap::new();
        h.insert(
            http::header::AUTHORIZATION,
            format!("Bearer {CLAUDE_SELF_HOSTED_TOKEN_PREFIX}{hs_hdr}.{pay}.{sig}")
                .parse()
                .unwrap(),
        );
        let err = verifier.verify(&h, None).await.unwrap_err();
        assert_eq!(err.status, StatusCode::UNAUTHORIZED);
        assert!(err.message.contains("ES256"));
    }
}
