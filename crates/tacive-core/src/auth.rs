//! Platform caller authorization: IP allow/block rules, static API keys,
//! Ed25519 signed access tokens (`tc_at_` / legacy `sv_at_`), and read-only method enforcement.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use http::{HeaderMap, HeaderName, Method, StatusCode};
use serde::{Deserialize, Serialize};
use tacive_sdk::{AuthProviderMode, AuthVerifier, CallerIdentity, HandlerError};

pub const ACCESS_TOKEN_PREFIX: &str = "tc_at_";
pub const LEGACY_ACCESS_TOKEN_PREFIX: &str = "sv_at_";
pub const TOKEN_CLOCK_SKEW_SEC: u64 = 60;

#[derive(Debug, Clone, Default)]
pub struct IpPolicy {
    pub allow: Option<Vec<(IpAddr, u8)>>,
    pub block: Vec<(IpAddr, u8)>,
}

impl IpPolicy {
    pub fn parse(allowed: &[String], blocked: &[String]) -> anyhow::Result<Self> {
        let allow = if allowed.is_empty() {
            None
        } else {
            Some(parse_cidrs(allowed)?)
        };
        let block = parse_cidrs(blocked)?;
        Ok(Self { allow, block })
    }

    pub fn check(&self, ip: Option<IpAddr>) -> Result<(), HandlerError> {
        if self.block.is_empty() && self.allow.is_none() {
            return Ok(());
        }
        let Some(ip) = ip else {
            return Err(HandlerError::new(
                StatusCode::FORBIDDEN,
                "forbidden",
                "client IP address unavailable",
            ));
        };
        if self
            .block
            .iter()
            .any(|&(net, bits)| ip_in_cidr(ip, net, bits))
        {
            return Err(HandlerError::new(
                StatusCode::FORBIDDEN,
                "forbidden",
                "client IP address is blocked",
            ));
        }
        if let Some(allow) = &self.allow
            && !allow.iter().any(|&(net, bits)| ip_in_cidr(ip, net, bits))
        {
            return Err(HandlerError::new(
                StatusCode::FORBIDDEN,
                "forbidden",
                "client IP address is not allowed",
            ));
        }
        Ok(())
    }
}

pub(crate) fn parse_single_cidr(cidr: &str) -> anyhow::Result<(IpAddr, u8)> {
    let (ip_str, bits_str) = cidr.split_once('/').unwrap_or((cidr, ""));
    let ip: IpAddr = ip_str
        .trim()
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid CIDR `{cidr}`"))?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    let bits = if bits_str.is_empty() {
        max
    } else {
        bits_str.trim().parse::<u8>()?
    };
    anyhow::ensure!(bits <= max, "invalid prefix length in `{cidr}`");
    Ok((ip, bits))
}

fn parse_cidrs(list: &[String]) -> anyhow::Result<Vec<(IpAddr, u8)>> {
    list.iter().map(|s| parse_single_cidr(s)).collect()
}

pub(crate) fn ip_in_cidr(ip: IpAddr, net: IpAddr, bits: u8) -> bool {
    let ip = match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    };
    match (net, ip) {
        (IpAddr::V4(n), IpAddr::V4(a)) => {
            prefix_eq(u32::from(n) as u128, u32::from(a) as u128, bits, 32)
        }
        (IpAddr::V6(n), IpAddr::V6(a)) => prefix_eq(u128::from(n), u128::from(a), bits, 128),
        _ => false,
    }
}

fn prefix_eq(net: u128, addr: u128, bits: u8, width: u32) -> bool {
    if bits == 0 {
        return true;
    }
    let shift = width - u32::from(bits);
    (net >> shift) == (addr >> shift)
}

/// Ed25519 verifying key for `tc_at_` / `sv_at_` access tokens.
#[derive(Debug, Clone)]
pub struct AccessTokenKey {
    pub kid: String,
    pub verifying_key: VerifyingKey,
}

impl AccessTokenKey {
    pub fn from_base64url(kid: impl Into<String>, public_key_b64: &str) -> anyhow::Result<Self> {
        let bytes = URL_SAFE_NO_PAD.decode(public_key_b64.trim())?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| anyhow::anyhow!("Ed25519 public key must be 32 bytes"))?;
        let verifying_key = VerifyingKey::from_bytes(&arr)?;
        Ok(Self {
            kid: kid.into(),
            verifying_key,
        })
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct JwtHeader {
    alg: String,
    kid: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AccessTokenClaims {
    pub jti: String,
    pub src: String,
    #[serde(default)]
    pub sub: Option<String>,
    #[serde(default)]
    pub key_id: Option<String>,
    #[serde(default)]
    pub key_label: Option<String>,
    #[serde(default)]
    pub ro: bool,
    #[serde(default)]
    pub pri: Vec<String>,
    #[serde(default)]
    pub via: Vec<String>,
    #[serde(default)]
    pub allow: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ses: Option<String>,
    pub iat: u64,
    pub exp: u64,
}

/// Mint a signed Ed25519 `tc_at_` (or custom-prefix) access token.
pub fn mint_access_token(
    prefix: &str,
    kid: &str,
    signing_key: &SigningKey,
    claims: &AccessTokenClaims,
) -> anyhow::Result<String> {
    let header = JwtHeader {
        alg: "EdDSA".to_owned(),
        kid: kid.to_owned(),
    };
    let h_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header)?);
    let c_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims)?);
    let signing_input = format!("{h_b64}.{c_b64}");
    let sig: Signature = signing_key.sign(signing_input.as_bytes());
    let s_b64 = URL_SAFE_NO_PAD.encode(sig.to_bytes());
    Ok(format!("{prefix}{signing_input}.{s_b64}"))
}

pub fn is_access_token(raw: &str) -> bool {
    raw.starts_with(ACCESS_TOKEN_PREFIX) || raw.starts_with(LEGACY_ACCESS_TOKEN_PREFIX)
}

/// Inspect the unverified `src` claim in a `tc_at_` / `sv_at_` token to locate
/// the candidate source before cryptographic verification with that source's keys.
pub fn peek_access_token_source(raw: &str) -> Option<String> {
    let jwt = raw
        .strip_prefix(ACCESS_TOKEN_PREFIX)
        .or_else(|| raw.strip_prefix(LEGACY_ACCESS_TOKEN_PREFIX))?;
    let mut parts = jwt.split('.');
    let (_h, c_b64, _s, None) = (parts.next()?, parts.next()?, parts.next()?, parts.next()) else {
        return None;
    };
    let claims_bytes = URL_SAFE_NO_PAD.decode(c_b64).ok()?;
    let val: serde_json::Value = serde_json::from_slice(&claims_bytes).ok()?;
    val.get("src")?.as_str().map(str::to_owned)
}

pub fn verify_access_token(
    raw: &str,
    keys: &[AccessTokenKey],
    expected_source_id: &str,
    now_sec: u64,
) -> Result<CallerIdentity, HandlerError> {
    let jwt = raw
        .strip_prefix(ACCESS_TOKEN_PREFIX)
        .or_else(|| raw.strip_prefix(LEGACY_ACCESS_TOKEN_PREFIX))
        .ok_or_else(|| unauthorized("invalid access token prefix"))?;

    let mut parts = jwt.split('.');
    let (Some(h_b64), Some(c_b64), Some(s_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(unauthorized("malformed access token"));
    };

    let header_bytes = URL_SAFE_NO_PAD
        .decode(h_b64)
        .map_err(|_| unauthorized("invalid access token header"))?;
    let header: JwtHeader = serde_json::from_slice(&header_bytes)
        .map_err(|_| unauthorized("invalid access token header"))?;
    if header.alg != "EdDSA" {
        return Err(unauthorized("unsupported token algorithm"));
    }

    let key = keys
        .iter()
        .find(|k| k.kid == header.kid)
        .ok_or_else(|| unauthorized("unknown token key"))?;

    let sig_bytes = URL_SAFE_NO_PAD
        .decode(s_b64)
        .map_err(|_| unauthorized("invalid token signature"))?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| unauthorized("invalid token signature"))?;
    let signature = Signature::from_bytes(&sig_arr);
    let signing_input = format!("{h_b64}.{c_b64}");
    key.verifying_key
        .verify(signing_input.as_bytes(), &signature)
        .map_err(|_| unauthorized("invalid access token signature"))?;

    let claims_bytes = URL_SAFE_NO_PAD
        .decode(c_b64)
        .map_err(|_| unauthorized("invalid token claims"))?;
    let claims: AccessTokenClaims =
        serde_json::from_slice(&claims_bytes).map_err(|_| unauthorized("invalid token claims"))?;

    if claims.jti.trim().is_empty() {
        return Err(unauthorized("access token missing jti"));
    }
    if claims.src != expected_source_id {
        return Err(unauthorized("access token is not valid for this source"));
    }
    if claims.exp < claims.iat {
        return Err(unauthorized("access token exp precedes iat"));
    }
    if claims.exp.saturating_add(TOKEN_CLOCK_SKEW_SEC) < now_sec {
        return Err(unauthorized("access token expired"));
    }
    if claims.iat > now_sec.saturating_add(TOKEN_CLOCK_SKEW_SEC) {
        return Err(unauthorized("access token issued in the future"));
    }

    let mut claims_map = BTreeMap::new();
    if let Some(ses) = claims
        .ses
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        claims_map.insert("ses".to_owned(), serde_json::Value::String(ses.to_owned()));
    }

    Ok(CallerIdentity {
        subject: claims.sub,
        key_id: claims.key_id,
        key_label: claims.key_label,
        token_id: Some(claims.jti),
        read_only: claims.ro,
        peer_ip: None,
        principals: claims.pri,
        via: claims.via,
        token_allow: claims.allow,
        claims: claims_map,
    })
}

/// Per-source caller authentication settings.
#[derive(Clone, Default)]
pub struct AuthConfig {
    pub allow_anonymous: bool,
    pub api_keys: Vec<Vec<u8>>,
    pub token_keys: Vec<AccessTokenKey>,
    pub ip_policy: IpPolicy,
    pub verifiers: Vec<(AuthProviderMode, Arc<dyn AuthVerifier>)>,
}

/// Result of caller authorization in Layer 1.
#[derive(Debug, Clone)]
pub struct AuthOutcome {
    pub caller: CallerIdentity,
    /// True when the caller authenticated using the HTTP `Authorization` header,
    /// meaning Layer 1 must strip it before forwarding upstream.
    pub strip_authorization: bool,
    /// Additional plugin-identified auth headers to strip before forwarding upstream.
    pub headers_to_strip: Vec<HeaderName>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CredentialSource {
    TaciveHeader,
    TaciveScheme,
    BearerHeader,
}

pub async fn authorize_request(
    method: &Method,
    headers: &HeaderMap,
    source_id: &str,
    config: &AuthConfig,
    peer_ip: Option<IpAddr>,
    enforces_method_scopes: bool,
    now_sec: u64,
) -> Result<AuthOutcome, HandlerError> {
    config.ip_policy.check(peer_ip)?;

    let mut headers_to_strip = Vec::new();
    let mut required_claims = BTreeMap::new();
    let mut required_subject: Option<String> = None;

    for (mode, verifier) in &config.verifiers {
        if *mode == AuthProviderMode::Required {
            let verified = verifier.verify(headers, peer_ip).await?;
            if required_subject.is_none() {
                required_subject = verified.subject;
            }
            required_claims.extend(verified.claims);
            headers_to_strip.extend(verified.headers_to_strip);
        }
    }

    let has_alternative = config
        .verifiers
        .iter()
        .any(|(m, _)| *m == AuthProviderMode::Alternative);

    if headers.contains_key("x-tacive-key")
        && headers
            .get("x-tacive-key")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .is_none_or(str::is_empty)
    {
        return Err(unauthorized("invalid access key"));
    }

    let extracted = extract_caller_credential(headers);
    let allow_bearer_passthrough = config.allow_anonymous
        && config.api_keys.is_empty()
        && config.token_keys.is_empty()
        && !has_alternative;
    let mut matched_native: Option<(CallerIdentity, bool)> = None;

    match extracted {
        None => {}
        Some((src, raw)) if is_access_token(raw) => {
            let id = verify_access_token(raw, &config.token_keys, source_id, now_sec)?;
            matched_native = Some((
                id,
                matches!(
                    src,
                    CredentialSource::TaciveScheme | CredentialSource::BearerHeader
                ),
            ));
        }
        Some((src, raw)) => match match_api_key(raw.as_bytes(), &config.api_keys) {
            Some(idx) => {
                matched_native = Some((
                    CallerIdentity {
                        subject: Some(format!("api-key#{idx}")),
                        key_label: Some(format!("api-key#{idx}")),
                        ..Default::default()
                    },
                    matches!(
                        src,
                        CredentialSource::TaciveScheme | CredentialSource::BearerHeader
                    ),
                ));
            }
            None => match src {
                CredentialSource::TaciveHeader | CredentialSource::TaciveScheme => {
                    return Err(unauthorized("invalid access key"));
                }
                CredentialSource::BearerHeader => {
                    if !has_alternative && !allow_bearer_passthrough {
                        return Err(unauthorized("invalid access key"));
                    }
                }
            },
        },
    }

    let (mut caller, strip_authorization) = match matched_native {
        Some(hit) => hit,
        None => {
            let mut verified_alt = None;
            let mut last_alt_err = None;
            for (mode, verifier) in &config.verifiers {
                if *mode == AuthProviderMode::Alternative {
                    match verifier.verify(headers, peer_ip).await {
                        Ok(v) => {
                            verified_alt = Some(v);
                            break;
                        }
                        Err(e) => last_alt_err = Some(e),
                    }
                }
            }

            if let Some(alt) = verified_alt {
                headers_to_strip.extend(alt.headers_to_strip);
                (
                    CallerIdentity {
                        subject: alt.subject,
                        claims: alt.claims,
                        ..Default::default()
                    },
                    true,
                )
            } else if let Some((src, _)) = extracted {
                if allow_bearer_passthrough && src == CredentialSource::BearerHeader {
                    (CallerIdentity::default(), false)
                } else {
                    return Err(last_alt_err.unwrap_or_else(|| unauthorized("invalid access key")));
                }
            } else if config.allow_anonymous {
                (CallerIdentity::default(), true)
            } else {
                return Err(last_alt_err.unwrap_or_else(|| unauthorized("missing access key")));
            }
        }
    };

    if caller.subject.is_none() {
        caller.subject = required_subject;
    }
    for (k, v) in required_claims {
        caller.claims.insert(k, v);
    }

    if enforces_method_scopes
        && caller.read_only
        && !matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS)
    {
        return Err(HandlerError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "read-only key cannot perform write method",
        ));
    }

    Ok(AuthOutcome {
        caller,
        strip_authorization,
        headers_to_strip,
    })
}

fn extract_caller_credential(headers: &HeaderMap) -> Option<(CredentialSource, &str)> {
    if let Some(val) = headers.get("x-tacive-key").and_then(|v| v.to_str().ok()) {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            return Some((CredentialSource::TaciveHeader, trimmed));
        }
    }
    if let Some(auth) = headers
        .get(http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        if let Some(token) = auth
            .strip_prefix("Tacive ")
            .or_else(|| auth.strip_prefix("tacive "))
        {
            let trimmed = token.trim();
            if !trimmed.is_empty() {
                return Some((CredentialSource::TaciveScheme, trimmed));
            }
        }
        if let Some(token) = auth
            .strip_prefix("Bearer ")
            .or_else(|| auth.strip_prefix("bearer "))
        {
            let trimmed = token.trim();
            if !trimmed.is_empty() {
                return Some((CredentialSource::BearerHeader, trimmed));
            }
        }
    }
    None
}

fn match_api_key(presented: &[u8], keys: &[Vec<u8>]) -> Option<usize> {
    let mut matched = None;
    for (i, key) in keys.iter().enumerate() {
        if constant_time_eq(presented, key) {
            matched = Some(i);
        }
    }
    matched
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &[0u8; 32]);
    let tag_b = ring::hmac::sign(&key, b);
    ring::hmac::verify(&key, a, tag_b.as_ref()).is_ok()
}

fn unauthorized(msg: impl Into<String>) -> HandlerError {
    HandlerError::new(StatusCode::UNAUTHORIZED, "unauthorized", msg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mint_and_verify_tc_at_and_legacy_sv_at() {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let pk_b64 = URL_SAFE_NO_PAD.encode(sk.verifying_key().to_bytes());
        let keys = vec![AccessTokenKey::from_base64url("k1", &pk_b64).unwrap()];
        let claims = AccessTokenClaims {
            jti: "jti_123".into(),
            src: "spapi-eu".into(),
            sub: Some("user:42".into()),
            key_id: Some("99".into()),
            key_label: Some("agent".into()),
            ro: true,
            iat: 1_000,
            exp: 2_000,
            ..Default::default()
        };

        for prefix in [ACCESS_TOKEN_PREFIX, LEGACY_ACCESS_TOKEN_PREFIX] {
            let token = mint_access_token(prefix, "k1", &sk, &claims).unwrap();
            let id = verify_access_token(&token, &keys, "spapi-eu", 1_500).unwrap();
            assert_eq!(id.token_id.as_deref(), Some("jti_123"));
            assert_eq!(id.subject.as_deref(), Some("user:42"));
            assert!(id.read_only);
        }

        let token = mint_access_token(ACCESS_TOKEN_PREFIX, "k1", &sk, &claims).unwrap();
        let wrong_src = verify_access_token(&token, &keys, "other", 1_500);
        assert!(wrong_src.is_err());
        let expired = verify_access_token(&token, &keys, "spapi-eu", 5_000);
        assert!(expired.is_err());

        // M5: Empty `jti` and `exp < iat` are rejected.
        let mut empty_jti = claims.clone();
        empty_jti.jti = "   ".into();
        let empty_jti_tok = mint_access_token(ACCESS_TOKEN_PREFIX, "k1", &sk, &empty_jti).unwrap();
        assert!(verify_access_token(&empty_jti_tok, &keys, "spapi-eu", 1_500).is_err());

        let mut inverted_exp = claims;
        inverted_exp.iat = 2_000;
        inverted_exp.exp = 1_900;
        let inv_tok = mint_access_token(ACCESS_TOKEN_PREFIX, "k1", &sk, &inverted_exp).unwrap();
        assert!(verify_access_token(&inv_tok, &keys, "spapi-eu", 1_950).is_err());
    }

    #[tokio::test]
    async fn authorize_request_rejects_bad_explicit_keys_even_when_anonymous() {
        let mut cfg = AuthConfig {
            allow_anonymous: true,
            ..Default::default()
        };

        // Explicit `x-tacive-key` or `Authorization: Tacive ...` fails closed even on allow_anonymous.
        let mut hdrs = HeaderMap::new();
        hdrs.insert("x-tacive-key", "wrong".parse().unwrap());
        assert!(
            authorize_request(&Method::GET, &hdrs, "src", &cfg, None, false, 1_500)
                .await
                .is_err()
        );

        let mut hdrs2 = HeaderMap::new();
        hdrs2.insert("authorization", "Tacive wrong".parse().unwrap());
        assert!(
            authorize_request(&Method::GET, &hdrs2, "src", &cfg, None, false, 1_500)
                .await
                .is_err()
        );

        // Unkeyed allow_anonymous preserves unknown Bearer as passthrough (`strip_authorization = false`).
        let mut hdrs3 = HeaderMap::new();
        hdrs3.insert("authorization", "Bearer upstream_tok".parse().unwrap());
        let outcome = authorize_request(&Method::GET, &hdrs3, "src", &cfg, None, false, 1_500)
            .await
            .unwrap();
        assert!(!outcome.strip_authorization);

        // Once api_keys is configured, an invalid Bearer key fails closed instead of anonymous fallback.
        cfg.api_keys.push(b"real_key".to_vec());
        assert!(
            authorize_request(&Method::GET, &hdrs3, "src", &cfg, None, false, 1_500)
                .await
                .is_err()
        );
    }
}
