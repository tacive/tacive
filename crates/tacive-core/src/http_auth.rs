//! Reusable outbound HTTP authentication schemes (`HttpOutboundAuth` + [`HttpAuthHooks`])
//! shared across both plain `handler = "http"` sources and declarative `.toml` connectors.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use http::StatusCode;
use http::header::{HeaderName, HeaderValue};
use ring::digest::{SHA256, digest};
use ring::hmac::{HMAC_SHA256, Key, sign};
use serde::{Deserialize, Serialize};
use tacive_sdk::{HandlerError, HttpHooks, OutboundHttp, RequestCtx};

use crate::cloud_identity::{CloudIdentityRuntime, ensure_tls_for_cloud_identity};

/// Standard outbound HTTP authentication modes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HttpOutboundAuth {
    #[default]
    None,
    #[serde(alias = "bearer_static")]
    Bearer {
        #[serde(default)]
        header: Option<String>,
        #[serde(default)]
        prefix: Option<String>,
    },
    ApiKey {
        #[serde(default)]
        header: Option<String>,
        #[serde(default)]
        prefix: Option<String>,
        #[serde(default)]
        query_param: Option<String>,
    },
    Basic,
    #[serde(alias = "oauth2")]
    OAuth2 {
        #[serde(default)]
        header: Option<String>,
        #[serde(default)]
        prefix: Option<String>,
    },
    #[serde(rename = "aws_sigv4")]
    AwsSigV4 {
        region: String,
        service: String,
        #[serde(default)]
        unsigned_payload: bool,
        /// When `true`, sign requests using the host/pod's ambient AWS IAM identity
        /// (EKS Pod Identity, IRSA, ECS task role, EC2 IMDSv2) instead of static Vault keys.
        #[serde(default)]
        use_ambient_identity: bool,
    },
    /// Attach a Google Cloud OAuth 2.0 access token from the host/pod's Workload Identity
    /// or `GOOGLE_APPLICATION_CREDENTIALS` service account.
    #[serde(rename = "gcp_access_token")]
    GcpAccessToken {
        #[serde(default)]
        scopes: Vec<String>,
        #[serde(default)]
        header: Option<String>,
        #[serde(default)]
        prefix: Option<String>,
    },
    /// Attach a Google Cloud OIDC ID token (for Cloud Run, IAP, or audience-verified services).
    #[serde(rename = "gcp_id_token")]
    GcpIdToken {
        #[serde(default)]
        audience: Option<String>,
        #[serde(default)]
        header: Option<String>,
        #[serde(default)]
        prefix: Option<String>,
    },
}

impl HttpOutboundAuth {
    /// Returns `true` if this auth mode draws credentials from the host's ambient cloud IAM identity.
    pub const fn uses_ambient_cloud_identity(&self) -> bool {
        matches!(
            self,
            HttpOutboundAuth::AwsSigV4 {
                use_ambient_identity: true,
                ..
            } | HttpOutboundAuth::GcpAccessToken { .. }
                | HttpOutboundAuth::GcpIdToken { .. }
        )
    }

    /// Validate configured header names, placement options, and cloud auth parameters.
    pub fn validate(&self) -> Result<(), String> {
        match self {
            HttpOutboundAuth::None | HttpOutboundAuth::Basic => Ok(()),
            HttpOutboundAuth::Bearer { header, .. } | HttpOutboundAuth::OAuth2 { header, .. } => {
                if let Some(h) = header {
                    parse_valid_header_name(h)?;
                }
                Ok(())
            }
            HttpOutboundAuth::ApiKey {
                header,
                query_param,
                ..
            } => {
                let hdr = header.as_deref().map(str::trim).filter(|s| !s.is_empty());
                let qp = query_param
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                match (hdr, qp) {
                    (Some(h), None) => {
                        parse_valid_header_name(h)?;
                        Ok(())
                    }
                    (None, Some(_)) => Ok(()),
                    (Some(_), Some(_)) => Err(
                        "api_key auth cannot specify both `header` and `query_param`".to_owned(),
                    ),
                    (None, None) => {
                        Err("api_key auth requires either `header` or `query_param`".to_owned())
                    }
                }
            }
            HttpOutboundAuth::AwsSigV4 {
                region, service, ..
            } => {
                let r = region.trim();
                let s = service.trim();
                if r.is_empty() || !r.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
                    return Err(
                        "aws_sigv4 auth requires a valid `region` ([A-Za-z0-9-]+)".to_owned()
                    );
                }
                if s.is_empty() || !s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
                    return Err(
                        "aws_sigv4 auth requires a valid `service` ([A-Za-z0-9-]+)".to_owned()
                    );
                }
                Ok(())
            }
            HttpOutboundAuth::GcpAccessToken { header, scopes, .. } => {
                if let Some(h) = header {
                    parse_valid_header_name(h)?;
                }
                for scope in scopes {
                    let s = scope.trim();
                    if s.is_empty()
                        || s.bytes()
                            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
                    {
                        return Err("gcp_access_token `scopes` entries must be non-empty without whitespace".to_owned());
                    }
                }
                Ok(())
            }
            HttpOutboundAuth::GcpIdToken {
                audience, header, ..
            } => {
                if let Some(h) = header {
                    parse_valid_header_name(h)?;
                }
                if let Some(aud) = audience {
                    let trimmed = aud.trim();
                    if trimmed.is_empty()
                        || trimmed
                            .bytes()
                            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
                    {
                        return Err(
                            "gcp_id_token `audience` must be non-empty without whitespace"
                                .to_owned(),
                        );
                    }
                }
                Ok(())
            }
        }
    }
}

#[derive(Deserialize)]
struct TokenSecret {
    token: String,
}

#[derive(Default, Deserialize)]
struct BasicSecret {
    username: Option<String>,
    password: Option<String>,
}

#[derive(Deserialize)]
struct AwsSigV4Secret {
    access_key_id: String,
    secret_access_key: String,
    #[serde(default)]
    session_token: Option<String>,
}

/// [`HttpHooks`] implementation applying [`HttpOutboundAuth`] and default headers cleanly.
pub struct HttpAuthHooks {
    auth: HttpOutboundAuth,
    default_headers: Vec<(HeaderName, HeaderValue)>,
    cloud_identity: Option<Arc<CloudIdentityRuntime>>,
}

impl HttpAuthHooks {
    pub fn new(
        auth: HttpOutboundAuth,
        default_headers: BTreeMap<String, String>,
    ) -> Result<Self, String> {
        auth.validate()?;
        let mut parsed_headers = Vec::with_capacity(default_headers.len());
        for (name, val) in default_headers {
            let hdr_name = parse_valid_header_name(&name)?;
            let hdr_val = HeaderValue::from_str(&val)
                .map_err(|e| format!("invalid default header value for `{name}`: {e}"))?;
            parsed_headers.push((hdr_name, hdr_val));
        }
        Ok(Self {
            auth,
            default_headers: parsed_headers,
            cloud_identity: None,
        })
    }

    /// Opt in to ambient AWS/GCP workload identity resolution for this source.
    ///
    /// Multi-tenant servers MUST NOT attach a host cloud identity runtime here.
    pub fn with_cloud_identity(mut self, cloud_identity: Arc<CloudIdentityRuntime>) -> Self {
        self.cloud_identity = Some(cloud_identity);
        self
    }
}

#[async_trait]
impl HttpHooks for HttpAuthHooks {
    fn needs_buffered_body(&self) -> bool {
        matches!(
            self.auth,
            HttpOutboundAuth::AwsSigV4 {
                unsigned_payload: false,
                ..
            }
        )
    }

    async fn before_send(
        &self,
        ctx: &RequestCtx,
        req: &mut OutboundHttp,
    ) -> Result<(), HandlerError> {
        for (hdr_name, hdr_val) in &self.default_headers {
            req.headers
                .entry(hdr_name.clone())
                .or_insert_with(|| hdr_val.clone());
        }

        match &self.auth {
            HttpOutboundAuth::None => {}
            HttpOutboundAuth::Bearer { header, prefix } => {
                let secret: TokenSecret = ctx.secret().await?;
                inject_prefixed_header(
                    &mut req.headers,
                    header.as_deref(),
                    prefix.as_deref(),
                    &secret.token,
                    true,
                )?;
            }
            HttpOutboundAuth::ApiKey {
                header,
                prefix,
                query_param,
            } => {
                let secret: TokenSecret = ctx.secret().await?;
                if let Some(param) = query_param
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let combined = format!("{}{}", prefix.as_deref().unwrap_or(""), secret.token);
                    let mut parsed = url::Url::parse(&req.url).map_err(|e| {
                        HandlerError::new(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "invalid_upstream_url",
                            format!("failed parsing upstream URL: {e}"),
                        )
                    })?;
                    parsed.query_pairs_mut().append_pair(param, &combined);
                    req.url = parsed.into();
                } else {
                    inject_prefixed_header(
                        &mut req.headers,
                        header.as_deref(),
                        prefix.as_deref(),
                        &secret.token,
                        false,
                    )?;
                }
            }
            HttpOutboundAuth::Basic => {
                let secret: BasicSecret = ctx.secret().await?;
                let user = secret.username.unwrap_or_default();
                let pass = secret.password.unwrap_or_default();
                if user.is_empty() && pass.is_empty() {
                    return Err(HandlerError::new(
                        StatusCode::BAD_GATEWAY,
                        "credential_missing",
                        "basic auth credential missing `username` and `password`",
                    ));
                }
                let encoded = STANDARD.encode(format!("{user}:{pass}"));
                inject_sensitive_header(
                    &mut req.headers,
                    http::header::AUTHORIZATION,
                    &format!("Basic {encoded}"),
                )?;
            }
            HttpOutboundAuth::OAuth2 { header, prefix } => {
                let tok = ctx.oauth2_token().await?;
                inject_prefixed_header(
                    &mut req.headers,
                    header.as_deref(),
                    prefix.as_deref(),
                    &tok,
                    true,
                )?;
            }
            HttpOutboundAuth::AwsSigV4 {
                region,
                service,
                unsigned_payload,
                use_ambient_identity,
            } => {
                let (access_key_id, secret_access_key, session_token) = if *use_ambient_identity {
                    ensure_tls_for_cloud_identity(&req.url)?;
                    let Some(cloud) = &self.cloud_identity else {
                        return Err(HandlerError::new(
                            StatusCode::FORBIDDEN,
                            "cloud_identity_disabled",
                            "ambient AWS cloud identity is not enabled on this runtime",
                        ));
                    };
                    let creds = cloud.aws_credentials().await?;
                    (
                        creds.access_key_id,
                        creds.secret_access_key,
                        creds.session_token,
                    )
                } else {
                    let secret: AwsSigV4Secret = ctx.secret().await?;
                    if secret.access_key_id.trim().is_empty()
                        || secret.secret_access_key.trim().is_empty()
                    {
                        return Err(HandlerError::new(
                            StatusCode::BAD_GATEWAY,
                            "credential_missing",
                            "aws_sigv4 credential missing `access_key_id` or `secret_access_key`",
                        ));
                    }
                    (
                        secret.access_key_id.trim().to_owned(),
                        secret.secret_access_key.trim().to_owned(),
                        secret
                            .session_token
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned),
                    )
                };
                let (date_stamp, amz_date) = now_utc_stamps();
                sign_aws_sigv4_at(
                    req,
                    &access_key_id,
                    &secret_access_key,
                    session_token.as_deref(),
                    region.trim(),
                    service.trim(),
                    *unsigned_payload,
                    &date_stamp,
                    &amz_date,
                )?;
            }
            HttpOutboundAuth::GcpAccessToken {
                scopes,
                header,
                prefix,
            } => {
                ensure_tls_for_cloud_identity(&req.url)?;
                let Some(cloud) = &self.cloud_identity else {
                    return Err(HandlerError::new(
                        StatusCode::FORBIDDEN,
                        "cloud_identity_disabled",
                        "ambient GCP cloud identity is not enabled on this runtime",
                    ));
                };
                let tok = cloud.gcp_access_token(scopes).await?;
                inject_prefixed_header(
                    &mut req.headers,
                    header.as_deref(),
                    prefix.as_deref(),
                    &tok,
                    true,
                )?;
            }
            HttpOutboundAuth::GcpIdToken {
                audience,
                header,
                prefix,
            } => {
                ensure_tls_for_cloud_identity(&req.url)?;
                let Some(cloud) = &self.cloud_identity else {
                    return Err(HandlerError::new(
                        StatusCode::FORBIDDEN,
                        "cloud_identity_disabled",
                        "ambient GCP cloud identity is not enabled on this runtime",
                    ));
                };
                let effective_aud =
                    match audience.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                        Some(aud) => aud.to_owned(),
                        None => {
                            let parsed = url::Url::parse(&req.url).map_err(|e| {
                                HandlerError::new(
                                    StatusCode::INTERNAL_SERVER_ERROR,
                                    "invalid_upstream_url",
                                    format!(
                                        "failed parsing upstream URL for GCP ID token audience: {e}"
                                    ),
                                )
                            })?;
                            parsed.origin().ascii_serialization()
                        }
                    };
                let tok = cloud.gcp_id_token(&effective_aud).await?;
                inject_prefixed_header(
                    &mut req.headers,
                    header.as_deref(),
                    prefix.as_deref(),
                    &tok,
                    true,
                )?;
            }
        }

        Ok(())
    }
}

fn parse_valid_header_name(raw: &str) -> Result<HeaderName, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("header name cannot be empty".to_owned());
    }
    HeaderName::from_bytes(trimmed.as_bytes())
        .map_err(|e| format!("invalid header name `{trimmed}`: {e}"))
}

fn inject_prefixed_header(
    headers: &mut http::HeaderMap,
    header_opt: Option<&str>,
    prefix_opt: Option<&str>,
    token: &str,
    default_bearer: bool,
) -> Result<(), HandlerError> {
    let header_str = header_opt
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("authorization")
        .to_ascii_lowercase();
    let hdr_name = HeaderName::from_bytes(header_str.as_bytes()).map_err(|e| {
        HandlerError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "invalid_connector",
            format!("invalid auth header `{header_str}`: {e}"),
        )
    })?;
    let effective_prefix = match prefix_opt {
        Some(p) => p,
        None if default_bearer && hdr_name == http::header::AUTHORIZATION => "Bearer ",
        None => "",
    };
    inject_sensitive_header(headers, hdr_name, &format!("{effective_prefix}{token}"))
}

fn inject_sensitive_header(
    headers: &mut http::HeaderMap,
    name: HeaderName,
    value: &str,
) -> Result<(), HandlerError> {
    if name == http::header::AUTHORIZATION {
        headers.remove(http::header::AUTHORIZATION);
    }
    let mut hdr_val = HeaderValue::from_str(value).map_err(|_| {
        HandlerError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "invalid_credential",
            "credential contains invalid HTTP header bytes",
        )
    })?;
    hdr_val.set_sensitive(true);
    headers.insert(name, hdr_val);
    Ok(())
}

/// Compute and inject AWS Signature Version 4 headers onto `req` using the current UTC time.
pub fn sign_aws_sigv4_now(
    req: &mut OutboundHttp,
    access_key_id: &str,
    secret_access_key: &str,
    session_token: Option<&str>,
    region: &str,
    service: &str,
    unsigned_payload: bool,
) -> Result<(), HandlerError> {
    let (date_stamp, amz_date) = now_utc_stamps();
    sign_aws_sigv4_at(
        req,
        access_key_id,
        secret_access_key,
        session_token,
        region,
        service,
        unsigned_payload,
        &date_stamp,
        &amz_date,
    )
}

/// Compute and inject AWS Signature Version 4 headers onto `req`.
#[allow(clippy::too_many_arguments)]
pub fn sign_aws_sigv4_at(
    req: &mut OutboundHttp,
    access_key_id: &str,
    secret_access_key: &str,
    session_token: Option<&str>,
    region: &str,
    service: &str,
    unsigned_payload: bool,
    date_stamp: &str,
    amz_date: &str,
) -> Result<(), HandlerError> {
    let parsed = url::Url::parse(&req.url).map_err(|e| {
        HandlerError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "invalid_upstream_url",
            format!("failed parsing upstream URL for SigV4: {e}"),
        )
    })?;
    let host_only = parsed.host_str().ok_or_else(|| {
        HandlerError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "invalid_upstream_url",
            "upstream URL missing host for SigV4",
        )
    })?;
    let host_header = match parsed.port() {
        Some(port) => format!("{host_only}:{port}"),
        None => host_only.to_owned(),
    };

    let payload_hash = if unsigned_payload {
        "UNSIGNED-PAYLOAD".to_owned()
    } else {
        sha256_hex(req.body.as_deref().unwrap_or(&[]))
    };

    req.headers.remove(http::header::AUTHORIZATION);
    inject_plain_header(&mut req.headers, "x-amz-date", amz_date)?;
    inject_plain_header(&mut req.headers, "x-amz-content-sha256", &payload_hash)?;
    if let Some(st) = session_token {
        inject_sensitive_header(
            &mut req.headers,
            HeaderName::from_static("x-amz-security-token"),
            st,
        )?;
    }

    let mut signed_map: BTreeMap<String, String> = BTreeMap::new();
    signed_map.insert("host".to_owned(), host_header);
    for (name, val) in &req.headers {
        let lower = name.as_str().to_ascii_lowercase();
        if lower.starts_with("x-amz-")
            && let Ok(text) = val.to_str()
        {
            signed_map
                .entry(lower)
                .and_modify(|existing| {
                    existing.push(',');
                    existing.push_str(&collapse_ws(text));
                })
                .or_insert_with(|| collapse_ws(text));
        }
    }

    let canonical_headers = signed_map
        .iter()
        .map(|(k, v)| format!("{k}:{v}\n"))
        .collect::<String>();
    let signed_headers = signed_map.keys().cloned().collect::<Vec<_>>().join(";");

    let canonical_uri = canonicalize_uri_path(parsed.path());
    let canonical_query = canonicalize_query(parsed.query().unwrap_or(""));
    let method_str = req.method.as_str().to_ascii_uppercase();

    let canonical_request = format!(
        "{method_str}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
    );
    let scope = format!("{date_stamp}/{region}/{service}/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );

    let signing_key = derive_aws_signing_key(secret_access_key, date_stamp, region, service);
    let signature = hex_encode(
        sign(
            &Key::new(HMAC_SHA256, &signing_key),
            string_to_sign.as_bytes(),
        )
        .as_ref(),
    );

    let auth_value = format!(
        "AWS4-HMAC-SHA256 Credential={access_key_id}/{scope}, SignedHeaders={signed_headers}, Signature={signature}"
    );
    inject_sensitive_header(&mut req.headers, http::header::AUTHORIZATION, &auth_value)?;
    Ok(())
}

fn inject_plain_header(
    headers: &mut http::HeaderMap,
    name: &'static str,
    value: &str,
) -> Result<(), HandlerError> {
    let hname = HeaderName::from_static(name);
    let hval = HeaderValue::from_str(value).map_err(|_| {
        HandlerError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "invalid_header",
            format!("invalid SigV4 header value for `{name}`"),
        )
    })?;
    headers.insert(hname, hval);
    Ok(())
}

pub fn derive_aws_signing_key(
    secret_access_key: &str,
    date_stamp: &str,
    region: &str,
    service: &str,
) -> Vec<u8> {
    let mut initial = Vec::with_capacity(4 + secret_access_key.len());
    initial.extend_from_slice(b"AWS4");
    initial.extend_from_slice(secret_access_key.as_bytes());
    let k_date = hmac_sha256(&initial, date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, service.as_bytes());
    hmac_sha256(&k_service, b"aws4_request")
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    sign(&Key::new(HMAC_SHA256, key), data).as_ref().to_vec()
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex_encode(digest(&SHA256, bytes).as_ref())
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn collapse_ws(input: &str) -> String {
    input.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn canonicalize_uri_path(raw_path: &str) -> String {
    if raw_path.is_empty() || raw_path == "/" {
        return "/".to_owned();
    }
    raw_path
        .split('/')
        .map(|seg| aws_uri_encode(&percent_decode_segment(seg)))
        .collect::<Vec<_>>()
        .join("/")
}

fn percent_decode_segment(segment: &str) -> String {
    let bytes = segment.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(val) = u8::from_str_radix(hex, 16)
        {
            out.push(val);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn canonicalize_query(raw_query: &str) -> String {
    if raw_query.is_empty() {
        return String::new();
    }
    let plus_encoded = raw_query.replace('+', "%2B");
    let mut pairs: Vec<(String, String)> = url::form_urlencoded::parse(plus_encoded.as_bytes())
        .map(|(k, v)| (aws_uri_encode(&k), aws_uri_encode(&v)))
        .collect();
    pairs.sort();
    pairs
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

pub(crate) fn aws_uri_encode(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

pub(crate) fn now_utc_stamps() -> (String, String) {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;
    let (year, month, day) = civil_from_days(days);
    (
        format!("{year:04}{month:02}{day:02}"),
        format!("{year:04}{month:02}{day:02}T{hour:02}{minute:02}{second:02}Z"),
    )
}

fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    (year, m as u32, d as u32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use http::{HeaderMap, Method};

    #[test]
    fn validates_outbound_auth_variants() {
        assert!(HttpOutboundAuth::None.validate().is_ok());
        assert!(HttpOutboundAuth::Basic.validate().is_ok());
        assert!(
            HttpOutboundAuth::OAuth2 {
                header: None,
                prefix: None
            }
            .validate()
            .is_ok()
        );

        let api_both = HttpOutboundAuth::ApiKey {
            header: Some("x-api-key".into()),
            prefix: None,
            query_param: Some("key".into()),
        };
        assert!(api_both.validate().is_err());

        let api_neither = HttpOutboundAuth::ApiKey {
            header: None,
            prefix: None,
            query_param: None,
        };
        assert!(api_neither.validate().is_err());

        let sig_missing = HttpOutboundAuth::AwsSigV4 {
            region: " ".into(),
            service: "s3".into(),
            unsigned_payload: false,
            use_ambient_identity: false,
        };
        assert!(sig_missing.validate().is_err());

        assert!(
            HttpOutboundAuth::AwsSigV4 {
                region: "us-east-1".into(),
                service: "s3".into(),
                unsigned_payload: false,
                use_ambient_identity: true,
            }
            .uses_ambient_cloud_identity()
        );
        assert!(
            HttpOutboundAuth::GcpAccessToken {
                scopes: vec!["https://www.googleapis.com/auth/bigquery.readonly".into()],
                header: None,
                prefix: None,
            }
            .validate()
            .is_ok()
        );
        assert!(
            HttpOutboundAuth::GcpIdToken {
                audience: Some("https://internal.example.com".into()),
                header: None,
                prefix: None,
            }
            .validate()
            .is_ok()
        );
        assert!(
            HttpOutboundAuth::GcpIdToken {
                audience: Some("https://bad audience".into()),
                header: None,
                prefix: None,
            }
            .validate()
            .is_err()
        );
    }

    #[test]
    fn aws_sigv4_signing_key_matches_published_test_vector_and_signs_post_body() {
        // Official AWS SigV4 documentation key derivation vector (`iam`)
        let k_signing = derive_aws_signing_key(
            "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            "20150830",
            "us-east-1",
            "iam",
        );
        assert_eq!(
            hex_encode(&k_signing),
            "c4afb1cc5771d871763a393e44b703571b55cc28424d1a5e86da6ed3c154a4b9"
        );
        assert_eq!(
            canonicalize_uri_path("/bucket/a+b.json"),
            "/bucket/a%2Bb.json"
        );

        let mut req = OutboundHttp {
            method: Method::POST,
            url: "https://bedrock-runtime.us-east-1.amazonaws.com/model/invoke?z=2&a=hello%20world"
                .to_owned(),
            headers: HeaderMap::new(),
            body: Some(Bytes::from_static(br#"{"prompt":"hi"}"#)),
        };

        sign_aws_sigv4_at(
            &mut req,
            "AKIDEXAMPLE",
            "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            Some("tok-session"),
            "us-east-1",
            "bedrock",
            false,
            "20150830",
            "20150830T123600Z",
        )
        .expect("signs request");

        let expected_body_hash = sha256_hex(br#"{"prompt":"hi"}"#);
        assert_eq!(
            req.headers
                .get("x-amz-content-sha256")
                .and_then(|v| v.to_str().ok()),
            Some(expected_body_hash.as_str())
        );
        assert_eq!(
            req.headers.get("x-amz-date").and_then(|v| v.to_str().ok()),
            Some("20150830T123600Z")
        );
        assert_eq!(
            req.headers
                .get("x-amz-security-token")
                .and_then(|v| v.to_str().ok()),
            Some("tok-session")
        );
        let auth = req
            .headers
            .get(http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .expect("authorization set");
        assert!(auth.starts_with(
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/bedrock/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date;x-amz-security-token, Signature="
        ));
    }
}
