//! Pure-Rust AWS & Google Cloud workload identity and Secret Manager client.
//!
//! Used strictly for operator-configured credential resolution on self-hosted
//! `tacive` runtimes and opt-in `tacive-tunnel` replicas—never exposed directly
//! to untrusted agent traffic or multi-tenant cloud control planes.
//!
//! Supported cloud identities:
//! - **AWS:** `AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY`, EKS Pod Identity
//!   (`AWS_CONTAINER_CREDENTIALS_FULL_URI` + authorization token/file), ECS task
//!   credentials (`AWS_CONTAINER_CREDENTIALS_RELATIVE_URI`), IRSA web identity
//!   (`AWS_WEB_IDENTITY_TOKEN_FILE` + `AWS_ROLE_ARN` via STS), and EC2 IMDSv2.
//! - **Google Cloud:** Service account key file (`GOOGLE_APPLICATION_CREDENTIALS`)
//!   with RS256 JWT assertion exchange, and GCE/GKE Workload Identity metadata server
//!   (`169.254.169.254` or `GCE_METADATA_HOST`) for both OAuth2 access tokens and
//!   OIDC ID tokens (Cloud Run / IAP).
//!
//! Supported cloud secret managers (5-minute TTL cache, single-flight refresh):
//! - `aws-secretsmanager:<arn-or-name>[#<json-key>]`
//! - `gcp-secretmanager:projects/<project>/secrets/<secret>/versions/<version>[#<json-key>]`

use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as BASE64_STD, URL_SAFE_NO_PAD};
use bytes::Bytes;
use http::{HeaderMap, Method, StatusCode};
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use serde::{Deserialize, Serialize};
use tacive_sdk::{HandlerError, OutboundHttp};
use tokio::sync::{Mutex, RwLock};

use crate::http_auth::{now_utc_stamps, sign_aws_sigv4_at};
use crate::net_guard::{read_reqwest_bytes_limited, validate_secure_outbound_url};

pub const DEFAULT_GCP_ACCESS_SCOPE: &str = "https://www.googleapis.com/auth/cloud-platform";
const DEFAULT_GCP_TOKEN_URI: &str = "https://oauth2.googleapis.com/token";
const DEFAULT_AWS_IMDS_ENDPOINT: &str = "http://169.254.169.254";
const DEFAULT_ECS_CONTAINER_HOST: &str = "http://169.254.170.2";
const DEFAULT_GCE_METADATA_HOST: &str = "169.254.169.254";

const CLOUD_HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const CLOUD_HTTP_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const SECRET_CACHE_TTL: Duration = Duration::from_secs(300);
const CREDENTIAL_EXPIRY_SKEW_SECS: u64 = 60;
const DEFAULT_CREDENTIAL_TTL_SECS: u64 = 300;
const MAX_TOKEN_RESPONSE_BYTES: usize = 256 * 1024;
const MAX_SECRET_RESPONSE_BYTES: usize = 1024 * 1024;
const MAX_LOCAL_CREDENTIAL_FILE_BYTES: usize = 256 * 1024;

pub type EnvLookupFn = Arc<dyn Fn(&str) -> Option<String> + Send + Sync>;

/// Temporary or static AWS credentials used for SigV4 signing.
#[derive(Clone, PartialEq, Eq)]
pub struct AwsCredentials {
    pub access_key_id: String,
    pub secret_access_key: String,
    pub session_token: Option<String>,
    pub expires_at_sec: Option<u64>,
}

impl fmt::Debug for AwsCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AwsCredentials")
            .field("access_key_id", &redact_key_id(&self.access_key_id))
            .field("secret_access_key", &"[REDACTED]")
            .field(
                "session_token",
                &self.session_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("expires_at_sec", &self.expires_at_sec)
            .finish()
    }
}

impl AwsCredentials {
    fn is_fresh(&self, now_sec: u64) -> bool {
        self.expires_at_sec
            .is_none_or(|exp| now_sec.saturating_add(CREDENTIAL_EXPIRY_SKEW_SECS) < exp)
    }
}

#[derive(Clone)]
struct CachedToken {
    value: String,
    expires_at_sec: u64,
}

impl CachedToken {
    fn is_fresh(&self, now_sec: u64) -> bool {
        now_sec.saturating_add(CREDENTIAL_EXPIRY_SKEW_SECS) < self.expires_at_sec
    }
}

#[derive(Clone)]
struct CachedSecret {
    value: String,
    fetched_at: Instant,
}

/// Runtime handling AWS/GCP workload identity and cached cloud secret lookups.
pub struct CloudIdentityRuntime {
    http: reqwest::Client,
    env: EnvLookupFn,
    secret_cache_ttl: Duration,
    aws_creds: RwLock<Option<AwsCredentials>>,
    aws_refresh_lock: Mutex<()>,
    gcp_tokens: RwLock<HashMap<String, CachedToken>>,
    gcp_refresh_lock: Mutex<()>,
    secrets_cache: RwLock<HashMap<String, CachedSecret>>,
    secrets_refresh_lock: Mutex<()>,
}

impl Default for CloudIdentityRuntime {
    fn default() -> Self {
        Self::new().expect("default cloud identity HTTP client")
    }
}

impl CloudIdentityRuntime {
    pub fn new() -> anyhow::Result<Self> {
        let http = build_cloud_http_client()?;
        Ok(Self::from_parts(
            http,
            Arc::new(|key| std::env::var(key).ok()),
            SECRET_CACHE_TTL,
        ))
    }

    /// Build a runtime using a custom environment lookup function (useful for isolated tests).
    pub fn with_env_lookup(env: EnvLookupFn) -> anyhow::Result<Self> {
        let http = build_cloud_http_client()?;
        Ok(Self::from_parts(http, env, SECRET_CACHE_TTL))
    }

    #[cfg(test)]
    pub(crate) fn with_env(env: HashMap<String, String>) -> Self {
        let http = build_cloud_http_client().expect("test cloud HTTP client");
        Self::from_parts(
            http,
            Arc::new(move |key| env.get(key).cloned()),
            SECRET_CACHE_TTL,
        )
    }

    fn from_parts(http: reqwest::Client, env: EnvLookupFn, secret_cache_ttl: Duration) -> Self {
        Self {
            http,
            env,
            secret_cache_ttl,
            aws_creds: RwLock::new(None),
            aws_refresh_lock: Mutex::new(()),
            gcp_tokens: RwLock::new(HashMap::new()),
            gcp_refresh_lock: Mutex::new(()),
            secrets_cache: RwLock::new(HashMap::new()),
            secrets_refresh_lock: Mutex::new(()),
        }
    }

    fn env_non_empty(&self, key: &str) -> Option<String> {
        (self.env)(key)
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
    }

    /// Resolve ambient AWS credentials following the standard AWS container/pod/IRSA/IMDSv2 chain.
    pub async fn aws_credentials(&self) -> Result<AwsCredentials, HandlerError> {
        let now = now_epoch_secs();
        if let Some(cached) = self.aws_creds.read().await.as_ref()
            && cached.is_fresh(now)
        {
            return Ok(cached.clone());
        }

        let _guard = self.aws_refresh_lock.lock().await;
        let now = now_epoch_secs();
        if let Some(cached) = self.aws_creds.read().await.as_ref()
            && cached.is_fresh(now)
        {
            return Ok(cached.clone());
        }

        let fresh = self.resolve_aws_credentials_uncached().await?;
        *self.aws_creds.write().await = Some(fresh.clone());
        Ok(fresh)
    }

    async fn resolve_aws_credentials_uncached(&self) -> Result<AwsCredentials, HandlerError> {
        // 1. Explicit AWS_* environment variables
        if let (Some(akid), Some(sak)) = (
            self.env_non_empty("AWS_ACCESS_KEY_ID"),
            self.env_non_empty("AWS_SECRET_ACCESS_KEY"),
        ) {
            return Ok(AwsCredentials {
                access_key_id: akid,
                secret_access_key: sak,
                session_token: self.env_non_empty("AWS_SESSION_TOKEN"),
                expires_at_sec: Some(now_epoch_secs().saturating_add(DEFAULT_CREDENTIAL_TTL_SECS)),
            });
        }

        // 2. EKS Pod Identity / ECS Container Credentials
        if let Some(full_uri) = self.env_non_empty("AWS_CONTAINER_CREDENTIALS_FULL_URI") {
            return self.fetch_aws_container_credentials(&full_uri).await;
        }
        if let Some(rel_uri) = self.env_non_empty("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI") {
            if !rel_uri.starts_with('/') {
                return Err(cloud_auth_err(
                    "aws_credentials_error",
                    "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI must start with `/`",
                ));
            }
            let url = format!("{DEFAULT_ECS_CONTAINER_HOST}{rel_uri}");
            return self.fetch_aws_container_credentials(&url).await;
        }

        // 3. IRSA / Web Identity Token (AWS_WEB_IDENTITY_TOKEN_FILE + AWS_ROLE_ARN)
        if let (Some(token_file), Some(role_arn)) = (
            self.env_non_empty("AWS_WEB_IDENTITY_TOKEN_FILE"),
            self.env_non_empty("AWS_ROLE_ARN"),
        ) {
            return self
                .fetch_aws_web_identity_credentials(&token_file, &role_arn)
                .await;
        }

        // 4. EC2 IMDSv2 (unless explicitly disabled)
        let imds_disabled = self
            .env_non_empty("AWS_EC2_METADATA_DISABLED")
            .is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes"));
        if !imds_disabled {
            return self.fetch_aws_imds_v2_credentials().await;
        }

        Err(cloud_auth_err(
            "aws_credentials_unavailable",
            "no ambient AWS identity found (configure EKS Pod Identity, IRSA, ECS task role, EC2 IMDSv2, or AWS_* env vars)",
        ))
    }

    async fn fetch_aws_container_credentials(
        &self,
        raw_url: &str,
    ) -> Result<AwsCredentials, HandlerError> {
        let parsed = validate_aws_container_credentials_url(raw_url)?;
        let auth_token = if let Some(tok) = self.env_non_empty("AWS_CONTAINER_AUTHORIZATION_TOKEN")
        {
            Some(tok)
        } else if let Some(path) = self.env_non_empty("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE") {
            Some(read_bounded_utf8_file(
                Path::new(&path),
                "AWS container auth token file",
            )?)
        } else {
            None
        };

        let deadline = tokio::time::Instant::now() + CLOUD_HTTP_REQUEST_TIMEOUT;
        let mut req = self
            .http
            .get(parsed)
            .header(http::header::ACCEPT, "application/json");
        if let Some(tok) = auth_token {
            req = req.header(http::header::AUTHORIZATION, tok);
        }
        let res = send_bounded(req, deadline, "aws_credentials_error").await?;
        if !res.status().is_success() {
            return Err(cloud_auth_err(
                "aws_credentials_error",
                format!(
                    "AWS container credentials endpoint returned HTTP {}",
                    res.status().as_u16()
                ),
            ));
        }
        let body = read_reqwest_bytes_limited(
            res,
            MAX_TOKEN_RESPONSE_BYTES,
            deadline,
            "aws_credentials_error",
        )
        .await?;
        parse_aws_json_credentials(&body)
    }

    async fn fetch_aws_web_identity_credentials(
        &self,
        token_file: &str,
        role_arn: &str,
    ) -> Result<AwsCredentials, HandlerError> {
        let web_identity_token =
            read_bounded_utf8_file(Path::new(token_file), "AWS web identity token file")?;
        let session_name = self
            .env_non_empty("AWS_ROLE_SESSION_NAME")
            .unwrap_or_else(|| "tacive".to_owned());

        let endpoint = if let Some(override_url) = self.env_non_empty("AWS_STS_ENDPOINT_URL") {
            validate_secure_outbound_url(&override_url, false, false)
                .map_err(|e| {
                    cloud_auth_err(
                        "aws_credentials_error",
                        format!("invalid AWS_STS_ENDPOINT_URL: {e}"),
                    )
                })?
                .to_string()
        } else if let Some(region) = self
            .env_non_empty("AWS_REGION")
            .or_else(|| self.env_non_empty("AWS_DEFAULT_REGION"))
        {
            validate_aws_region(&region)?;
            format!("https://sts.{region}.amazonaws.com/")
        } else {
            "https://sts.amazonaws.com/".to_owned()
        };

        let form = [
            ("Action", "AssumeRoleWithWebIdentity"),
            ("Version", "2011-06-15"),
            ("RoleArn", role_arn),
            ("RoleSessionName", session_name.as_str()),
            ("WebIdentityToken", web_identity_token.as_str()),
        ];

        let deadline = tokio::time::Instant::now() + CLOUD_HTTP_REQUEST_TIMEOUT;
        let req = self.http.post(&endpoint).form(&form);
        let res = send_bounded(req, deadline, "aws_credentials_error").await?;
        if !res.status().is_success() {
            return Err(cloud_auth_err(
                "aws_credentials_error",
                format!(
                    "AWS STS AssumeRoleWithWebIdentity returned HTTP {}",
                    res.status().as_u16()
                ),
            ));
        }
        let body = read_reqwest_bytes_limited(
            res,
            MAX_TOKEN_RESPONSE_BYTES,
            deadline,
            "aws_credentials_error",
        )
        .await?;
        parse_aws_sts_credentials(&body)
    }

    async fn fetch_aws_imds_v2_credentials(&self) -> Result<AwsCredentials, HandlerError> {
        let base = match self.env_non_empty("AWS_EC2_METADATA_SERVICE_ENDPOINT") {
            Some(raw) => validate_ip_metadata_endpoint(&raw, "AWS_EC2_METADATA_SERVICE_ENDPOINT")?,
            None => DEFAULT_AWS_IMDS_ENDPOINT.to_owned(),
        };
        let base = base.trim_end_matches('/');

        let deadline = tokio::time::Instant::now() + CLOUD_HTTP_REQUEST_TIMEOUT;
        let tok_res = send_bounded(
            self.http
                .put(format!("{base}/latest/api/token"))
                .header("x-aws-ec2-metadata-token-ttl-seconds", "21600"),
            deadline,
            "aws_credentials_unavailable",
        )
        .await?;
        if !tok_res.status().is_success() {
            return Err(cloud_auth_err(
                "aws_credentials_unavailable",
                format!(
                    "EC2 IMDSv2 token request failed with HTTP {}",
                    tok_res.status().as_u16()
                ),
            ));
        }
        let tok_bytes =
            read_reqwest_bytes_limited(tok_res, 16 * 1024, deadline, "aws_credentials_unavailable")
                .await?;
        let imds_token = std::str::from_utf8(&tok_bytes)
            .map_err(|_| cloud_auth_err("aws_credentials_unavailable", "invalid IMDSv2 token"))?
            .trim()
            .to_owned();
        if imds_token.is_empty() {
            return Err(cloud_auth_err(
                "aws_credentials_unavailable",
                "empty EC2 IMDSv2 token",
            ));
        }

        let role_res = send_bounded(
            self.http
                .get(format!("{base}/latest/meta-data/iam/security-credentials/"))
                .header("x-aws-ec2-metadata-token", &imds_token),
            deadline,
            "aws_credentials_unavailable",
        )
        .await?;
        if !role_res.status().is_success() {
            return Err(cloud_auth_err(
                "aws_credentials_unavailable",
                format!(
                    "EC2 IMDSv2 role lookup returned HTTP {}",
                    role_res.status().as_u16()
                ),
            ));
        }
        let role_bytes = read_reqwest_bytes_limited(
            role_res,
            16 * 1024,
            deadline,
            "aws_credentials_unavailable",
        )
        .await?;
        let role_name = std::str::from_utf8(&role_bytes)
            .map_err(|_| cloud_auth_err("aws_credentials_unavailable", "invalid IMDSv2 role name"))?
            .lines()
            .map(str::trim)
            .find(|line| !line.is_empty())
            .ok_or_else(|| {
                cloud_auth_err(
                    "aws_credentials_unavailable",
                    "no IAM role attached to EC2 instance",
                )
            })?
            .to_owned();
        if role_name.contains(['/', '\\', '?', '#', ' ']) {
            return Err(cloud_auth_err(
                "aws_credentials_unavailable",
                "invalid EC2 IAM role name from IMDSv2",
            ));
        }

        let cred_res = send_bounded(
            self.http
                .get(format!(
                    "{base}/latest/meta-data/iam/security-credentials/{role_name}"
                ))
                .header("x-aws-ec2-metadata-token", &imds_token),
            deadline,
            "aws_credentials_unavailable",
        )
        .await?;
        if !cred_res.status().is_success() {
            return Err(cloud_auth_err(
                "aws_credentials_unavailable",
                format!(
                    "EC2 IMDSv2 credentials lookup returned HTTP {}",
                    cred_res.status().as_u16()
                ),
            ));
        }
        let cred_bytes = read_reqwest_bytes_limited(
            cred_res,
            MAX_TOKEN_RESPONSE_BYTES,
            deadline,
            "aws_credentials_unavailable",
        )
        .await?;
        parse_aws_json_credentials(&cred_bytes)
    }

    /// Obtain a Google Cloud OAuth 2.0 access token as the host's GCP identity.
    pub async fn gcp_access_token(&self, scopes: &[String]) -> Result<String, HandlerError> {
        let mut normalized_scopes: Vec<String> = scopes
            .iter()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .collect();
        if normalized_scopes.is_empty() {
            normalized_scopes.push(DEFAULT_GCP_ACCESS_SCOPE.to_owned());
        }
        normalized_scopes.sort();
        normalized_scopes.dedup();
        let scope_str = normalized_scopes.join(" ");
        let cache_key = format!("access:{scope_str}");

        let now = now_epoch_secs();
        if let Some(cached) = self.gcp_tokens.read().await.get(&cache_key)
            && cached.is_fresh(now)
        {
            return Ok(cached.value.clone());
        }

        let _guard = self.gcp_refresh_lock.lock().await;
        let now = now_epoch_secs();
        if let Some(cached) = self.gcp_tokens.read().await.get(&cache_key)
            && cached.is_fresh(now)
        {
            return Ok(cached.value.clone());
        }

        let fresh = if let Some(sa_path) = self.env_non_empty("GOOGLE_APPLICATION_CREDENTIALS") {
            self.fetch_gcp_token_from_service_account(&sa_path, GcpTokenKind::Access(&scope_str))
                .await?
        } else {
            self.fetch_gcp_metadata_access_token(&normalized_scopes)
                .await?
        };
        let token = fresh.value.clone();
        self.gcp_tokens.write().await.insert(cache_key, fresh);
        Ok(token)
    }

    /// Obtain a Google Cloud OIDC ID token (for Cloud Run, IAP, or internal audience-verified services).
    pub async fn gcp_id_token(&self, audience: &str) -> Result<String, HandlerError> {
        let aud = audience.trim();
        if aud.is_empty()
            || aud
                .bytes()
                .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        {
            return Err(cloud_auth_err(
                "gcp_credentials_error",
                "GCP ID token audience must be a non-empty string without whitespace",
            ));
        }
        let cache_key = format!("id:{aud}");

        let now = now_epoch_secs();
        if let Some(cached) = self.gcp_tokens.read().await.get(&cache_key)
            && cached.is_fresh(now)
        {
            return Ok(cached.value.clone());
        }

        let _guard = self.gcp_refresh_lock.lock().await;
        let now = now_epoch_secs();
        if let Some(cached) = self.gcp_tokens.read().await.get(&cache_key)
            && cached.is_fresh(now)
        {
            return Ok(cached.value.clone());
        }

        let fresh = if let Some(sa_path) = self.env_non_empty("GOOGLE_APPLICATION_CREDENTIALS") {
            self.fetch_gcp_token_from_service_account(&sa_path, GcpTokenKind::Id(aud))
                .await?
        } else {
            self.fetch_gcp_metadata_id_token(aud).await?
        };
        let token = fresh.value.clone();
        self.gcp_tokens.write().await.insert(cache_key, fresh);
        Ok(token)
    }

    async fn fetch_gcp_metadata_access_token(
        &self,
        scopes: &[String],
    ) -> Result<CachedToken, HandlerError> {
        let base = self.gcp_metadata_base_url()?;
        let mut parsed = reqwest::Url::parse(&format!(
            "{base}/computeMetadata/v1/instance/service-accounts/default/token"
        ))
        .map_err(|e| {
            cloud_auth_err(
                "gcp_credentials_error",
                format!("invalid metadata URL: {e}"),
            )
        })?;
        if !scopes.is_empty() {
            parsed
                .query_pairs_mut()
                .append_pair("scopes", &scopes.join(","));
        }

        let deadline = tokio::time::Instant::now() + CLOUD_HTTP_REQUEST_TIMEOUT;
        let res = send_bounded(
            self.http.get(parsed).header("metadata-flavor", "Google"),
            deadline,
            "gcp_credentials_unavailable",
        )
        .await?;
        if !res.status().is_success() {
            return Err(cloud_auth_err(
                "gcp_credentials_unavailable",
                format!(
                    "GCP metadata access token request returned HTTP {}",
                    res.status().as_u16()
                ),
            ));
        }
        let body = read_reqwest_bytes_limited(
            res,
            MAX_TOKEN_RESPONSE_BYTES,
            deadline,
            "gcp_credentials_unavailable",
        )
        .await?;
        let parsed: GcpTokenResponse = serde_json::from_slice(&body).map_err(|_| {
            cloud_auth_err(
                "gcp_credentials_unavailable",
                "GCP metadata server returned invalid token JSON",
            )
        })?;
        let token = parsed
            .access_token
            .map(|t| t.trim().to_owned())
            .filter(|t| !t.is_empty())
            .ok_or_else(|| {
                cloud_auth_err(
                    "gcp_credentials_unavailable",
                    "GCP metadata response omitted access_token",
                )
            })?;
        let ttl = parsed.expires_in.unwrap_or(DEFAULT_CREDENTIAL_TTL_SECS);
        Ok(CachedToken {
            value: token,
            expires_at_sec: now_epoch_secs().saturating_add(ttl),
        })
    }

    async fn fetch_gcp_metadata_id_token(
        &self,
        audience: &str,
    ) -> Result<CachedToken, HandlerError> {
        let base = self.gcp_metadata_base_url()?;
        let mut parsed = reqwest::Url::parse(&format!(
            "{base}/computeMetadata/v1/instance/service-accounts/default/identity"
        ))
        .map_err(|e| {
            cloud_auth_err(
                "gcp_credentials_error",
                format!("invalid metadata URL: {e}"),
            )
        })?;
        parsed
            .query_pairs_mut()
            .append_pair("audience", audience)
            .append_pair("format", "full");

        let deadline = tokio::time::Instant::now() + CLOUD_HTTP_REQUEST_TIMEOUT;
        let res = send_bounded(
            self.http.get(parsed).header("metadata-flavor", "Google"),
            deadline,
            "gcp_credentials_unavailable",
        )
        .await?;
        if !res.status().is_success() {
            return Err(cloud_auth_err(
                "gcp_credentials_unavailable",
                format!(
                    "GCP metadata ID token request returned HTTP {}",
                    res.status().as_u16()
                ),
            ));
        }
        let body = read_reqwest_bytes_limited(
            res,
            MAX_TOKEN_RESPONSE_BYTES,
            deadline,
            "gcp_credentials_unavailable",
        )
        .await?;
        let token = std::str::from_utf8(&body)
            .map_err(|_| {
                cloud_auth_err(
                    "gcp_credentials_unavailable",
                    "GCP metadata ID token was not valid UTF-8",
                )
            })?
            .trim()
            .to_owned();
        if token.is_empty() {
            return Err(cloud_auth_err(
                "gcp_credentials_unavailable",
                "GCP metadata server returned an empty ID token",
            ));
        }
        let expires_at_sec = extract_jwt_exp_unverified(&token)
            .unwrap_or_else(|| now_epoch_secs().saturating_add(DEFAULT_CREDENTIAL_TTL_SECS));
        Ok(CachedToken {
            value: token,
            expires_at_sec,
        })
    }

    async fn fetch_gcp_token_from_service_account(
        &self,
        path: &str,
        kind: GcpTokenKind<'_>,
    ) -> Result<CachedToken, HandlerError> {
        let raw = read_bounded_utf8_file(Path::new(path), "GOOGLE_APPLICATION_CREDENTIALS")?;
        let sa: GcpServiceAccountFile = serde_json::from_str(&raw).map_err(|_| {
            cloud_auth_err(
                "gcp_credentials_error",
                "failed parsing GOOGLE_APPLICATION_CREDENTIALS JSON file",
            )
        })?;
        if sa.cred_type.as_deref() != Some("service_account") {
            return Err(cloud_auth_err(
                "gcp_credentials_error",
                "GOOGLE_APPLICATION_CREDENTIALS must be a `service_account` JSON key file",
            ));
        }
        let client_email = sa
            .client_email
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                cloud_auth_err(
                    "gcp_credentials_error",
                    "service account JSON missing `client_email`",
                )
            })?;
        let private_key = sa
            .private_key
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                cloud_auth_err(
                    "gcp_credentials_error",
                    "service account JSON missing `private_key`",
                )
            })?;
        let token_uri = sa
            .token_uri
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_GCP_TOKEN_URI);
        let validated_uri = validate_secure_outbound_url(token_uri, false, false).map_err(|e| {
            cloud_auth_err(
                "gcp_credentials_error",
                format!("invalid service account `token_uri`: {e}"),
            )
        })?;

        let now = now_epoch_secs();
        let exp = now.saturating_add(3600);
        let claims = match kind {
            GcpTokenKind::Access(scope) => GcpJwtAssertionClaims {
                iss: client_email,
                sub: client_email,
                aud: token_uri,
                iat: now,
                exp,
                scope: Some(scope),
                target_audience: None,
            },
            GcpTokenKind::Id(target_audience) => GcpJwtAssertionClaims {
                iss: client_email,
                sub: client_email,
                aud: token_uri,
                iat: now,
                exp,
                scope: None,
                target_audience: Some(target_audience),
            },
        };

        let encoding_key = EncodingKey::from_rsa_pem(private_key.as_bytes()).map_err(|_| {
            cloud_auth_err(
                "gcp_credentials_error",
                "invalid RSA private key in service account JSON",
            )
        })?;
        let assertion =
            encode(&Header::new(Algorithm::RS256), &claims, &encoding_key).map_err(|_| {
                cloud_auth_err(
                    "gcp_credentials_error",
                    "failed signing GCP service account JWT assertion",
                )
            })?;

        let deadline = tokio::time::Instant::now() + CLOUD_HTTP_REQUEST_TIMEOUT;
        let res = send_bounded(
            self.http
                .post(validated_uri)
                .header(http::header::ACCEPT, "application/json")
                .form(&[
                    ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
                    ("assertion", assertion.as_str()),
                ]),
            deadline,
            "gcp_credentials_error",
        )
        .await?;
        if !res.status().is_success() {
            return Err(cloud_auth_err(
                "gcp_credentials_error",
                format!(
                    "GCP OAuth2 token endpoint returned HTTP {}",
                    res.status().as_u16()
                ),
            ));
        }
        let body = read_reqwest_bytes_limited(
            res,
            MAX_TOKEN_RESPONSE_BYTES,
            deadline,
            "gcp_credentials_error",
        )
        .await?;
        let parsed: GcpTokenResponse = serde_json::from_slice(&body).map_err(|_| {
            cloud_auth_err(
                "gcp_credentials_error",
                "GCP OAuth2 token endpoint returned invalid JSON",
            )
        })?;

        match kind {
            GcpTokenKind::Access(_) => {
                let token = parsed
                    .access_token
                    .map(|t| t.trim().to_owned())
                    .filter(|t| !t.is_empty())
                    .ok_or_else(|| {
                        cloud_auth_err(
                            "gcp_credentials_error",
                            "GCP OAuth2 response omitted `access_token`",
                        )
                    })?;
                let ttl = parsed.expires_in.unwrap_or(DEFAULT_CREDENTIAL_TTL_SECS);
                Ok(CachedToken {
                    value: token,
                    expires_at_sec: now_epoch_secs().saturating_add(ttl),
                })
            }
            GcpTokenKind::Id(_) => {
                let token = parsed
                    .id_token
                    .map(|t| t.trim().to_owned())
                    .filter(|t| !t.is_empty())
                    .ok_or_else(|| {
                        cloud_auth_err(
                            "gcp_credentials_error",
                            "GCP OAuth2 response omitted `id_token`",
                        )
                    })?;
                let expires_at_sec = extract_jwt_exp_unverified(&token).unwrap_or_else(|| {
                    now_epoch_secs().saturating_add(DEFAULT_CREDENTIAL_TTL_SECS)
                });
                Ok(CachedToken {
                    value: token,
                    expires_at_sec,
                })
            }
        }
    }

    fn gcp_metadata_base_url(&self) -> Result<String, HandlerError> {
        let host = self
            .env_non_empty("GCE_METADATA_HOST")
            .unwrap_or_else(|| DEFAULT_GCE_METADATA_HOST.to_owned());
        let raw_url = if host.starts_with("http://") || host.starts_with("https://") {
            host
        } else {
            format!("http://{host}")
        };
        validate_ip_metadata_endpoint(&raw_url, "GCE_METADATA_HOST")
    }

    /// Fetch a secret string from AWS Secrets Manager (cached for 5 minutes).
    pub async fn fetch_aws_secret(
        &self,
        secret_id: &str,
        json_key: Option<&str>,
    ) -> Result<String, HandlerError> {
        let cache_key = match json_key {
            Some(k) => format!("aws:{secret_id}#{k}"),
            None => format!("aws:{secret_id}"),
        };
        if let Some(hit) = self.read_cached_secret(&cache_key).await {
            return Ok(hit);
        }

        let _guard = self.secrets_refresh_lock.lock().await;
        if let Some(hit) = self.read_cached_secret(&cache_key).await {
            return Ok(hit);
        }

        let region = extract_aws_arn_region(secret_id)
            .map(str::to_owned)
            .or_else(|| self.env_non_empty("AWS_REGION"))
            .or_else(|| self.env_non_empty("AWS_DEFAULT_REGION"))
            .ok_or_else(|| {
                cloud_auth_err(
                    "aws_secret_error",
                    "AWS Secrets Manager lookup requires `AWS_REGION` or a full secret ARN",
                )
            })?;
        validate_aws_region(&region)?;

        let endpoint =
            if let Some(override_url) = self.env_non_empty("AWS_SECRETSMANAGER_ENDPOINT_URL") {
                validate_secure_outbound_url(&override_url, false, false)
                    .map_err(|e| {
                        cloud_auth_err(
                            "aws_secret_error",
                            format!("invalid AWS_SECRETSMANAGER_ENDPOINT_URL: {e}"),
                        )
                    })?
                    .to_string()
            } else {
                format!("https://secretsmanager.{region}.amazonaws.com/")
            };

        let creds = self.aws_credentials().await?;
        let payload =
            serde_json::to_vec(&serde_json::json!({ "SecretId": secret_id })).map_err(|_| {
                cloud_auth_err(
                    "aws_secret_error",
                    "failed encoding Secrets Manager request",
                )
            })?;

        let mut signed = OutboundHttp {
            method: Method::POST,
            url: endpoint.clone(),
            headers: HeaderMap::new(),
            body: Some(Bytes::from(payload.clone())),
        };
        signed.headers.insert(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("application/x-amz-json-1.1"),
        );
        signed.headers.insert(
            http::header::HeaderName::from_static("x-amz-target"),
            http::HeaderValue::from_static("secretsmanager.GetSecretValue"),
        );

        let (date_stamp, amz_date) = now_utc_stamps();
        sign_aws_sigv4_at(
            &mut signed,
            &creds.access_key_id,
            &creds.secret_access_key,
            creds.session_token.as_deref(),
            &region,
            "secretsmanager",
            false,
            &date_stamp,
            &amz_date,
        )?;

        let deadline = tokio::time::Instant::now() + CLOUD_HTTP_REQUEST_TIMEOUT;
        let res = send_bounded(
            self.http
                .post(&signed.url)
                .headers(signed.headers)
                .body(payload),
            deadline,
            "aws_secret_error",
        )
        .await?;
        if !res.status().is_success() {
            return Err(cloud_auth_err(
                "aws_secret_error",
                format!(
                    "AWS Secrets Manager GetSecretValue returned HTTP {}",
                    res.status().as_u16()
                ),
            ));
        }

        let body = read_reqwest_bytes_limited(
            res,
            MAX_SECRET_RESPONSE_BYTES,
            deadline,
            "aws_secret_error",
        )
        .await?;
        let parsed: AwsSecretValueResponse = serde_json::from_slice(&body).map_err(|_| {
            cloud_auth_err(
                "aws_secret_error",
                "AWS Secrets Manager returned invalid JSON payload",
            )
        })?;
        let raw_secret = if let Some(s) = parsed.secret_string {
            s
        } else if let Some(b64) = parsed.secret_binary {
            let decoded = BASE64_STD.decode(b64.trim()).map_err(|_| {
                cloud_auth_err(
                    "aws_secret_error",
                    "AWS Secrets Manager returned invalid base64 SecretBinary",
                )
            })?;
            String::from_utf8(decoded).map_err(|_| {
                cloud_auth_err(
                    "aws_secret_error",
                    "AWS Secrets Manager SecretBinary was not valid UTF-8",
                )
            })?
        } else {
            return Err(cloud_auth_err(
                "aws_secret_error",
                "AWS Secrets Manager response contained neither SecretString nor SecretBinary",
            ));
        };

        let extracted = extract_secret_value(&raw_secret, json_key, "aws_secret_error")?;
        self.write_cached_secret(cache_key, extracted.clone()).await;
        Ok(extracted)
    }

    /// Fetch a secret string from Google Cloud Secret Manager (cached for 5 minutes).
    pub async fn fetch_gcp_secret(
        &self,
        resource: &str,
        json_key: Option<&str>,
    ) -> Result<String, HandlerError> {
        let cache_key = match json_key {
            Some(k) => format!("gcp:{resource}#{k}"),
            None => format!("gcp:{resource}"),
        };
        if let Some(hit) = self.read_cached_secret(&cache_key).await {
            return Ok(hit);
        }

        let _guard = self.secrets_refresh_lock.lock().await;
        if let Some(hit) = self.read_cached_secret(&cache_key).await {
            return Ok(hit);
        }

        let token = self
            .gcp_access_token(&[DEFAULT_GCP_ACCESS_SCOPE.to_owned()])
            .await?;

        let base = if let Some(override_url) = self.env_non_empty("GCP_SECRETMANAGER_ENDPOINT_URL")
        {
            validate_secure_outbound_url(&override_url, false, false)
                .map_err(|e| {
                    cloud_auth_err(
                        "gcp_secret_error",
                        format!("invalid GCP_SECRETMANAGER_ENDPOINT_URL: {e}"),
                    )
                })?
                .to_string()
        } else {
            "https://secretmanager.googleapis.com".to_owned()
        };
        let url = format!("{}/v1/{resource}:access", base.trim_end_matches('/'));

        let deadline = tokio::time::Instant::now() + CLOUD_HTTP_REQUEST_TIMEOUT;
        let res = send_bounded(
            self.http
                .get(&url)
                .header(http::header::ACCEPT, "application/json")
                .bearer_auth(&token),
            deadline,
            "gcp_secret_error",
        )
        .await?;
        if !res.status().is_success() {
            return Err(cloud_auth_err(
                "gcp_secret_error",
                format!("GCP Secret Manager returned HTTP {}", res.status().as_u16()),
            ));
        }

        let body = read_reqwest_bytes_limited(
            res,
            MAX_SECRET_RESPONSE_BYTES,
            deadline,
            "gcp_secret_error",
        )
        .await?;
        let parsed: GcpSecretVersionResponse = serde_json::from_slice(&body).map_err(|_| {
            cloud_auth_err(
                "gcp_secret_error",
                "GCP Secret Manager returned invalid JSON payload",
            )
        })?;
        let data_b64 = parsed.payload.and_then(|p| p.data).ok_or_else(|| {
            cloud_auth_err(
                "gcp_secret_error",
                "GCP Secret Manager response omitted payload.data",
            )
        })?;
        let decoded = BASE64_STD.decode(data_b64.trim()).map_err(|_| {
            cloud_auth_err(
                "gcp_secret_error",
                "GCP Secret Manager payload.data was not valid base64",
            )
        })?;
        let raw_secret = String::from_utf8(decoded).map_err(|_| {
            cloud_auth_err(
                "gcp_secret_error",
                "GCP Secret Manager secret bytes were not valid UTF-8",
            )
        })?;

        let extracted = extract_secret_value(&raw_secret, json_key, "gcp_secret_error")?;
        self.write_cached_secret(cache_key, extracted.clone()).await;
        Ok(extracted)
    }

    async fn read_cached_secret(&self, key: &str) -> Option<String> {
        let now = Instant::now();
        let guard = self.secrets_cache.read().await;
        guard
            .get(key)
            .filter(|entry| now.duration_since(entry.fetched_at) < self.secret_cache_ttl)
            .map(|entry| entry.value.clone())
    }

    async fn write_cached_secret(&self, key: String, value: String) {
        self.secrets_cache.write().await.insert(
            key,
            CachedSecret {
                value,
                fetched_at: Instant::now(),
            },
        );
    }
}

enum GcpTokenKind<'a> {
    Access(&'a str),
    Id(&'a str),
}

#[derive(Deserialize)]
struct GcpServiceAccountFile {
    #[serde(rename = "type")]
    cred_type: Option<String>,
    client_email: Option<String>,
    private_key: Option<String>,
    token_uri: Option<String>,
}

#[derive(Serialize)]
struct GcpJwtAssertionClaims<'a> {
    iss: &'a str,
    sub: &'a str,
    aud: &'a str,
    iat: u64,
    exp: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    scope: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    target_audience: Option<&'a str>,
}

#[derive(Deserialize)]
struct GcpTokenResponse {
    access_token: Option<String>,
    id_token: Option<String>,
    expires_in: Option<u64>,
}

#[derive(Deserialize)]
struct AwsSecretValueResponse {
    #[serde(rename = "SecretString")]
    secret_string: Option<String>,
    #[serde(rename = "SecretBinary")]
    secret_binary: Option<String>,
}

#[derive(Deserialize)]
struct GcpSecretVersionResponse {
    payload: Option<GcpSecretPayload>,
}

#[derive(Deserialize)]
struct GcpSecretPayload {
    data: Option<String>,
}

#[derive(Deserialize)]
struct AwsJsonCredentialsResponse {
    #[serde(rename = "AccessKeyId")]
    access_key_id: Option<String>,
    #[serde(rename = "SecretAccessKey")]
    secret_access_key: Option<String>,
    #[serde(rename = "Token")]
    token: Option<String>,
    #[serde(rename = "SessionToken")]
    session_token: Option<String>,
    #[serde(rename = "Expiration")]
    expiration: Option<String>,
}

fn build_cloud_http_client() -> anyhow::Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(CLOUD_HTTP_CONNECT_TIMEOUT)
        .timeout(CLOUD_HTTP_REQUEST_TIMEOUT)
        .build()?)
}

async fn send_bounded(
    req: reqwest::RequestBuilder,
    deadline: tokio::time::Instant,
    code: &'static str,
) -> Result<reqwest::Response, HandlerError> {
    tokio::time::timeout_at(deadline, req.send())
        .await
        .map_err(|_| {
            HandlerError::new(
                StatusCode::GATEWAY_TIMEOUT,
                code,
                "cloud identity endpoint timed out",
            )
        })?
        .map_err(|e| {
            let sanitized = e.without_url();
            eprintln!("cloud identity request error: {sanitized}");
            cloud_auth_err(code, "cloud identity endpoint request failed")
        })
}

fn cloud_auth_err(code: &'static str, msg: impl Into<String>) -> HandlerError {
    HandlerError::new(StatusCode::BAD_GATEWAY, code, msg)
}

fn redact_key_id(akid: &str) -> String {
    if akid.len() <= 4 {
        "[REDACTED]".to_owned()
    } else {
        format!("{}***", &akid[..4])
    }
}

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn read_bounded_utf8_file(path: &Path, label: &str) -> Result<String, HandlerError> {
    use std::io::Read as _;
    let file = std::fs::File::open(path).map_err(|_| {
        cloud_auth_err("cloud_credentials_error", format!("failed opening {label}"))
    })?;
    let mut buf = Vec::new();
    file.take(MAX_LOCAL_CREDENTIAL_FILE_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|_| {
            cloud_auth_err("cloud_credentials_error", format!("failed reading {label}"))
        })?;
    if buf.is_empty() || buf.len() > MAX_LOCAL_CREDENTIAL_FILE_BYTES {
        return Err(cloud_auth_err(
            "cloud_credentials_error",
            format!("{label} is empty or exceeds {MAX_LOCAL_CREDENTIAL_FILE_BYTES} bytes"),
        ));
    }
    let text = String::from_utf8(buf).map_err(|_| {
        cloud_auth_err(
            "cloud_credentials_error",
            format!("{label} is not valid UTF-8"),
        )
    })?;
    Ok(text.trim().to_owned())
}

fn validate_aws_region(region: &str) -> Result<(), HandlerError> {
    if region.is_empty()
        || region.len() > 64
        || !region
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(cloud_auth_err(
            "aws_credentials_error",
            format!("invalid AWS region `{region}`"),
        ));
    }
    Ok(())
}

/// Extract AWS region from a Secrets Manager ARN (`arn:<partition>:secretsmanager:<region>:<account>:secret:<name>`).
pub(crate) fn extract_aws_arn_region(secret_id: &str) -> Option<&str> {
    let mut parts = secret_id.split(':');
    let arn = parts.next()?;
    let _partition = parts.next()?;
    let service = parts.next()?;
    let region = parts.next()?;
    if arn == "arn" && service == "secretsmanager" && !region.is_empty() {
        Some(region)
    } else {
        None
    }
}

fn validate_aws_container_credentials_url(raw: &str) -> Result<reqwest::Url, HandlerError> {
    let parsed = reqwest::Url::parse(raw.trim()).map_err(|e| {
        cloud_auth_err(
            "aws_credentials_error",
            format!("invalid AWS container credentials URI: {e}"),
        )
    })?;
    if !parsed.username().is_empty() || parsed.password().is_some() || parsed.fragment().is_some() {
        return Err(cloud_auth_err(
            "aws_credentials_error",
            "AWS container credentials URI must not contain userinfo or fragments",
        ));
    }
    if parsed.scheme() == "https" {
        return Ok(parsed);
    }
    if parsed.scheme() != "http" {
        return Err(cloud_auth_err(
            "aws_credentials_error",
            "AWS container credentials URI must use http or https",
        ));
    }
    let allowed_plain_http = match parsed.host() {
        Some(url::Host::Ipv4(v4)) => {
            v4.is_loopback()
                || v4 == std::net::Ipv4Addr::new(169, 254, 170, 2)
                || v4 == std::net::Ipv4Addr::new(169, 254, 170, 23)
        }
        Some(url::Host::Ipv6(v6)) => {
            v6.is_loopback() || v6 == "fd00:ec2::23".parse::<std::net::Ipv6Addr>().unwrap()
        }
        Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        None => false,
    };
    if !allowed_plain_http {
        return Err(cloud_auth_err(
            "aws_credentials_error",
            "plain HTTP AWS container credentials URI is only permitted on loopback or ECS/EKS Pod Identity addresses",
        ));
    }
    Ok(parsed)
}

fn validate_ip_metadata_endpoint(raw: &str, env_name: &str) -> Result<String, HandlerError> {
    let parsed = reqwest::Url::parse(raw.trim()).map_err(|e| {
        cloud_auth_err(
            "cloud_credentials_error",
            format!("invalid {env_name} URL: {e}"),
        )
    })?;
    if !matches!(parsed.scheme(), "http" | "https")
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(cloud_auth_err(
            "cloud_credentials_error",
            format!("{env_name} must be a bare http:// or https:// IP endpoint"),
        ));
    }
    let host_ok = match parsed.host() {
        Some(url::Host::Ipv4(_)) | Some(url::Host::Ipv6(_)) => true,
        Some(url::Host::Domain(d)) => {
            let lower = d.trim_end_matches('.').to_ascii_lowercase();
            lower == "localhost"
                || (env_name == "GCE_METADATA_HOST" && lower == "metadata.google.internal")
        }
        None => false,
    };
    if !host_ok {
        return Err(cloud_auth_err(
            "cloud_credentials_error",
            format!("{env_name} must be an IP address (or localhost)"),
        ));
    }
    Ok(parsed.as_str().trim_end_matches('/').to_owned())
}

fn parse_aws_json_credentials(body: &[u8]) -> Result<AwsCredentials, HandlerError> {
    let parsed: AwsJsonCredentialsResponse = serde_json::from_slice(body).map_err(|_| {
        cloud_auth_err(
            "aws_credentials_error",
            "AWS credential endpoint returned invalid JSON",
        )
    })?;
    let access_key_id = parsed
        .access_key_id
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            cloud_auth_err(
                "aws_credentials_error",
                "AWS credential response missing AccessKeyId",
            )
        })?;
    let secret_access_key = parsed
        .secret_access_key
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            cloud_auth_err(
                "aws_credentials_error",
                "AWS credential response missing SecretAccessKey",
            )
        })?;
    let session_token = parsed
        .token
        .or(parsed.session_token)
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let expires_at_sec = parsed
        .expiration
        .as_deref()
        .and_then(parse_rfc3339_utc_secs)
        .or_else(|| Some(now_epoch_secs().saturating_add(DEFAULT_CREDENTIAL_TTL_SECS)));

    Ok(AwsCredentials {
        access_key_id,
        secret_access_key,
        session_token,
        expires_at_sec,
    })
}

fn parse_aws_sts_credentials(body: &[u8]) -> Result<AwsCredentials, HandlerError> {
    let text = std::str::from_utf8(body).map_err(|_| {
        cloud_auth_err(
            "aws_credentials_error",
            "AWS STS response was not valid UTF-8",
        )
    })?;
    let trimmed = text.trim_start();
    if trimmed.starts_with('{') {
        // Support JSON STS responses when proxied or mocked in tests
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed)
            && let Some(creds) = val
                .pointer("/AssumeRoleWithWebIdentityResponse/AssumeRoleWithWebIdentityResult/Credentials")
                .or_else(|| val.get("Credentials"))
        {
            let bytes = serde_json::to_vec(creds).unwrap_or_default();
            return parse_aws_json_credentials(&bytes);
        }
    }

    let creds_block = extract_xml_tag(trimmed, "Credentials").unwrap_or(trimmed);
    let access_key_id = extract_xml_tag(creds_block, "AccessKeyId")
        .map(unescape_xml_entities)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| {
            cloud_auth_err(
                "aws_credentials_error",
                "AWS STS response missing <AccessKeyId>",
            )
        })?;
    let secret_access_key = extract_xml_tag(creds_block, "SecretAccessKey")
        .map(unescape_xml_entities)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| {
            cloud_auth_err(
                "aws_credentials_error",
                "AWS STS response missing <SecretAccessKey>",
            )
        })?;
    let session_token = extract_xml_tag(creds_block, "SessionToken")
        .map(unescape_xml_entities)
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let expires_at_sec = extract_xml_tag(creds_block, "Expiration")
        .and_then(|s| parse_rfc3339_utc_secs(s.trim()))
        .or_else(|| Some(now_epoch_secs().saturating_add(DEFAULT_CREDENTIAL_TTL_SECS)));

    Ok(AwsCredentials {
        access_key_id: access_key_id.trim().to_owned(),
        secret_access_key: secret_access_key.trim().to_owned(),
        session_token,
        expires_at_sec,
    })
}

fn extract_xml_tag<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let rest = &xml[start..];
    let end = rest.find(&close)?;
    Some(&rest[..end])
}

fn unescape_xml_entities(input: &str) -> String {
    input
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

fn extract_secret_value(
    raw: &str,
    json_key: Option<&str>,
    err_code: &'static str,
) -> Result<String, HandlerError> {
    let trimmed = raw
        .strip_suffix("\r\n")
        .or_else(|| raw.strip_suffix('\n'))
        .unwrap_or(raw);
    let value = if let Some(field) = json_key {
        let obj: serde_json::Value = serde_json::from_str(trimmed).map_err(|_| {
            cloud_auth_err(
                err_code,
                format!("cloud secret payload is not valid JSON for key `#{field}`"),
            )
        })?;
        let Some(selected) = obj.as_object().and_then(|m| m.get(field)) else {
            return Err(cloud_auth_err(
                err_code,
                format!("cloud secret JSON object does not contain key `{field}`"),
            ));
        };
        let Some(text) = selected.as_str() else {
            return Err(cloud_auth_err(
                err_code,
                format!("cloud secret JSON key `{field}` must be a string"),
            ));
        };
        text.to_owned()
    } else {
        trimmed.to_owned()
    };

    if value.is_empty() {
        return Err(cloud_auth_err(err_code, "resolved cloud secret is empty"));
    }
    Ok(value)
}

fn extract_jwt_exp_unverified(token: &str) -> Option<u64> {
    let payload_b64 = token.split('.').nth(1)?;
    let decoded = URL_SAFE_NO_PAD.decode(payload_b64).ok()?;
    let claims: serde_json::Value = serde_json::from_slice(&decoded).ok()?;
    claims.get("exp").and_then(serde_json::Value::as_u64)
}

/// Parse RFC 3339 timestamps (`YYYY-MM-DDTHH:MM:SS[.fff](Z|+HH:MM|-HH:MM)`) into Unix seconds.
pub(crate) fn parse_rfc3339_utc_secs(raw: &str) -> Option<u64> {
    let s = raw.trim();
    if s.len() < 20 {
        return None;
    }
    let bytes = s.as_bytes();
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || !matches!(bytes[10], b'T' | b't' | b' ')
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return None;
    }
    let year: i64 = s[0..4].parse().ok()?;
    let month: u32 = s[5..7].parse().ok()?;
    let day: u32 = s[8..10].parse().ok()?;
    let hour: u64 = s[11..13].parse().ok()?;
    let minute: u64 = s[14..16].parse().ok()?;
    let second: u64 = s[17..19].parse().ok()?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }

    let mut rest = &s[19..];
    if let Some(after_dot) = rest.strip_prefix('.') {
        let frac_len = after_dot.bytes().take_while(|b| b.is_ascii_digit()).count();
        if frac_len == 0 {
            return None;
        }
        rest = &after_dot[frac_len..];
    }

    let offset_secs: i64 = if rest.eq_ignore_ascii_case("Z") {
        0
    } else if rest.len() == 6
        && matches!(rest.as_bytes()[0], b'+' | b'-')
        && rest.as_bytes()[3] == b':'
    {
        let sign: i64 = if rest.as_bytes()[0] == b'+' { 1 } else { -1 };
        let oh: i64 = rest[1..3].parse().ok()?;
        let om: i64 = rest[4..6].parse().ok()?;
        if oh > 23 || om > 59 {
            return None;
        }
        sign * (oh * 3600 + om * 60)
    } else {
        return None;
    };

    let days = days_from_civil(year, month, day);
    let secs = days
        .checked_mul(86_400)?
        .checked_add((hour * 3600 + minute * 60 + second) as i64)?
        .checked_sub(offset_secs)?;
    u64::try_from(secs).ok()
}

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = month as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + (day as u64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

/// Ensure the target host URL is HTTPS (or loopback HTTP for tests) before attaching cloud identity tokens.
pub fn ensure_tls_for_cloud_identity(url_str: &str) -> Result<(), HandlerError> {
    let parsed = reqwest::Url::parse(url_str).map_err(|_| {
        HandlerError::new(
            StatusCode::BAD_REQUEST,
            "invalid_upstream_url",
            "invalid upstream URL for cloud identity signing",
        )
    })?;
    if parsed.scheme() == "https" {
        return Ok(());
    }
    let is_loopback = match parsed.host() {
        Some(url::Host::Ipv4(v4)) => v4.is_loopback(),
        Some(url::Host::Ipv6(v6)) => v6.is_loopback(),
        Some(url::Host::Domain(d)) => {
            let lower = d.trim_end_matches('.').to_ascii_lowercase();
            lower == "localhost" || lower.ends_with(".localhost")
        }
        None => false,
    };
    if is_loopback {
        return Ok(());
    }
    Err(HandlerError::new(
        StatusCode::FORBIDDEN,
        "tls_required",
        "cloud identity credentials may only be sent over https://",
    ))
}

#[allow(dead_code)]
fn _assert_ip_import(_: IpAddr) {}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::extract::State;
    use axum::routing::{get, post, put};
    use axum::{Form, Json, Router};

    use super::*;

    struct TempFileGuard(std::path::PathBuf);
    impl Drop for TempFileGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    #[test]
    fn parses_rfc3339_and_extracts_arn_region() {
        assert_eq!(parse_rfc3339_utc_secs("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            parse_rfc3339_utc_secs("2026-12-29T12:30:45.500Z"),
            Some(1_798_547_445)
        );
        assert_eq!(
            parse_rfc3339_utc_secs("2026-12-29T14:30:45+02:00"),
            Some(1_798_547_445)
        );
        assert_eq!(
            extract_aws_arn_region(
                "arn:aws:secretsmanager:eu-west-1:123456789012:secret:prod/db-AbCdEf"
            ),
            Some("eu-west-1")
        );
        assert_eq!(extract_aws_arn_region("prod/db"), None);
    }

    #[tokio::test]
    async fn resolves_aws_imds_v2_and_fetches_cached_aws_secret_json_key() {
        let secret_hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&secret_hits);

        let app = Router::new()
            .route(
                "/latest/api/token",
                put(|headers: HeaderMap| async move {
                    assert_eq!(
                        headers
                            .get("x-aws-ec2-metadata-token-ttl-seconds")
                            .and_then(|v| v.to_str().ok()),
                        Some("21600")
                    );
                    "imds-tok-123"
                }),
            )
            .route(
                "/latest/meta-data/iam/security-credentials/",
                get(|headers: HeaderMap| async move {
                    assert_eq!(
                        headers
                            .get("x-aws-ec2-metadata-token")
                            .and_then(|v| v.to_str().ok()),
                        Some("imds-tok-123")
                    );
                    "tacive-vpc-role\n"
                }),
            )
            .route(
                "/latest/meta-data/iam/security-credentials/tacive-vpc-role",
                get(|headers: HeaderMap| async move {
                    assert_eq!(
                        headers
                            .get("x-aws-ec2-metadata-token")
                            .and_then(|v| v.to_str().ok()),
                        Some("imds-tok-123")
                    );
                    Json(serde_json::json!({
                        "AccessKeyId": "ASIATESTKEY123",
                        "SecretAccessKey": "test-secret-access-key",
                        "Token": "test-session-token",
                        "Expiration": "2099-01-01T00:00:00Z"
                    }))
                }),
            )
            .route(
                "/",
                post(
                    move |State(hits): State<Arc<AtomicUsize>>,
                          headers: HeaderMap,
                          raw_body: bytes::Bytes| async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        assert_eq!(
                            headers
                                .get(http::header::CONTENT_TYPE)
                                .and_then(|v| v.to_str().ok()),
                            Some("application/x-amz-json-1.1")
                        );
                        assert_eq!(
                            headers.get("x-amz-target").and_then(|v| v.to_str().ok()),
                            Some("secretsmanager.GetSecretValue")
                        );
                        let auth = headers
                            .get(http::header::AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        assert!(auth.starts_with("AWS4-HMAC-SHA256 Credential=ASIATESTKEY123/"));
                        assert!(auth.contains("/us-west-2/secretsmanager/aws4_request"));
                        assert_eq!(
                            headers
                                .get("x-amz-security-token")
                                .and_then(|v| v.to_str().ok()),
                            Some("test-session-token")
                        );
                        let body: serde_json::Value =
                            serde_json::from_slice(&raw_body).expect("valid JSON body");
                        assert_eq!(body["SecretId"], "prod/stripe");
                        Json(serde_json::json!({
                            "SecretString": r#"{"api_key":"sk_live_from_aws_sm","other":"x"}"#
                        }))
                    },
                ),
            )
            .with_state(hits_clone);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let env = HashMap::from([
            (
                "AWS_EC2_METADATA_SERVICE_ENDPOINT".to_owned(),
                format!("http://{addr}"),
            ),
            (
                "AWS_SECRETSMANAGER_ENDPOINT_URL".to_owned(),
                format!("http://{addr}/"),
            ),
            ("AWS_REGION".to_owned(), "us-west-2".to_owned()),
        ]);
        let rt = CloudIdentityRuntime::with_env(env);

        let val1 = rt
            .fetch_aws_secret("prod/stripe", Some("api_key"))
            .await
            .unwrap();
        let val2 = rt
            .fetch_aws_secret("prod/stripe", Some("api_key"))
            .await
            .unwrap();
        assert_eq!(val1, "sk_live_from_aws_sm");
        assert_eq!(val2, "sk_live_from_aws_sm");
        // Second call hit the 5-minute secret cache
        assert_eq!(secret_hits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn resolves_aws_irsa_web_identity_xml_credentials() {
        let dir = std::env::temp_dir();
        let token_path = dir.join(format!("tacive-irsa-{}.jwt", uuid::Uuid::new_v4()));
        let _guard = TempFileGuard(token_path.clone());
        std::fs::write(&token_path, "k8s-projected-sa-jwt\n").unwrap();

        let app = Router::new().route(
            "/",
            post(|Form(params): Form<HashMap<String, String>>| async move {
                assert_eq!(
                    params.get("Action").map(String::as_str),
                    Some("AssumeRoleWithWebIdentity")
                );
                assert_eq!(
                    params.get("RoleArn").map(String::as_str),
                    Some("arn:aws:iam::123456789012:role/tacive-tunnel")
                );
                assert_eq!(
                    params.get("WebIdentityToken").map(String::as_str),
                    Some("k8s-projected-sa-jwt")
                );
                r#"<AssumeRoleWithWebIdentityResponse>
                    <AssumeRoleWithWebIdentityResult>
                        <Credentials>
                            <AccessKeyId>ASIAIRSA999</AccessKeyId>
                            <SecretAccessKey>irsa-secret&amp;key</SecretAccessKey>
                            <SessionToken>irsa-session-tok</SessionToken>
                            <Expiration>2099-01-01T00:00:00Z</Expiration>
                        </Credentials>
                    </AssumeRoleWithWebIdentityResult>
                </AssumeRoleWithWebIdentityResponse>"#
            }),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let env = HashMap::from([
            (
                "AWS_WEB_IDENTITY_TOKEN_FILE".to_owned(),
                token_path.display().to_string(),
            ),
            (
                "AWS_ROLE_ARN".to_owned(),
                "arn:aws:iam::123456789012:role/tacive-tunnel".to_owned(),
            ),
            ("AWS_STS_ENDPOINT_URL".to_owned(), format!("http://{addr}/")),
        ]);
        let rt = CloudIdentityRuntime::with_env(env);
        let creds = rt.aws_credentials().await.unwrap();
        assert_eq!(creds.access_key_id, "ASIAIRSA999");
        assert_eq!(creds.secret_access_key, "irsa-secret&key");
        assert_eq!(creds.session_token.as_deref(), Some("irsa-session-tok"));
    }

    #[tokio::test]
    async fn resolves_gcp_metadata_tokens_and_gcp_secret_manager() {
        let app = Router::new()
            .route(
                "/computeMetadata/v1/instance/service-accounts/default/token",
                get(|headers: HeaderMap| async move {
                    assert_eq!(
                        headers.get("metadata-flavor").and_then(|v| v.to_str().ok()),
                        Some("Google")
                    );
                    Json(serde_json::json!({
                        "access_token": "ya29.gcp-workload-tok",
                        "expires_in": 3600
                    }))
                }),
            )
            .route(
                "/computeMetadata/v1/instance/service-accounts/default/identity",
                get(|headers: HeaderMap| async move {
                    assert_eq!(
                        headers.get("metadata-flavor").and_then(|v| v.to_str().ok()),
                        Some("Google")
                    );
                    let hdr = URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256"}"#);
                    let pay = URL_SAFE_NO_PAD
                        .encode(br#"{"exp":4070908800,"aud":"https://svc.internal"}"#);
                    format!("{hdr}.{pay}.sig")
                }),
            )
            .route(
                "/v1/projects/my-proj/secrets/db-pass/versions/latest:access",
                get(|headers: HeaderMap| async move {
                    assert_eq!(
                        headers
                            .get(http::header::AUTHORIZATION)
                            .and_then(|v| v.to_str().ok()),
                        Some("Bearer ya29.gcp-workload-tok")
                    );
                    Json(serde_json::json!({
                        "payload": {
                            "data": BASE64_STD.encode(b"super-secret-pg-pass\n")
                        }
                    }))
                }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let env = HashMap::from([
            ("GCE_METADATA_HOST".to_owned(), addr.to_string()),
            (
                "GCP_SECRETMANAGER_ENDPOINT_URL".to_owned(),
                format!("http://{addr}"),
            ),
        ]);
        let rt = CloudIdentityRuntime::with_env(env);

        let access = rt.gcp_access_token(&[]).await.unwrap();
        assert_eq!(access, "ya29.gcp-workload-tok");

        let id_tok = rt.gcp_id_token("https://svc.internal").await.unwrap();
        assert!(id_tok.ends_with(".sig"));

        let secret = rt
            .fetch_gcp_secret("projects/my-proj/secrets/db-pass/versions/latest", None)
            .await
            .unwrap();
        assert_eq!(secret, "super-secret-pg-pass");
    }
}
