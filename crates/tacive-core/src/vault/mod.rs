//! Encrypted credential Vault with single-flight OAuth2 / LWA token refresh.

pub mod sealer;
pub mod store;

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use http::StatusCode;
use serde::{Deserialize, Serialize};
use tacive_sdk::{HandlerError, TokenExchangeMetadata};
use tokio::sync::{Mutex, RwLock};

pub use sealer::{SealedBlob, SecretSealer};
pub use store::{FileVaultStore, MemoryVaultStore, VaultLockGuard, VaultStore};

const EXPIRY_SKEW_SEC: u64 = 60;
const OAUTH2_TOKEN_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_OAUTH2_RESPONSE_BYTES: usize = 256 * 1024;

/// Stored OAuth 2.0 / Amazon LWA grant sealed inside the [`Vault`].
#[derive(Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct OAuth2Grant {
    #[serde(default)]
    pub token_url: String,
    #[serde(default)]
    pub client_id: String,
    #[serde(default)]
    pub client_secret: Option<String>,
    #[serde(default)]
    pub refresh_token: Option<String>,
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(default)]
    pub access_token: Option<String>,
    #[serde(default)]
    pub expires_at_sec: Option<u64>,
    #[serde(default)]
    pub grant_type: Option<String>,
    #[serde(default)]
    pub extra_params: BTreeMap<String, String>,
}

impl std::fmt::Debug for OAuth2Grant {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OAuth2Grant")
            .field("token_url", &self.token_url)
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("scope", &self.scope)
            .field(
                "access_token",
                &self.access_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("expires_at_sec", &self.expires_at_sec)
            .field("grant_type", &self.grant_type)
            .field("extra_params", &"[REDACTED]")
            .finish()
    }
}

impl OAuth2Grant {
    pub fn is_refreshable(&self) -> bool {
        !self.token_url.trim().is_empty()
            && (self
                .refresh_token
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
                || self.grant_type.as_deref() == Some("client_credentials"))
    }
}

#[derive(Clone)]
struct CachedToken {
    access_token: String,
    expires_at_sec: Option<u64>,
}

impl CachedToken {
    fn is_fresh(&self, now_sec: u64) -> bool {
        self.expires_at_sec
            .is_none_or(|exp| now_sec.saturating_add(EXPIRY_SKEW_SEC) < exp)
    }
}

#[derive(Deserialize)]
struct TokenEndpointResponse {
    access_token: String,
    #[serde(default)]
    expires_in: Option<u64>,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    scope: Option<String>,
}

/// Input parameters for redeeming an OAuth 2.0 authorization code into a sealed [`OAuth2Grant`].
#[derive(Clone)]
pub struct CodeExchangeParams {
    pub source_id: String,
    pub subject: Option<String>,
    pub token_url: String,
    pub client_id: String,
    pub client_secret: Option<String>,
    pub code: String,
    pub redirect_uri: String,
    pub code_verifier: Option<String>,
    pub scope: Option<String>,
    pub extra_params: BTreeMap<String, String>,
}

impl std::fmt::Debug for CodeExchangeParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CodeExchangeParams")
            .field("source_id", &self.source_id)
            .field("subject", &self.subject)
            .field("token_url", &self.token_url)
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("code", &"[REDACTED]")
            .field("redirect_uri", &self.redirect_uri)
            .field(
                "code_verifier",
                &self.code_verifier.as_ref().map(|_| "[REDACTED]"),
            )
            .field("scope", &self.scope)
            .field("extra_params", &"[REDACTED]")
            .finish()
    }
}

/// Encrypted credential store and single-flight OAuth2 token manager.
pub struct Vault {
    sealer: SecretSealer,
    store: Arc<dyn VaultStore>,
    http: reqwest::Client,
    token_cache: RwLock<HashMap<String, CachedToken>>,
    locks: std::sync::Mutex<HashMap<String, Arc<Mutex<()>>>>,
    secret_ref_resolver: Option<Arc<crate::tunnel::SecretRefResolver>>,
}

impl Vault {
    pub fn new(sealer: SecretSealer, store: Arc<dyn VaultStore>, http: reqwest::Client) -> Self {
        Self {
            sealer,
            store,
            http,
            token_cache: RwLock::new(HashMap::new()),
            locks: std::sync::Mutex::new(HashMap::new()),
            secret_ref_resolver: None,
        }
    }

    /// Opt in to resolving `env:`, `file:`, `aws-secretsmanager:`, and `gcp-secretmanager:`
    /// references on demand when reading secrets from this Vault.
    ///
    /// Multi-tenant servers MUST leave this unset (`None`) so tenant-supplied secret values
    /// are never resolved against the host environment or host cloud IAM identity.
    pub fn with_secret_ref_resolver(
        mut self,
        resolver: Arc<crate::tunnel::SecretRefResolver>,
    ) -> Self {
        self.secret_ref_resolver = Some(resolver);
        self
    }

    pub fn ephemeral(http: reqwest::Client) -> anyhow::Result<Self> {
        Ok(Self::new(
            SecretSealer::ephemeral()?,
            Arc::new(MemoryVaultStore::default()),
            http,
        ))
    }

    pub fn sealer(&self) -> &SecretSealer {
        &self.sealer
    }

    pub fn store(&self) -> &Arc<dyn VaultStore> {
        &self.store
    }

    pub async fn put_secret(
        &self,
        source_id: &str,
        secret: &serde_json::Value,
    ) -> anyhow::Result<()> {
        let key = secret_key(source_id);
        let blob = self.sealer.seal_json(&key, secret)?;
        self.store.put(&key, blob).await
    }

    pub async fn get_secret(
        &self,
        source_id: &str,
    ) -> Result<Option<serde_json::Value>, HandlerError> {
        let key = secret_key(source_id);
        let Some(blob) = self.store.get(&key).await.map_err(vault_io_err)? else {
            return Ok(None);
        };
        let value = self
            .sealer
            .unseal_json(&key, &blob)
            .map_err(vault_crypto_err)?;
        if let Some(resolver) = &self.secret_ref_resolver
            && crate::tunnel::has_secret_refs(&value)
        {
            let resolved = resolver.resolve_value(&value).await.map_err(|err| {
                HandlerError::new(
                    StatusCode::BAD_GATEWAY,
                    "secret_ref_error",
                    err.safe_message(),
                )
            })?;
            return Ok(Some(resolved));
        }
        Ok(Some(value))
    }

    pub async fn put_oauth2_grant(
        &self,
        source_id: &str,
        subject: Option<&str>,
        grant: &OAuth2Grant,
    ) -> anyhow::Result<()> {
        let key = oauth2_key(source_id, subject);
        let key_lock = self.key_lock(&key);
        let _guard = key_lock.lock().await;
        let dist_lock = self.store.acquire_lock(&key).await?;

        let blob = self.sealer.seal_json(&key, grant)?;
        self.store.put(&key, blob).await?;

        let mut cache = self.token_cache.write().await;
        if let Some(tok) = grant
            .access_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            cache.insert(
                key,
                CachedToken {
                    access_token: tok.to_owned(),
                    expires_at_sec: grant.expires_at_sec,
                },
            );
        } else {
            cache.remove(&key);
        }
        drop(cache);

        if let Some(lock) = dist_lock {
            let _ = lock.release().await;
        }
        Ok(())
    }

    pub async fn get_oauth2_grant(
        &self,
        source_id: &str,
        subject: Option<&str>,
    ) -> anyhow::Result<Option<OAuth2Grant>> {
        let key = oauth2_key(source_id, subject);
        let Some(blob) = self.store.get(&key).await? else {
            return Ok(None);
        };
        Ok(Some(self.sealer.unseal_json(&key, &blob)?))
    }

    pub async fn delete_source(&self, source_id: &str) -> anyhow::Result<()> {
        let s_key = secret_key(source_id);
        self.store.delete(&s_key).await?;
        self.delete_oauth2_grants(source_id).await?;
        Ok(())
    }

    pub async fn delete_secret(&self, source_id: &str) -> anyhow::Result<()> {
        let s_key = secret_key(source_id);
        self.store.delete(&s_key).await
    }

    pub async fn delete_oauth2_grants(&self, source_id: &str) -> anyhow::Result<()> {
        let o_prefix = format!("oauth2:{source_id}:");
        self.store.delete_prefix(&o_prefix).await?;
        self.token_cache
            .write()
            .await
            .retain(|k, _| !k.starts_with(&o_prefix));
        self.locks
            .lock()
            .unwrap()
            .retain(|k, _| !k.starts_with(&o_prefix));
        Ok(())
    }

    /// Return a valid OAuth2 access token for `(source_id, subject)`.
    ///
    /// Concurrent callers arriving while a token is expired coalesce behind a
    /// single-flight per-key lock so the upstream token endpoint is hit once.
    pub async fn oauth2_token(
        &self,
        source_id: &str,
        subject: Option<&str>,
    ) -> Result<String, HandlerError> {
        let now_sec = now_sec();
        let requested_key = oauth2_key(source_id, subject);

        if let Some(tok) = self.read_cached_fresh(&requested_key, now_sec).await {
            return Ok(tok);
        }

        // Resolve effective key (requested subject or fallback to `_default`)
        let effective_key = if subject.is_some()
            && self
                .store
                .get(&requested_key)
                .await
                .map_err(vault_io_err)?
                .is_some()
        {
            requested_key
        } else {
            let fallback = oauth2_key(source_id, None);
            if fallback != requested_key
                && let Some(tok) = self.read_cached_fresh(&fallback, now_sec).await
            {
                return Ok(tok);
            }
            fallback
        };

        let key_lock = self.key_lock(&effective_key);
        let _guard = key_lock.lock().await;

        let now_sec = now_sec_fresh();
        if let Some(tok) = self.read_cached_fresh(&effective_key, now_sec).await {
            return Ok(tok);
        }

        let dist_lock = self
            .store
            .acquire_lock(&effective_key)
            .await
            .map_err(vault_io_err)?;

        let Some(blob) = self.store.get(&effective_key).await.map_err(vault_io_err)? else {
            if let Some(lock) = dist_lock {
                let _ = lock.release().await;
            }
            return Err(HandlerError::new(
                StatusCode::BAD_GATEWAY,
                "oauth2_token_missing",
                "source has no configured OAuth2 grant",
            ));
        };

        let mut grant: OAuth2Grant = self
            .sealer
            .unseal_json(&effective_key, &blob)
            .map_err(vault_crypto_err)?;

        let now_sec = now_sec_fresh();
        if let Some(tok) = grant
            .access_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && grant
                .expires_at_sec
                .is_none_or(|exp| now_sec.saturating_add(EXPIRY_SKEW_SEC) < exp)
        {
            let access = tok.to_owned();
            self.token_cache.write().await.insert(
                effective_key,
                CachedToken {
                    access_token: access.clone(),
                    expires_at_sec: grant.expires_at_sec,
                },
            );
            if let Some(lock) = dist_lock {
                let _ = lock.release().await;
            }
            return Ok(access);
        }

        if !grant.is_refreshable() {
            if let Some(lock) = dist_lock {
                let _ = lock.release().await;
            }
            return Err(HandlerError::new(
                StatusCode::BAD_GATEWAY,
                "oauth2_token_expired",
                "source OAuth2 access token is missing or expired and cannot be refreshed",
            ));
        }

        let token_res = self.exchange_refresh(&grant).await?;
        let refreshed_at = now_sec_fresh();
        let expires_at_sec = token_res
            .expires_in
            .map(|secs| refreshed_at.saturating_add(secs));

        grant.access_token = Some(token_res.access_token.clone());
        grant.expires_at_sec = expires_at_sec;
        if let Some(new_refresh) = token_res
            .refresh_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            grant.refresh_token = Some(new_refresh.to_owned());
        }
        if let Some(new_scope) = token_res
            .scope
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            grant.scope = Some(new_scope.to_owned());
        }

        let sealed = self
            .sealer
            .seal_json(&effective_key, &grant)
            .map_err(vault_crypto_err)?;
        self.store
            .put(&effective_key, sealed)
            .await
            .map_err(vault_io_err)?;

        self.token_cache.write().await.insert(
            effective_key,
            CachedToken {
                access_token: token_res.access_token.clone(),
                expires_at_sec,
            },
        );

        if let Some(lock) = dist_lock {
            let _ = lock.release().await;
        }
        Ok(token_res.access_token)
    }

    /// Clear any cached/stored `access_token` for `(source_id, subject)` after
    /// an upstream 401. Returns `true` if a refreshable grant can mint a new one.
    pub async fn invalidate_oauth2_token(&self, source_id: &str, subject: Option<&str>) -> bool {
        let requested_key = oauth2_key(source_id, subject);
        let fallback_key = oauth2_key(source_id, None);
        let effective_key = if subject.is_some()
            && self
                .store
                .get(&requested_key)
                .await
                .ok()
                .flatten()
                .is_some()
        {
            requested_key
        } else {
            fallback_key
        };

        let key_lock = self.key_lock(&effective_key);
        let _guard = key_lock.lock().await;
        let dist_lock = self.store.acquire_lock(&effective_key).await.ok().flatten();

        self.token_cache.write().await.remove(&effective_key);

        let Ok(Some(blob)) = self.store.get(&effective_key).await else {
            if let Some(lock) = dist_lock {
                let _ = lock.release().await;
            }
            return false;
        };
        let Ok(mut grant) = self
            .sealer
            .unseal_json::<OAuth2Grant>(&effective_key, &blob)
        else {
            if let Some(lock) = dist_lock {
                let _ = lock.release().await;
            }
            return false;
        };

        if !grant.is_refreshable() {
            if let Some(lock) = dist_lock {
                let _ = lock.release().await;
            }
            return false;
        }

        grant.access_token = None;
        grant.expires_at_sec = None;
        if let Ok(sealed) = self.sealer.seal_json(&effective_key, &grant) {
            let _ = self.store.put(&effective_key, sealed).await;
        }
        if let Some(lock) = dist_lock {
            let _ = lock.release().await;
        }
        true
    }

    async fn read_cached_fresh(&self, key: &str, now_sec: u64) -> Option<String> {
        let guard = self.token_cache.read().await;
        guard
            .get(key)
            .filter(|c| c.is_fresh(now_sec))
            .map(|c| c.access_token.clone())
    }

    fn key_lock(&self, key: &str) -> Arc<Mutex<()>> {
        let mut guard = self.locks.lock().unwrap();
        Arc::clone(
            guard
                .entry(key.to_owned())
                .or_insert_with(|| Arc::new(Mutex::new(()))),
        )
    }

    /// Exchange an OAuth 2.0 authorization code at `params.token_url`, seal
    /// the resulting [`OAuth2Grant`] into the Vault, and return only non-secret
    /// [`TokenExchangeMetadata`] for [`tacive_sdk::Connector::on_connected`].
    pub async fn exchange_authorization_code(
        &self,
        params: CodeExchangeParams,
    ) -> Result<TokenExchangeMetadata, HandlerError> {
        let mut form = vec![
            ("grant_type".to_owned(), "authorization_code".to_owned()),
            ("code".to_owned(), params.code),
            ("redirect_uri".to_owned(), params.redirect_uri),
        ];
        if !params.client_id.trim().is_empty() {
            form.push(("client_id".to_owned(), params.client_id.clone()));
        }
        if let Some(secret) = params
            .client_secret
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            form.push(("client_secret".to_owned(), secret.to_owned()));
        }
        if let Some(verifier) = params
            .code_verifier
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            form.push(("code_verifier".to_owned(), verifier.to_owned()));
        }
        for (k, v) in &params.extra_params {
            form.push((k.clone(), v.clone()));
        }

        let json_val = self
            .post_token_form(&params.token_url, &form, "oauth2_exchange_failed")
            .await?;

        let access_token = json_val
            .get("access_token")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                HandlerError::new(
                    StatusCode::BAD_GATEWAY,
                    "oauth2_exchange_failed",
                    "OAuth2 token endpoint response omitted `access_token`",
                )
            })?
            .to_owned();

        let refresh_token = json_val
            .get("refresh_token")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        let expires_in = json_val.get("expires_in").and_then(|v| v.as_u64());
        let expires_at = expires_in.map(|secs| now_sec().saturating_add(secs));

        let scope = json_val
            .get("scope")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .or_else(|| params.scope.clone());

        let mut extra_map = serde_json::Map::new();
        if let Some(obj) = json_val.as_object() {
            for (k, v) in obj {
                let lower = k.to_ascii_lowercase();
                if matches!(
                    lower.as_str(),
                    "access_token"
                        | "refresh_token"
                        | "id_token"
                        | "client_secret"
                        | "token_type"
                        | "expires_in"
                        | "scope"
                        | "access_token_secret"
                ) {
                    continue;
                }
                extra_map.insert(k.clone(), v.clone());
            }
        }

        let grant = OAuth2Grant {
            token_url: params.token_url,
            client_id: params.client_id,
            client_secret: params.client_secret,
            refresh_token: refresh_token.clone(),
            scope: scope.clone(),
            access_token: Some(access_token),
            expires_at_sec: expires_at,
            grant_type: None,
            extra_params: params.extra_params,
        };

        self.put_oauth2_grant(&params.source_id, params.subject.as_deref(), &grant)
            .await
            .map_err(vault_io_err)?;

        Ok(TokenExchangeMetadata {
            has_refresh_token: refresh_token.is_some(),
            expires_at,
            scope,
            extra: serde_json::Value::Object(extra_map),
        })
    }

    async fn exchange_refresh(
        &self,
        grant: &OAuth2Grant,
    ) -> Result<TokenEndpointResponse, HandlerError> {
        let mut form: Vec<(String, String)> = Vec::new();
        let grant_type = grant
            .grant_type
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| {
                if grant.refresh_token.is_some() {
                    "refresh_token"
                } else {
                    "client_credentials"
                }
            });
        form.push(("grant_type".to_owned(), grant_type.to_owned()));

        if grant_type == "refresh_token"
            && let Some(rt) = &grant.refresh_token
        {
            form.push(("refresh_token".to_owned(), rt.clone()));
        }
        if !grant.client_id.trim().is_empty() {
            form.push(("client_id".to_owned(), grant.client_id.clone()));
        }
        if let Some(secret) = &grant.client_secret {
            form.push(("client_secret".to_owned(), secret.clone()));
        }
        if let Some(scope) = grant.scope.as_deref().filter(|s| !s.trim().is_empty()) {
            form.push(("scope".to_owned(), scope.to_owned()));
        }
        for (k, v) in &grant.extra_params {
            form.push((k.clone(), v.clone()));
        }

        let json_val = self
            .post_token_form(&grant.token_url, &form, "oauth2_refresh_failed")
            .await?;

        serde_json::from_value::<TokenEndpointResponse>(json_val).map_err(|e| {
            eprintln!("oauth2 token endpoint invalid JSON schema: {e}");
            HandlerError::new(
                StatusCode::BAD_GATEWAY,
                "oauth2_refresh_failed",
                "OAuth2 token endpoint returned an invalid token payload",
            )
        })
    }

    async fn post_token_form(
        &self,
        token_url: &str,
        form: &[(String, String)],
        code_tag: &'static str,
    ) -> Result<serde_json::Value, HandlerError> {
        let validated_url = crate::net_guard::validate_secure_outbound_url(token_url, true, false)
            .map_err(|_| {
                HandlerError::new(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    code_tag,
                    "invalid OAuth2 token_url",
                )
            })?;
        let deadline = tokio::time::Instant::now() + OAUTH2_TOKEN_TIMEOUT;
        let send_fut = self
            .http
            .post(validated_url)
            .header(http::header::ACCEPT, "application/json")
            .form(form)
            .send();
        let res = tokio::time::timeout_at(deadline, send_fut)
            .await
            .map_err(|_| {
                HandlerError::new(
                    StatusCode::GATEWAY_TIMEOUT,
                    code_tag,
                    "OAuth2 token endpoint timed out",
                )
            })?
            .map_err(|e| {
                let sanitized = e.without_url();
                eprintln!("oauth2 token endpoint request failed: {sanitized}");
                HandlerError::new(
                    StatusCode::BAD_GATEWAY,
                    code_tag,
                    "OAuth2 token endpoint request failed",
                )
            })?;

        let status = res.status();
        let body_bytes = crate::net_guard::read_reqwest_bytes_limited(
            res,
            MAX_OAUTH2_RESPONSE_BYTES,
            deadline,
            code_tag,
        )
        .await?;
        if !status.is_success() {
            let text = String::from_utf8_lossy(&body_bytes);
            let snippet: String = text.chars().take(256).collect();
            eprintln!(
                "oauth2 token endpoint returned HTTP {}: {snippet}",
                status.as_u16()
            );
            return Err(HandlerError::new(
                StatusCode::BAD_GATEWAY,
                code_tag,
                format!("OAuth2 token endpoint returned HTTP {}", status.as_u16()),
            ));
        }

        serde_json::from_slice::<serde_json::Value>(&body_bytes).map_err(|e| {
            eprintln!("oauth2 token endpoint invalid JSON payload: {e}");
            HandlerError::new(
                StatusCode::BAD_GATEWAY,
                code_tag,
                "OAuth2 token endpoint returned an invalid token payload",
            )
        })
    }
}

pub fn secret_key(source_id: &str) -> String {
    format!("secret:{source_id}")
}

pub fn oauth2_key(source_id: &str, subject: Option<&str>) -> String {
    match subject {
        Some(sub) => format!("oauth2:{source_id}:sub:{sub}"),
        None => format!("oauth2:{source_id}:default"),
    }
}

fn now_sec() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn now_sec_fresh() -> u64 {
    now_sec()
}

fn vault_io_err(err: anyhow::Error) -> HandlerError {
    HandlerError::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        "vault_error",
        format!("vault storage error: {err}"),
    )
}

fn vault_crypto_err(err: anyhow::Error) -> HandlerError {
    HandlerError::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        "vault_decrypt_failed",
        format!("vault decryption error: {err}"),
    )
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::extract::State;
    use axum::routing::post;
    use axum::{Form, Json, Router};

    use super::*;

    #[tokio::test]
    async fn single_flight_coalesces_concurrent_refreshes_and_rotates() {
        let calls = Arc::new(AtomicUsize::new(0));
        async fn token_ep(
            State(calls): State<Arc<AtomicUsize>>,
            Form(params): Form<HashMap<String, String>>,
        ) -> Json<serde_json::Value> {
            let n = calls.fetch_add(1, Ordering::SeqCst) + 1;
            tokio::time::sleep(std::time::Duration::from_millis(40)).await;
            assert_eq!(
                params.get("grant_type").map(String::as_str),
                Some("refresh_token")
            );
            assert_eq!(
                params.get("refresh_token").map(String::as_str),
                Some("rt_initial")
            );
            Json(serde_json::json!({
                "access_token": format!("at_fresh_{n}"),
                "expires_in": 3600,
                "refresh_token": "rt_rotated_2"
            }))
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let calls_srv = Arc::clone(&calls);
        tokio::spawn(async move {
            axum::serve(
                listener,
                Router::new()
                    .route("/token", post(token_ep))
                    .with_state(calls_srv),
            )
            .await
            .unwrap();
        });

        let vault = Arc::new(Vault::ephemeral(reqwest::Client::new()).unwrap());
        vault
            .put_oauth2_grant(
                "spapi-eu",
                None,
                &OAuth2Grant {
                    token_url: format!("http://{addr}/token"),
                    client_id: "amzn1.client".into(),
                    client_secret: Some("sec".into()),
                    refresh_token: Some("rt_initial".into()),
                    ..Default::default()
                },
            )
            .await
            .unwrap();

        let mut joins = Vec::new();
        for _ in 0..16 {
            let v = Arc::clone(&vault);
            joins.push(tokio::spawn(async move {
                v.oauth2_token("spapi-eu", None).await.unwrap()
            }));
        }
        for j in joins {
            let tok = j.await.unwrap();
            assert_eq!(tok, "at_fresh_1");
        }

        let stored = vault
            .get_oauth2_grant("spapi-eu", None)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.refresh_token.as_deref(), Some("rt_rotated_2"));
        assert_eq!(stored.access_token.as_deref(), Some("at_fresh_1"));
    }

    #[tokio::test]
    async fn invalidate_returns_false_for_non_refreshable_static_token() {
        let vault = Vault::ephemeral(reqwest::Client::new()).unwrap();
        vault
            .put_oauth2_grant(
                "static-oauth",
                None,
                &OAuth2Grant {
                    access_token: Some("static_only".into()),
                    ..Default::default()
                },
            )
            .await
            .unwrap();

        assert!(!vault.invalidate_oauth2_token("static-oauth", None).await);
        assert_eq!(
            vault.oauth2_token("static-oauth", None).await.unwrap(),
            "static_only"
        );
    }

    #[tokio::test]
    async fn distributed_store_lock_coalesces_cross_vault_refresh() {
        use async_trait::async_trait;

        struct LockedMemoryStore {
            inner: MemoryVaultStore,
            dist_locks: std::sync::Mutex<HashMap<String, Arc<Mutex<()>>>>,
            acquires: AtomicUsize,
            releases: Arc<AtomicUsize>,
        }

        struct OwnedLockGuard {
            _guard: tokio::sync::OwnedMutexGuard<()>,
            releases: Arc<AtomicUsize>,
            released: bool,
        }

        #[async_trait]
        impl VaultLockGuard for OwnedLockGuard {
            async fn release(mut self: Box<Self>) -> anyhow::Result<()> {
                self.released = true;
                self.releases.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
        }

        #[async_trait]
        impl VaultStore for LockedMemoryStore {
            async fn get(&self, key: &str) -> anyhow::Result<Option<SealedBlob>> {
                self.inner.get(key).await
            }

            async fn put(&self, key: &str, blob: SealedBlob) -> anyhow::Result<()> {
                self.inner.put(key, blob).await
            }

            async fn delete(&self, key: &str) -> anyhow::Result<()> {
                self.inner.delete(key).await
            }

            async fn delete_prefix(&self, prefix: &str) -> anyhow::Result<()> {
                self.inner.delete_prefix(prefix).await
            }

            async fn acquire_lock(
                &self,
                key: &str,
            ) -> anyhow::Result<Option<Box<dyn VaultLockGuard>>> {
                self.acquires.fetch_add(1, Ordering::SeqCst);
                let lock = {
                    let mut map = self.dist_locks.lock().unwrap();
                    Arc::clone(
                        map.entry(key.to_owned())
                            .or_insert_with(|| Arc::new(Mutex::new(()))),
                    )
                };
                let guard = lock.lock_owned().await;
                Ok(Some(Box::new(OwnedLockGuard {
                    _guard: guard,
                    releases: Arc::clone(&self.releases),
                    released: false,
                })))
            }
        }

        let calls = Arc::new(AtomicUsize::new(0));
        async fn token_ep(State(calls): State<Arc<AtomicUsize>>) -> Json<serde_json::Value> {
            let n = calls.fetch_add(1, Ordering::SeqCst) + 1;
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            Json(serde_json::json!({
                "access_token": format!("cross_node_{n}"),
                "expires_in": 3600,
                "refresh_token": format!("rt_{n}")
            }))
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let calls_srv = Arc::clone(&calls);
        tokio::spawn(async move {
            axum::serve(
                listener,
                Router::new()
                    .route("/token", post(token_ep))
                    .with_state(calls_srv),
            )
            .await
            .unwrap();
        });

        let releases = Arc::new(AtomicUsize::new(0));
        let store = Arc::new(LockedMemoryStore {
            inner: MemoryVaultStore::default(),
            dist_locks: std::sync::Mutex::new(HashMap::new()),
            acquires: AtomicUsize::new(0),
            releases: Arc::clone(&releases),
        });
        let sealer = SecretSealer::from_raw_key([8u8; 32]).unwrap();
        let node_a = Arc::new(Vault::new(
            sealer.clone(),
            Arc::clone(&store) as Arc<dyn VaultStore>,
            reqwest::Client::new(),
        ));
        let node_b = Arc::new(Vault::new(
            sealer,
            Arc::clone(&store) as Arc<dyn VaultStore>,
            reqwest::Client::new(),
        ));

        node_a
            .put_oauth2_grant(
                "shared-api",
                None,
                &OAuth2Grant {
                    token_url: format!("http://{addr}/token"),
                    client_id: "cid".into(),
                    client_secret: Some("csec".into()),
                    refresh_token: Some("rt_0".into()),
                    ..Default::default()
                },
            )
            .await
            .unwrap();

        let (a_tok, b_tok) = tokio::join!(
            node_a.oauth2_token("shared-api", None),
            node_b.oauth2_token("shared-api", None),
        );
        assert_eq!(a_tok.unwrap(), "cross_node_1");
        assert_eq!(b_tok.unwrap(), "cross_node_1");
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(store.acquires.load(Ordering::SeqCst), 3); // 1 put + 2 refreshes
        assert_eq!(releases.load(Ordering::SeqCst), 3);
    }
}
