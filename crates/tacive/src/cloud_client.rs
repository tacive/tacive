//! Cloud Control API HTTP client and local credential store (`credentials.json`).

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, bail};
use reqwest::Method;
use reqwest::StatusCode;
use reqwest::header::{HeaderName, HeaderValue};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const DEFAULT_CLOUD_API_URL: &str = "https://tacive.com";
const CREDENTIALS_FILE: &str = "credentials.json";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoredCloudCredentials {
    pub api_url: String,
    pub token: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialSource {
    Flag,
    Env,
    File,
}

impl CredentialSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Flag => "flag",
            Self::Env => "env",
            Self::File => "file",
        }
    }
}

pub fn config_dir() -> anyhow::Result<PathBuf> {
    if let Ok(override_dir) = std::env::var("TACIVE_CONFIG_DIR") {
        let trimmed = override_dir.trim();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed));
        }
    }
    let home = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .map_err(|_| {
            anyhow::anyhow!("could not determine home directory (set HOME or TACIVE_CONFIG_DIR)")
        })?;
    Ok(PathBuf::from(home).join(".tacive"))
}

pub fn credentials_path() -> anyhow::Result<PathBuf> {
    Ok(config_dir()?.join(CREDENTIALS_FILE))
}

pub fn load_credentials() -> anyhow::Result<Option<StoredCloudCredentials>> {
    let path = credentials_path()?;
    load_credentials_from(&path)
}

pub fn load_credentials_from(path: &Path) -> anyhow::Result<Option<StoredCloudCredentials>> {
    if !path.exists() {
        return Ok(None);
    }
    let raw = fs::read_to_string(path)
        .with_context(|| format!("reading credentials from {}", path.display()))?;
    let creds: StoredCloudCredentials = serde_json::from_str(&raw)
        .with_context(|| format!("parsing credentials JSON in {}", path.display()))?;
    if creds.token.trim().is_empty() {
        return Ok(None);
    }
    Ok(Some(creds))
}

pub fn save_credentials(creds: &StoredCloudCredentials) -> anyhow::Result<PathBuf> {
    let path = credentials_path()?;
    save_credentials_to(&path, creds)?;
    Ok(path)
}

pub fn save_credentials_to(path: &Path, creds: &StoredCloudCredentials) -> anyhow::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| {
            anyhow::anyhow!(
                "credentials path {} has no parent directory",
                path.display()
            )
        })?;

    let created_dir = !parent.exists();
    fs::create_dir_all(parent)
        .with_context(|| format!("creating config directory {}", parent.display()))?;
    #[cfg(unix)]
    if created_dir {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
    }

    let tmp_path = parent.join(format!(".credentials-{}.tmp", Uuid::new_v4()));
    let payload = serde_json::to_vec_pretty(&StoredCloudCredentials {
        api_url: normalize_api_url(&creds.api_url),
        token: creds.token.trim().to_owned(),
    })?;

    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let mut file = opts
        .open(&tmp_path)
        .with_context(|| format!("creating temporary credentials file {}", tmp_path.display()))?;
    let write_res = (|| -> anyhow::Result<()> {
        file.write_all(&payload)?;
        file.write_all(b"\n")?;
        file.flush()?;
        file.sync_all()?;
        Ok(())
    })();
    drop(file);

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(err) = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600)) {
            let _ = fs::remove_file(&tmp_path);
            return Err(err)
                .with_context(|| format!("setting 0600 permissions on {}", tmp_path.display()));
        }
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err).with_context(|| format!("moving credentials into {}", path.display()));
    }
    Ok(())
}

pub fn delete_credentials() -> anyhow::Result<bool> {
    let path = credentials_path()?;
    delete_credentials_from(&path)
}

pub fn delete_credentials_from(path: &Path) -> anyhow::Result<bool> {
    if !path.exists() {
        return Ok(false);
    }
    fs::remove_file(path).with_context(|| format!("removing {}", path.display()))?;
    Ok(true)
}

pub fn normalize_api_url(raw: &str) -> String {
    raw.trim().trim_end_matches('/').to_owned()
}

pub fn resolve_api_url(explicit: Option<&str>, stored: Option<&StoredCloudCredentials>) -> String {
    if let Some(url) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        return normalize_api_url(url);
    }
    if let Ok(env_url) = std::env::var("TACIVE_API_URL") {
        let trimmed = env_url.trim();
        if !trimmed.is_empty() {
            return normalize_api_url(trimmed);
        }
    }
    if let Some(creds) = stored {
        let trimmed = creds.api_url.trim();
        if !trimmed.is_empty() {
            return normalize_api_url(trimmed);
        }
    }
    DEFAULT_CLOUD_API_URL.to_owned()
}

pub fn normalize_api_path(path: &str) -> String {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return "/api/v1/".to_owned();
    }
    let with_slash = if trimmed.starts_with('/') {
        trimmed.to_owned()
    } else {
        format!("/{trimmed}")
    };
    if with_slash.starts_with("/api/") {
        with_slash
    } else if with_slash == "/api" {
        "/api/v1/".to_owned()
    } else {
        format!("/api/v1{with_slash}")
    }
}

#[derive(Clone)]
pub struct CloudClient {
    base_url: String,
    token: String,
    client: reqwest::Client,
}

impl CloudClient {
    pub fn new(base_url: String, token: String) -> anyhow::Result<Self> {
        let client = tacive_core::default_http_client()?;
        Ok(Self {
            base_url: normalize_api_url(&base_url),
            token: token.trim().to_owned(),
            client,
        })
    }

    pub fn from_args(
        api_url: Option<&str>,
        token: Option<&str>,
    ) -> anyhow::Result<(Self, CredentialSource)> {
        let stored = load_credentials()?;
        let (resolved_token, source) = if let Some(tok) =
            token.map(str::trim).filter(|s| !s.is_empty())
        {
            (tok.to_owned(), CredentialSource::Flag)
        } else if let Ok(env_tok) = std::env::var("TACIVE_API_TOKEN")
            && !env_tok.trim().is_empty()
        {
            (env_tok.trim().to_owned(), CredentialSource::Env)
        } else if let Some(creds) = stored.as_ref() {
            (creds.token.trim().to_owned(), CredentialSource::File)
        } else {
            bail!(
                "not logged in to tacive Cloud — run `tacive cloud login` or set TACIVE_API_TOKEN"
            );
        };

        let resolved_url = resolve_api_url(api_url, stored.as_ref());
        let client = Self::new(resolved_url, resolved_token)?;
        Ok((client, source))
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub async fn get_json(&self, path: &str) -> anyhow::Result<serde_json::Value> {
        self.request_json(Method::GET, path, None, &[]).await
    }

    pub async fn get_json_query(
        &self,
        path: &str,
        query: &[(&str, String)],
    ) -> anyhow::Result<serde_json::Value> {
        let target = format!("{}{}", self.base_url, normalize_api_path(path));
        let mut req = self.client.get(&target).bearer_auth(&self.token);
        if !query.is_empty() {
            req = req.query(query);
        }
        let resp = req.send().await.with_context(|| format!("GET {target}"))?;
        parse_cloud_response(resp, "GET", &target).await
    }

    pub async fn post_json(
        &self,
        path: &str,
        body: &serde_json::Value,
    ) -> anyhow::Result<serde_json::Value> {
        self.request_json(Method::POST, path, Some(body), &[]).await
    }

    #[allow(dead_code)]
    pub async fn put_json(
        &self,
        path: &str,
        body: &serde_json::Value,
    ) -> anyhow::Result<serde_json::Value> {
        self.request_json(Method::PUT, path, Some(body), &[]).await
    }

    pub async fn delete_json(&self, path: &str) -> anyhow::Result<serde_json::Value> {
        self.request_json(Method::DELETE, path, None, &[]).await
    }

    pub async fn request_json(
        &self,
        method: Method,
        path: &str,
        body: Option<&serde_json::Value>,
        headers: &[(String, String)],
    ) -> anyhow::Result<serde_json::Value> {
        let (status, text) = self
            .request_raw(method.clone(), path, body, headers)
            .await?;
        let target = format!("{}{}", self.base_url, normalize_api_path(path));
        if !status.is_success() {
            return Err(format_cloud_error(status, method.as_str(), &target, &text));
        }
        if text.trim().is_empty() {
            return Ok(serde_json::Value::Null);
        }
        serde_json::from_str(&text)
            .with_context(|| format!("parsing JSON response from {method} {target}"))
    }

    pub async fn request_raw(
        &self,
        method: Method,
        path: &str,
        body: Option<&serde_json::Value>,
        headers: &[(String, String)],
    ) -> anyhow::Result<(StatusCode, String)> {
        let target = format!("{}{}", self.base_url, normalize_api_path(path));
        let mut req = self
            .client
            .request(method.clone(), &target)
            .bearer_auth(&self.token);
        for (name, val) in headers {
            let hname = HeaderName::from_bytes(name.as_bytes())
                .with_context(|| format!("invalid header name `{name}`"))?;
            let hval = HeaderValue::from_str(val)
                .with_context(|| format!("invalid header value for `{name}`"))?;
            req = req.header(hname, hval);
        }
        if let Some(payload) = body {
            req = req.json(payload);
        }
        let resp = req
            .send()
            .await
            .with_context(|| format!("{method} {target}"))?;
        let status = resp.status();
        let text = resp
            .text()
            .await
            .with_context(|| format!("reading response from {method} {target}"))?;
        Ok((status, text))
    }
}

async fn parse_cloud_response(
    resp: reqwest::Response,
    method: &str,
    target: &str,
) -> anyhow::Result<serde_json::Value> {
    let status = resp.status();
    let text = resp
        .text()
        .await
        .with_context(|| format!("reading response from {method} {target}"))?;
    if !status.is_success() {
        return Err(format_cloud_error(status, method, target, &text));
    }
    if text.trim().is_empty() {
        return Ok(serde_json::Value::Null);
    }
    serde_json::from_str(&text)
        .with_context(|| format!("parsing JSON response from {method} {target}"))
}

fn format_cloud_error(status: StatusCode, method: &str, target: &str, text: &str) -> anyhow::Error {
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(text)
        && let (Some(code), Some(msg)) = (
            val.get("error").and_then(|v| v.as_str()),
            val.get("message").and_then(|v| v.as_str()),
        )
    {
        if status == StatusCode::UNAUTHORIZED {
            return anyhow::anyhow!(
                "{method} {target} failed ({status}): [{code}] {msg} (run `tacive cloud login` to refresh credentials)"
            );
        }
        return anyhow::anyhow!("{method} {target} failed ({status}): [{code}] {msg}");
    }
    if status == StatusCode::UNAUTHORIZED {
        return anyhow::anyhow!(
            "{method} {target} failed (401 Unauthorized): check your token or run `tacive cloud login`"
        );
    }
    anyhow::anyhow!("{method} {target} failed ({status}): {text}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_api_paths_and_urls() {
        assert_eq!(
            normalize_api_url("https://tacive.com/"),
            "https://tacive.com"
        );
        assert_eq!(normalize_api_path("/sources"), "/api/v1/sources");
        assert_eq!(
            normalize_api_path("sources/stripe"),
            "/api/v1/sources/stripe"
        );
        assert_eq!(normalize_api_path("/api/v1/me"), "/api/v1/me");
        assert_eq!(normalize_api_path("/api/v2/custom"), "/api/v2/custom");
    }

    #[test]
    fn saves_loads_and_deletes_credentials_with_private_permissions() {
        let dir = std::env::temp_dir().join(format!("tacive-creds-test-{}", Uuid::new_v4()));
        let path = dir.join("credentials.json");
        let creds = StoredCloudCredentials {
            api_url: "https://tacive.test/".to_owned(),
            token: "tca_test_token".to_owned(),
        };

        save_credentials_to(&path, &creds).expect("save succeeds");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let loaded = load_credentials_from(&path)
            .expect("load succeeds")
            .expect("credentials present");
        assert_eq!(loaded.api_url, "https://tacive.test");
        assert_eq!(loaded.token, "tca_test_token");

        assert!(delete_credentials_from(&path).expect("delete succeeds"));
        assert!(!delete_credentials_from(&path).expect("second delete returns false"));
        assert!(load_credentials_from(&path).unwrap().is_none());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolve_api_url_prefers_explicit_then_stored_then_default() {
        let stored = StoredCloudCredentials {
            api_url: "https://stored.tacive.test".to_owned(),
            token: "tok".to_owned(),
        };
        if std::env::var_os("TACIVE_API_URL").is_none() {
            assert_eq!(
                resolve_api_url(Some("https://flag.tacive.test/"), Some(&stored)),
                "https://flag.tacive.test"
            );
            assert_eq!(
                resolve_api_url(None, Some(&stored)),
                "https://stored.tacive.test"
            );
            assert_eq!(resolve_api_url(None, None), DEFAULT_CLOUD_API_URL);
        }
    }
}
