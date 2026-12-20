//! Shared HTTP/WebSocket client helper for `tacive` CLI commands targeting `/__admin/*`.

use anyhow::{Context as _, bail};
use reqwest::StatusCode;

#[derive(Clone)]
pub struct AdminClient {
    base_url: String,
    token: String,
    client: reqwest::Client,
}

impl AdminClient {
    pub fn from_args(url: Option<&str>, token: Option<&str>) -> anyhow::Result<Self> {
        let base_url = resolve_url(url);
        let token = resolve_token(token)?;
        let client = tacive_core::default_http_client()?;
        Ok(Self {
            base_url,
            token,
            client,
        })
    }

    #[cfg_attr(not(feature = "tui"), allow(dead_code))]
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    #[cfg_attr(not(feature = "tui"), allow(dead_code))]
    pub fn token(&self) -> &str {
        &self.token
    }

    #[cfg_attr(not(feature = "tui"), allow(dead_code))]
    pub fn ws_url(&self, path: &str) -> String {
        let ws_base = if let Some(rest) = self.base_url.strip_prefix("https://") {
            format!("wss://{rest}")
        } else if let Some(rest) = self.base_url.strip_prefix("http://") {
            format!("ws://{rest}")
        } else {
            self.base_url.clone()
        };
        format!("{ws_base}{}", ensure_leading_slash(path))
    }

    pub async fn get_json(&self, path: &str) -> anyhow::Result<serde_json::Value> {
        let target = format!("{}{}", self.base_url, ensure_leading_slash(path));
        let resp = self
            .client
            .get(&target)
            .bearer_auth(&self.token)
            .send()
            .await
            .with_context(|| format!("GET {target}"))?;
        parse_admin_response(resp, "GET", &target).await
    }

    pub async fn get_json_query(
        &self,
        path: &str,
        query: &[(&str, String)],
    ) -> anyhow::Result<serde_json::Value> {
        let target = format!("{}{}", self.base_url, ensure_leading_slash(path));
        let mut req = self.client.get(&target).bearer_auth(&self.token);
        if !query.is_empty() {
            req = req.query(query);
        }
        let resp = req.send().await.with_context(|| format!("GET {target}"))?;
        parse_admin_response(resp, "GET", &target).await
    }

    pub async fn post_json(
        &self,
        path: &str,
        body: &serde_json::Value,
    ) -> anyhow::Result<serde_json::Value> {
        let target = format!("{}{}", self.base_url, ensure_leading_slash(path));
        let resp = self
            .client
            .post(&target)
            .bearer_auth(&self.token)
            .json(body)
            .send()
            .await
            .with_context(|| format!("POST {target}"))?;
        parse_admin_response(resp, "POST", &target).await
    }

    #[cfg_attr(not(feature = "tui"), allow(dead_code))]
    pub async fn delete_json(&self, path: &str) -> anyhow::Result<serde_json::Value> {
        let target = format!("{}{}", self.base_url, ensure_leading_slash(path));
        let resp = self
            .client
            .delete(&target)
            .bearer_auth(&self.token)
            .send()
            .await
            .with_context(|| format!("DELETE {target}"))?;
        parse_admin_response(resp, "DELETE", &target).await
    }
}

pub fn resolve_url(explicit: Option<&str>) -> String {
    let raw = explicit
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| {
            std::env::var("TACIVE_URL")
                .ok()
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| "http://127.0.0.1:8080".to_owned());
    raw.trim_end_matches('/').to_owned()
}

pub fn resolve_token(explicit: Option<&str>) -> anyhow::Result<String> {
    if let Some(tok) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(tok.to_owned());
    }
    if let Ok(tok) = std::env::var("TACIVE_ADMIN_TOKEN") {
        let trimmed = tok.trim();
        if !trimmed.is_empty() {
            return Ok(trimmed.to_owned());
        }
    }
    bail!("missing admin bearer token (pass --admin-token or set TACIVE_ADMIN_TOKEN)");
}

fn ensure_leading_slash(path: &str) -> String {
    if path.starts_with('/') {
        path.to_owned()
    } else {
        format!("/{path}")
    }
}

async fn parse_admin_response(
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
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(&text)
            && let (Some(code), Some(msg)) = (
                val.get("error").and_then(|v| v.as_str()),
                val.get("message").and_then(|v| v.as_str()),
            )
        {
            bail!("{method} {target} failed ({status}): [{code}] {msg}");
        }
        if status == StatusCode::UNAUTHORIZED {
            bail!(
                "{method} {target} failed (401 Unauthorized): check --admin-token / TACIVE_ADMIN_TOKEN"
            );
        }
        bail!("{method} {target} failed ({status}): {text}");
    }

    serde_json::from_str(&text)
        .with_context(|| format!("parsing JSON response from {method} {target}"))
}
