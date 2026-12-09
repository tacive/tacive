//! Inbound caller authentication plugin traits (`AuthVerifier`).
//!
//! Covers both **Perimeter / Zero-Trust Gates** (`Required` mode, e.g.
//! Cloudflare Access / Google IAP) and **Keyless Workload Identities**
//! (`Alternative` mode, e.g. OIDC/JWKS tokens, Tailscale, custom HMAC).
//! Verified claims are merged onto [`CallerIdentity::claims`](super::CallerIdentity::claims)
//! so Mini-IAM policies can inspect them, and never bypass Layer 1 IP blocklists,
//! token revocation, or access logging.

use std::collections::BTreeMap;
use std::net::IpAddr;

use async_trait::async_trait;
use http::{HeaderMap, HeaderName};
use serde::{Deserialize, Serialize};

use crate::connector::FormField;
use crate::handler::HandlerError;

/// How an inbound [`AuthVerifier`] composes with `tacive`'s native caller keys (`tc_at_` / API keys).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthProviderMode {
    /// Must pass **in addition** to native auth (or `allow_anonymous`), e.g. a perimeter gate
    /// such as Cloudflare Access (`cf-access-jwt-assertion`).
    #[default]
    Required,
    /// Accepted **as an alternative** credential when the caller has no native `tc_at_` / API key,
    /// e.g. keyless GitHub Actions OIDC or Auth0/Clerk JWTs.
    Alternative,
}

/// Public setup metadata describing an inbound auth plugin for dashboards & validation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthProviderManifest {
    pub slug: String,
    pub name: String,
    pub summary: String,
    pub fields: Vec<FormField>,
}

/// Verified caller identity & claims returned by an [`AuthVerifier`].
#[derive(Debug, Clone, Default)]
pub struct VerifiedAuthClaims {
    pub subject: Option<String>,
    pub claims: BTreeMap<String, serde_json::Value>,
    /// Sensitive auth headers that Layer 1 must strip before forwarding upstream.
    pub headers_to_strip: Vec<HeaderName>,
}

/// Inbound caller verification plugin evaluated inside Layer 1's envelope.
#[async_trait]
pub trait AuthVerifier: Send + Sync + 'static {
    fn kind(&self) -> &'static str;

    async fn verify(
        &self,
        headers: &HeaderMap,
        peer_ip: Option<IpAddr>,
    ) -> Result<VerifiedAuthClaims, HandlerError>;
}
