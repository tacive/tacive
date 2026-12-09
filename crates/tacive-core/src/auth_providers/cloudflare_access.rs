//! Official `cloudflare-access` inbound auth provider preset.
//!
//! Validates Cloudflare Access `cf-access-jwt-assertion` JWTs against
//! `{team_domain}/cdn-cgi/access/certs`, checks `iss` and `aud`, and maps
//! decoded claims (`jwt.email`, `jwt.sub`, `jwt.groups`, ...) into Mini-IAM.

use std::sync::Arc;

use serde::Deserialize;
use tacive_sdk::{AuthProviderManifest, AuthVerifier, FormField, ValidationError};

use super::AuthProviderFactory;
use super::oidc_jwks::{OidcJwksConfig, OidcJwksVerifier};

pub struct CloudflareAccessProvider;

#[derive(Debug, Deserialize)]
struct CloudflareAccessConfig {
    team_domain: String,
    audience: String,
    #[serde(default)]
    cache_ttl_secs: Option<u64>,
    #[serde(default)]
    refresh_cooldown_secs: Option<u64>,
}

impl AuthProviderFactory for CloudflareAccessProvider {
    fn manifest(&self) -> AuthProviderManifest {
        AuthProviderManifest {
            slug: "cloudflare-access".to_owned(),
            name: "Cloudflare Access".to_owned(),
            summary: "Verify Cloudflare Zero-Trust `cf-access-jwt-assertion` JWTs using your team domain JWKS.".to_owned(),
            fields: vec![
                FormField {
                    name: "team_domain".into(),
                    label: "Team domain URL".into(),
                    kind: "url".into(),
                    required: true,
                    default: None,
                    placeholder: Some("https://your-org.cloudflareaccess.com".into()),
                    hint: Some("Base URL of your Cloudflare Access tenant.".into()),
                    options: Vec::new(),
                },
                FormField {
                    name: "audience".into(),
                    label: "Application Audience (`aud`) tag".into(),
                    kind: "text".into(),
                    required: true,
                    default: None,
                    placeholder: None,
                    hint: Some("Copied from Cloudflare Zero Trust -> Access -> Applications.".into()),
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
        let cfg: CloudflareAccessConfig = serde_json::from_value(settings.clone())?;
        let team_domain = cfg.team_domain.trim().trim_end_matches('/').to_owned();
        let parsed = crate::net_guard::validate_outbound_url(&team_domain, false, false)
            .map_err(|e| ValidationError::new(format!("invalid team_domain: {e}")))?;
        if parsed.path() != "/" && !parsed.path().is_empty() {
            return Err(ValidationError::new(
                "team_domain must not contain a URL path",
            ));
        }
        let audience = cfg.audience.trim().to_owned();
        if audience.is_empty() {
            return Err(ValidationError::new(
                "Cloudflare Access `audience` cannot be empty",
            ));
        }

        let oidc = OidcJwksVerifier::from_config(
            OidcJwksConfig {
                jwks_url: format!("{team_domain}/cdn-cgi/access/certs"),
                issuer: Some(team_domain),
                audience: vec![audience],
                header: Some("cf-access-jwt-assertion".to_owned()),
                subject_claim: Some("email".to_owned()),
                claim_prefix: Some("jwt".to_owned()),
                cache_ttl_secs: cfg.cache_ttl_secs,
                refresh_cooldown_secs: cfg.refresh_cooldown_secs,
            },
            http_client,
        )?;
        Ok(Arc::new(oidc))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_and_validates_cloudflare_access_preset() {
        let bad = CloudflareAccessProvider.build(
            &serde_json::json!({ "team_domain": "https://acme.cloudflareaccess.com", "audience": "  " }),
            reqwest::Client::new(),
        );
        assert!(bad.is_err());

        let ok = CloudflareAccessProvider.build(
            &serde_json::json!({
                "team_domain": "https://acme.cloudflareaccess.com/",
                "audience": "aud_tag_123"
            }),
            reqwest::Client::new(),
        );
        assert!(ok.is_ok());
    }
}
