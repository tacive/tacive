//! Registry of pluggable inbound caller authentication providers
//! ([`AuthVerifier`]), plus official built-ins (`oidc-jwks`, `cloudflare-access`,
//! `claude-self-hosted`).

pub mod claude_self_hosted;
pub mod cloudflare_access;
pub mod oidc_jwks;

use std::collections::BTreeMap;
use std::sync::Arc;

use tacive_sdk::{AuthProviderManifest, AuthVerifier, ValidationError};

use self::claude_self_hosted::ClaudeSelfHostedProvider;
use self::cloudflare_access::CloudflareAccessProvider;
use self::oidc_jwks::OidcJwksProvider;

/// Factory creating configured [`AuthVerifier`] instances from user/TOML settings.
pub trait AuthProviderFactory: Send + Sync + 'static {
    fn manifest(&self) -> AuthProviderManifest;

    fn build(
        &self,
        settings: &serde_json::Value,
        http_client: reqwest::Client,
    ) -> Result<Arc<dyn AuthVerifier>, ValidationError>;
}

/// Registry combining built-in and community inbound [`AuthProviderFactory`] plugins.
#[derive(Default)]
pub struct AuthProviderRegistry {
    factories: BTreeMap<String, Arc<dyn AuthProviderFactory>>,
}

impl AuthProviderRegistry {
    pub fn with_official() -> Self {
        let mut reg = Self::default();
        reg.register(Arc::new(OidcJwksProvider));
        reg.register(Arc::new(CloudflareAccessProvider));
        reg.register(Arc::new(ClaudeSelfHostedProvider));
        reg
    }

    pub fn register(&mut self, factory: Arc<dyn AuthProviderFactory>) {
        let slug = factory.manifest().slug;
        self.factories.insert(slug, factory);
    }

    pub fn get(&self, slug: &str) -> Option<Arc<dyn AuthProviderFactory>> {
        self.factories.get(slug).cloned()
    }

    pub fn manifests(&self) -> Vec<AuthProviderManifest> {
        self.factories.values().map(|f| f.manifest()).collect()
    }
}
