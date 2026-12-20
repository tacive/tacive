//! Registry combining official Rust connectors and declarative `.toml` connectors.

pub mod declarative;
#[cfg(feature = "files")]
pub mod files;
#[cfg(feature = "mcp")]
pub mod mcp;
#[cfg(feature = "mysql")]
pub mod mysql;
#[cfg(feature = "postgres")]
pub mod postgres;
#[cfg(feature = "sidecar")]
pub mod sidecar;

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::Arc;

use anyhow::Context as _;
use tacive_sdk::{Connector, ConnectorManifest};

use self::declarative::DeclarativeConnector;
#[cfg(feature = "files")]
use self::files::{S3FilesConnector, SftpFilesConnector};
#[cfg(feature = "mcp")]
use self::mcp::McpConnector;
#[cfg(feature = "mysql")]
use self::mysql::MysqlConnector;
#[cfg(feature = "postgres")]
use self::postgres::PostgresConnector;
#[cfg(feature = "sidecar")]
use self::sidecar::SidecarConnector;

const BUNDLED_TOML_CONNECTORS: &[(&str, &str)] = &[
    ("anthropic", include_str!("../../connectors/anthropic.toml")),
    (
        "cloudflare",
        include_str!("../../connectors/cloudflare.toml"),
    ),
    ("discord", include_str!("../../connectors/discord.toml")),
    ("github", include_str!("../../connectors/github.toml")),
    ("hubspot", include_str!("../../connectors/hubspot.toml")),
    ("jira", include_str!("../../connectors/jira.toml")),
    ("linear", include_str!("../../connectors/linear.toml")),
    ("notion", include_str!("../../connectors/notion.toml")),
    ("openai", include_str!("../../connectors/openai.toml")),
    ("resend", include_str!("../../connectors/resend.toml")),
    ("shopify", include_str!("../../connectors/shopify.toml")),
    ("slack", include_str!("../../connectors/slack.toml")),
    ("stripe", include_str!("../../connectors/stripe.toml")),
    ("twilio", include_str!("../../connectors/twilio.toml")),
];

#[derive(Default)]
pub struct ConnectorRegistry {
    connectors: BTreeMap<String, Arc<dyn Connector>>,
}

impl ConnectorRegistry {
    pub fn with_official() -> Self {
        let mut reg = Self::default();
        for (slug, raw) in BUNDLED_TOML_CONNECTORS {
            let conn = DeclarativeConnector::from_toml(raw)
                .unwrap_or_else(|e| panic!("bundled connector `{slug}` failed to parse: {e}"));
            reg.register(Arc::new(conn));
        }
        #[cfg(feature = "mcp")]
        reg.register(Arc::new(McpConnector));
        #[cfg(feature = "postgres")]
        reg.register(Arc::new(PostgresConnector));
        #[cfg(feature = "mysql")]
        reg.register(Arc::new(MysqlConnector));
        #[cfg(feature = "sidecar")]
        reg.register(Arc::new(SidecarConnector));
        #[cfg(feature = "files")]
        {
            reg.register(Arc::new(S3FilesConnector));
            reg.register(Arc::new(SftpFilesConnector));
        }
        reg
    }

    pub fn register(&mut self, connector: Arc<dyn Connector>) {
        let slug = connector.manifest().slug;
        self.connectors.insert(slug, connector);
    }

    /// Load every `*.toml` connector file from `dir`. Missing directory is not
    /// an error so minimal setups can run with built-ins alone.
    pub fn load_dir(&mut self, dir: impl AsRef<Path>) -> anyhow::Result<usize> {
        let dir = dir.as_ref();
        if !dir.exists() {
            return Ok(0);
        }
        let mut count = 0;
        let mut entries: Vec<_> = fs::read_dir(dir)
            .with_context(|| format!("reading connectors dir {}", dir.display()))?
            .collect::<Result<Vec<_>, _>>()?;
        entries.sort_by_key(|e| e.path());

        for entry in entries {
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("toml") {
                continue;
            }
            let raw = fs::read_to_string(&path)
                .with_context(|| format!("reading connector {}", path.display()))?;
            let conn = DeclarativeConnector::from_toml(&raw)
                .with_context(|| format!("parsing connector {}", path.display()))?;
            self.register(Arc::new(conn));
            count += 1;
        }
        Ok(count)
    }

    pub fn get(&self, slug: &str) -> Option<Arc<dyn Connector>> {
        self.connectors.get(slug).cloned()
    }

    pub fn manifests(&self) -> Vec<ConnectorManifest> {
        self.connectors.values().map(|c| c.manifest()).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::ConnectorRegistry;

    #[test]
    fn official_connectors_parse_and_carry_svg_icons() {
        let registry = ConnectorRegistry::with_official();
        for slug in [
            "stripe",
            "github",
            "linear",
            "anthropic",
            "openai",
            "shopify",
            "notion",
            "cloudflare",
            "discord",
            "hubspot",
            "jira",
            "resend",
            "slack",
            "twilio",
        ] {
            let connector = registry
                .get(slug)
                .unwrap_or_else(|| panic!("missing official connector `{slug}`"));
            let icon = connector
                .manifest()
                .icon
                .unwrap_or_else(|| panic!("missing icon for `{slug}`"));
            assert!(
                !icon.view_box.trim().is_empty(),
                "empty view_box on `{slug}`"
            );
            assert!(!icon.path.trim().is_empty(), "empty path on `{slug}`");
        }

        #[cfg(feature = "postgres")]
        assert!(
            registry
                .get("postgres")
                .and_then(|c| c.manifest().icon)
                .is_some()
        );
        #[cfg(feature = "mysql")]
        assert!(
            registry
                .get("mysql")
                .and_then(|c| c.manifest().icon)
                .is_some()
        );
        #[cfg(feature = "mcp")]
        assert!(
            registry
                .get("mcp")
                .and_then(|c| c.manifest().icon)
                .is_some()
        );
    }
}
