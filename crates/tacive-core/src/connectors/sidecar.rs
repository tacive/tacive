//! Official Sidecar plugin connector backed by [`crate::handlers::SidecarHandler`].

use tacive_sdk::{Connector, ConnectorManifest, FormField, ResolvedSource, ValidationError};

use crate::handlers::sidecar::SidecarSourceConfig;

/// Built-in connector for operator-registered HTTP, SQL (JDBC), and MCP sidecars.
pub struct SidecarConnector;

impl Connector for SidecarConnector {
    fn manifest(&self) -> ConnectorManifest {
        ConnectorManifest {
            slug: "sidecar".to_owned(),
            name: "Sidecar Plugin".to_owned(),
            brand: Some("tacive".to_owned()),
            icon: None,
            handler: "sidecar".to_owned(),
            summary: "Bridge an operator-registered HTTP or Unix-socket sidecar across HTTP, SQL (JDBC), or MCP protocols behind tacive Auth, policy, Vault, and Governor."
                .to_owned(),
            docs: None,
            needs_login_uri: false,
            managed_app_fields: Vec::new(),
            fields: vec![
                FormField {
                    name: "sidecar".to_owned(),
                    label: "Registered Sidecar".to_owned(),
                    kind: "text".to_owned(),
                    required: true,
                    default: None,
                    placeholder: Some("jdbc".to_owned()),
                    hint: Some("Name of a sidecar registered under [sidecars.<name>]".to_owned()),
                    options: Vec::new(),
                },
                FormField {
                    name: "read_only".to_owned(),
                    label: "Read-Only Mode".to_owned(),
                    kind: "boolean".to_owned(),
                    required: false,
                    default: Some("false".to_owned()),
                    placeholder: None,
                    hint: Some("Enforce read-only SQL/MCP checks for all callers on this source".to_owned()),
                    options: Vec::new(),
                },
                FormField {
                    name: "default_schema".to_owned(),
                    label: "Default Schema (SQL mode)".to_owned(),
                    kind: "text".to_owned(),
                    required: false,
                    default: Some("public".to_owned()),
                    placeholder: Some("public".to_owned()),
                    hint: Some("Schema prefix used to qualify unqualified table names in SQL AST checks".to_owned()),
                    options: Vec::new(),
                },
                FormField {
                    name: "config".to_owned(),
                    label: "Sidecar Config (JSON)".to_owned(),
                    kind: "textarea".to_owned(),
                    required: false,
                    default: Some("{}".to_owned()),
                    placeholder: Some("{\"jdbcUrl\":\"jdbc:postgresql://...\"}".to_owned()),
                    hint: Some("Driver/plugin settings forwarded to the sidecar on RPC calls".to_owned()),
                    options: Vec::new(),
                },
            ],
            default_retry_max: 0,
        }
    }

    fn resolve(&self, inputs: &serde_json::Value) -> Result<ResolvedSource, ValidationError> {
        let cfg: SidecarSourceConfig = serde_json::from_value(inputs.clone())?;
        cfg.validate().map_err(ValidationError::new)?;
        Ok(ResolvedSource {
            handler: "sidecar".to_owned(),
            ..Default::default()
        })
    }
}
