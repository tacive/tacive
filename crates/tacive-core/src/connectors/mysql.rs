//! Official MySQL / MariaDB source connector backed by [`crate::handlers::MysqlHandler`].

use tacive_sdk::{Connector, ConnectorManifest, FormField, ResolvedSource, ValidationError};

use crate::handlers::mysql::MysqlSourceConfig;

/// Built-in MySQL / MariaDB connector definition.
pub struct MysqlConnector;

impl Connector for MysqlConnector {
    fn manifest(&self) -> ConnectorManifest {
        ConnectorManifest {
            slug: "mysql".to_owned(),
            name: "MySQL".to_owned(),
            brand: Some("MySQL".to_owned()),
            handler: "mysql".to_owned(),
            summary: "Pooled native MySQL/MariaDB + TLS connection with SQL AST policy checks, read-only transaction wrapping, and query cancellation."
                .to_owned(),
            docs: None,
            needs_login_uri: false,
            managed_app_fields: Vec::new(),
            fields: vec![
                FormField {
                    name: "host".to_owned(),
                    label: "Host".to_owned(),
                    kind: "text".to_owned(),
                    required: true,
                    default: None,
                    placeholder: Some("mysql.internal.example".to_owned()),
                    hint: Some("Hostname or IP of the MySQL/MariaDB server".to_owned()),
                    options: Vec::new(),
                },
                FormField {
                    name: "port".to_owned(),
                    label: "Port".to_owned(),
                    kind: "number".to_owned(),
                    required: false,
                    default: Some("3306".to_owned()),
                    placeholder: Some("3306".to_owned()),
                    hint: None,
                    options: Vec::new(),
                },
                FormField {
                    name: "database".to_owned(),
                    label: "Database".to_owned(),
                    kind: "text".to_owned(),
                    required: true,
                    default: None,
                    placeholder: Some("app".to_owned()),
                    hint: None,
                    options: Vec::new(),
                },
                FormField {
                    name: "username".to_owned(),
                    label: "Username".to_owned(),
                    kind: "text".to_owned(),
                    required: false,
                    default: None,
                    placeholder: Some("readonly_app".to_owned()),
                    hint: Some("Optional fallback if not stored in Vault secret".to_owned()),
                    options: Vec::new(),
                },
                FormField {
                    name: "ssl_mode".to_owned(),
                    label: "TLS Mode".to_owned(),
                    kind: "select".to_owned(),
                    required: false,
                    default: Some("verify-full".to_owned()),
                    placeholder: None,
                    hint: None,
                    options: vec![
                        ("disable".to_owned(), "Disable".to_owned()),
                        ("prefer".to_owned(), "Prefer".to_owned()),
                        ("require".to_owned(), "Require (no CA verify)".to_owned()),
                        ("verify-ca".to_owned(), "Verify CA".to_owned()),
                        ("verify-full".to_owned(), "Verify Full (CA + hostname)".to_owned()),
                    ],
                },
                FormField {
                    name: "read_only".to_owned(),
                    label: "Read-Only Transactions".to_owned(),
                    kind: "boolean".to_owned(),
                    required: false,
                    default: Some("false".to_owned()),
                    placeholder: None,
                    hint: Some("Force SET TRANSACTION READ ONLY on all queries for this source".to_owned()),
                    options: Vec::new(),
                },
                FormField {
                    name: "statement_timeout_ms".to_owned(),
                    label: "Statement Timeout (ms)".to_owned(),
                    kind: "number".to_owned(),
                    required: false,
                    default: Some("30000".to_owned()),
                    placeholder: Some("30000".to_owned()),
                    hint: None,
                    options: Vec::new(),
                },
                FormField {
                    name: "ca_cert_pem".to_owned(),
                    label: "Custom CA Certificate (PEM)".to_owned(),
                    kind: "textarea".to_owned(),
                    required: false,
                    default: None,
                    placeholder: None,
                    hint: Some("Optional PEM bundle used by verify-ca / verify-full".to_owned()),
                    options: Vec::new(),
                },
            ],
            default_retry_max: 0,
        }
    }

    fn resolve(&self, inputs: &serde_json::Value) -> Result<ResolvedSource, ValidationError> {
        let cfg: MysqlSourceConfig = serde_json::from_value(inputs.clone())?;
        cfg.validate().map_err(ValidationError::new)?;
        Ok(ResolvedSource {
            handler: "mysql".to_owned(),
            ..Default::default()
        })
    }
}
