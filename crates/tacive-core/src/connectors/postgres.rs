//! Official PostgreSQL source connector backed by [`crate::handlers::PostgresHandler`].

use tacive_sdk::{Connector, ConnectorManifest, FormField, ResolvedSource, ValidationError};

use crate::handlers::postgres::PostgresSourceConfig;

/// Built-in PostgreSQL connector definition.
pub struct PostgresConnector;

impl Connector for PostgresConnector {
    fn manifest(&self) -> ConnectorManifest {
        ConnectorManifest {
            slug: "postgres".to_owned(),
            name: "PostgreSQL".to_owned(),
            brand: Some("PostgreSQL".to_owned()),
            handler: "postgres".to_owned(),
            summary: "Pooled native PostgreSQL + OpenSSL connection with SQL AST policy checks, read-only transaction wrapping, and query cancellation."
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
                    placeholder: Some("db.internal.example".to_owned()),
                    hint: Some("Hostname or IP of the PostgreSQL server".to_owned()),
                    options: Vec::new(),
                },
                FormField {
                    name: "port".to_owned(),
                    label: "Port".to_owned(),
                    kind: "number".to_owned(),
                    required: false,
                    default: Some("5432".to_owned()),
                    placeholder: Some("5432".to_owned()),
                    hint: None,
                    options: Vec::new(),
                },
                FormField {
                    name: "database".to_owned(),
                    label: "Database".to_owned(),
                    kind: "text".to_owned(),
                    required: true,
                    default: None,
                    placeholder: Some("postgres".to_owned()),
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
                    hint: Some("Force BEGIN READ ONLY on all queries for this source".to_owned()),
                    options: Vec::new(),
                },
                FormField {
                    name: "default_schema".to_owned(),
                    label: "Default Schema".to_owned(),
                    kind: "text".to_owned(),
                    required: false,
                    default: Some("public".to_owned()),
                    placeholder: Some("public".to_owned()),
                    hint: None,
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
        let cfg: PostgresSourceConfig = serde_json::from_value(inputs.clone())?;
        cfg.validate().map_err(ValidationError::new)?;
        Ok(ResolvedSource {
            handler: "postgres".to_owned(),
            ..Default::default()
        })
    }
}
