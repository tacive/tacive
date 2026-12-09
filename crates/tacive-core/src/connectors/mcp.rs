//! Official MCP Server connector backed by [`crate::handlers::McpHandler`].

use tacive_sdk::{Connector, ConnectorManifest, FormField, ResolvedSource, ValidationError};

use crate::handlers::mcp::McpSourceConfig;

/// Built-in Model Context Protocol (MCP) server connector definition.
pub struct McpConnector;

impl Connector for McpConnector {
    fn manifest(&self) -> ConnectorManifest {
        ConnectorManifest {
            slug: "mcp".to_owned(),
            name: "MCP Server".to_owned(),
            brand: Some("MCP".to_owned()),
            handler: "mcp".to_owned(),
            summary: "Governed Streamable HTTP & SSE MCP proxy with per-tool Mini-IAM policies, schema rug-pull pinning, and readOnlyHint enforcement."
                .to_owned(),
            docs: None,
            needs_login_uri: false,
            managed_app_fields: Vec::new(),
            fields: vec![
                FormField {
                    name: "url".to_owned(),
                    label: "Server URL".to_owned(),
                    kind: "text".to_owned(),
                    required: true,
                    default: None,
                    placeholder: Some("https://mcp.example.com/mcp".to_owned()),
                    hint: Some("Streamable HTTP endpoint URL of the upstream MCP server".to_owned()),
                    options: Vec::new(),
                },
                FormField {
                    name: "read_only".to_owned(),
                    label: "Read-Only Mode".to_owned(),
                    kind: "boolean".to_owned(),
                    required: false,
                    default: Some("false".to_owned()),
                    placeholder: None,
                    hint: Some("Allow only tools annotated with readOnlyHint: true".to_owned()),
                    options: Vec::new(),
                },
                FormField {
                    name: "pin_mode".to_owned(),
                    label: "Schema Pinning Mode".to_owned(),
                    kind: "select".to_owned(),
                    required: false,
                    default: Some("tofu".to_owned()),
                    placeholder: None,
                    hint: Some("Protect callers against mid-session tool schema mutations".to_owned()),
                    options: vec![
                        ("tofu".to_owned(), "Trust On First Use (TOFU)".to_owned()),
                        ("strict".to_owned(), "Strict (require explicit pins)".to_owned()),
                        ("off".to_owned(), "Off".to_owned()),
                    ],
                },
                FormField {
                    name: "tool_list_cache_ttl_secs".to_owned(),
                    label: "Tool List Cache TTL (seconds)".to_owned(),
                    kind: "number".to_owned(),
                    required: false,
                    default: Some("60".to_owned()),
                    placeholder: Some("60".to_owned()),
                    hint: Some("Seconds to cache upstream tools/list responses per caller (0..=300)".to_owned()),
                    options: Vec::new(),
                },
                FormField {
                    name: "auth_header".to_owned(),
                    label: "Auth Header Name".to_owned(),
                    kind: "text".to_owned(),
                    required: false,
                    default: None,
                    placeholder: Some("Authorization".to_owned()),
                    hint: Some("Outbound header carrying the static Vault token (defaults to Authorization)".to_owned()),
                    options: Vec::new(),
                },
                FormField {
                    name: "auth_prefix".to_owned(),
                    label: "Auth Header Prefix".to_owned(),
                    kind: "text".to_owned(),
                    required: false,
                    default: None,
                    placeholder: Some("Bearer ".to_owned()),
                    hint: Some("Prefix before the token value (defaults to 'Bearer ' with Authorization)".to_owned()),
                    options: Vec::new(),
                },
                FormField {
                    name: "request_timeout_ms".to_owned(),
                    label: "Request Timeout (ms)".to_owned(),
                    kind: "number".to_owned(),
                    required: false,
                    default: Some("30000".to_owned()),
                    placeholder: Some("30000".to_owned()),
                    hint: None,
                    options: Vec::new(),
                },
            ],
            default_retry_max: 0,
        }
    }

    fn resolve(&self, inputs: &serde_json::Value) -> Result<ResolvedSource, ValidationError> {
        let cfg: McpSourceConfig = serde_json::from_value(inputs.clone())?;
        cfg.validate().map_err(ValidationError::new)?;
        Ok(ResolvedSource {
            handler: "mcp".to_owned(),
            ..Default::default()
        })
    }
}
