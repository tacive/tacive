//! Official MCP Server connector backed by [`crate::handlers::McpHandler`].

use tacive_sdk::{
    Connector, ConnectorIcon, ConnectorManifest, FormField, ResolvedSource, ValidationError,
};

use crate::handlers::mcp::McpSourceConfig;

/// Built-in Model Context Protocol (MCP) server connector definition.
pub struct McpConnector;

impl Connector for McpConnector {
    fn manifest(&self) -> ConnectorManifest {
        ConnectorManifest {
            slug: "mcp".to_owned(),
            name: "MCP Server".to_owned(),
            brand: Some("MCP".to_owned()),
            icon: Some(ConnectorIcon::simple(
                "M13.85 0a4.16 4.16 0 0 0-2.95 1.217L1.456 10.66a.835.835 0 0 0 0 1.18.835.835 0 0 0 1.18 0l9.442-9.442a2.49 2.49 0 0 1 3.541 0 2.49 2.49 0 0 1 0 3.541L8.59 12.97l-.1.1a.835.835 0 0 0 0 1.18.835.835 0 0 0 1.18 0l.1-.098 7.03-7.034a2.49 2.49 0 0 1 3.542 0l.049.05a2.49 2.49 0 0 1 0 3.54l-8.54 8.54a1.96 1.96 0 0 0 0 2.755l1.753 1.753a.835.835 0 0 0 1.18 0 .835.835 0 0 0 0-1.18l-1.753-1.753a.266.266 0 0 1 0-.394l8.54-8.54a4.185 4.185 0 0 0 0-5.9l-.05-.05a4.16 4.16 0 0 0-2.95-1.218c-.2 0-.401.02-.6.048a4.17 4.17 0 0 0-1.17-3.552A4.16 4.16 0 0 0 13.85 0m0 3.333a.84.84 0 0 0-.59.245L6.275 10.56a4.186 4.186 0 0 0 0 5.902 4.186 4.186 0 0 0 5.902 0L19.16 9.48a.835.835 0 0 0 0-1.18.835.835 0 0 0-1.18 0l-6.985 6.984a2.49 2.49 0 0 1-3.54 0 2.49 2.49 0 0 1 0-3.54l6.983-6.985a.835.835 0 0 0 0-1.18.84.84 0 0 0-.59-.245",
            )),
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
