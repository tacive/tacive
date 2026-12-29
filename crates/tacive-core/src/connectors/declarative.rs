//! Declarative `.toml` source connector loader (zero-code 80%+ path).

use std::collections::BTreeMap;
use std::sync::Arc;

use serde::Deserialize;
use tacive_sdk::{
    Connector, ConnectorIcon, ConnectorManifest, FormField, OAuthConnectSpec, OriginRoute,
    ResolvedSource, ValidationError,
};

use crate::http_auth::{HttpAuthHooks, HttpOutboundAuth};

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeclarativeAuthMethod {
    #[default]
    None,
    #[serde(alias = "bearer")]
    BearerStatic,
    ApiKey,
    Basic,
    #[serde(rename = "oauth2", alias = "o_auth2")]
    OAuth2,
    #[serde(rename = "aws_sigv4")]
    AwsSigV4,
}

/// Optional OAuth 2.0 Connect specification inside a declarative `.toml` template.
#[derive(Debug, Clone, Deserialize)]
pub struct DeclarativeOAuthSpec {
    pub authorize_url: String,
    pub token_url: String,
    #[serde(default)]
    pub scopes: String,
    #[serde(default = "default_true")]
    pub pkce: bool,
    #[serde(default)]
    pub authorize_params: BTreeMap<String, String>,
    #[serde(default)]
    pub access_token_header: Option<String>,
}

fn default_true() -> bool {
    true
}

/// Shape of a declarative connector `.toml` file (e.g. `connectors/stripe.toml`).
#[derive(Debug, Clone, Deserialize)]
pub struct DeclarativeSpec {
    pub slug: String,
    pub name: String,
    #[serde(default)]
    pub brand: Option<String>,
    #[serde(default)]
    pub icon: Option<ConnectorIcon>,
    #[serde(default = "default_handler")]
    pub handler: String,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub docs: Option<String>,
    pub origin: String,
    #[serde(default)]
    pub auth_method: DeclarativeAuthMethod,
    #[serde(default)]
    pub auth_header: Option<String>,
    #[serde(default)]
    pub auth_prefix: Option<String>,
    #[serde(default)]
    pub auth_query_param: Option<String>,
    #[serde(default)]
    pub aws_region: Option<String>,
    #[serde(default)]
    pub aws_service: Option<String>,
    #[serde(default)]
    pub aws_unsigned_payload: bool,
    #[serde(default)]
    pub oauth: Option<DeclarativeOAuthSpec>,
    #[serde(default)]
    pub default_headers: BTreeMap<String, String>,
    #[serde(default)]
    pub retry_max: u8,
    #[serde(default)]
    pub fields: Vec<FormField>,
}

fn default_handler() -> String {
    "http".to_owned()
}

pub struct DeclarativeConnector {
    spec: DeclarativeSpec,
}

impl DeclarativeConnector {
    pub fn from_toml(toml_str: &str) -> anyhow::Result<Self> {
        let spec: DeclarativeSpec = toml::from_str(toml_str)?;
        Ok(Self { spec })
    }
}

impl Connector for DeclarativeConnector {
    fn manifest(&self) -> ConnectorManifest {
        ConnectorManifest {
            slug: self.spec.slug.clone(),
            name: self.spec.name.clone(),
            brand: self.spec.brand.clone(),
            icon: self.spec.icon.clone(),
            handler: self.spec.handler.clone(),
            summary: self.spec.summary.clone(),
            docs: self.spec.docs.clone(),
            needs_login_uri: self.spec.oauth.is_some(),
            managed_app_fields: Vec::new(),
            fields: self.spec.fields.clone(),
            default_retry_max: self.spec.retry_max,
        }
    }

    fn resolve(&self, inputs: &serde_json::Value) -> Result<ResolvedSource, ValidationError> {
        let origin = interpolate_template(&self.spec.origin, inputs, "origin")?;
        crate::net_guard::validate_outbound_url(&origin, false, false)
            .map_err(ValidationError::new)?;
        let use_oauth2 = self.spec.oauth.is_some()
            && inputs.get("auth_mode").and_then(|v| v.as_str()) == Some("oauth2");

        let outbound_auth = if use_oauth2 {
            HttpOutboundAuth::OAuth2 {
                header: self
                    .spec
                    .oauth
                    .as_ref()
                    .and_then(|o| o.access_token_header.clone())
                    .or_else(|| self.spec.auth_header.clone()),
                prefix: None,
            }
        } else {
            match self.spec.auth_method {
                DeclarativeAuthMethod::None => HttpOutboundAuth::None,
                DeclarativeAuthMethod::BearerStatic => HttpOutboundAuth::Bearer {
                    header: self.spec.auth_header.clone(),
                    prefix: self.spec.auth_prefix.clone(),
                },
                DeclarativeAuthMethod::ApiKey => HttpOutboundAuth::ApiKey {
                    header: self.spec.auth_header.clone(),
                    prefix: self.spec.auth_prefix.clone(),
                    query_param: self.spec.auth_query_param.clone(),
                },
                DeclarativeAuthMethod::Basic => HttpOutboundAuth::Basic,
                DeclarativeAuthMethod::OAuth2 => HttpOutboundAuth::OAuth2 {
                    header: self.spec.auth_header.clone(),
                    prefix: self.spec.auth_prefix.clone(),
                },
                DeclarativeAuthMethod::AwsSigV4 => {
                    let region_tpl = self.spec.aws_region.as_deref().ok_or_else(|| {
                        ValidationError::new("aws_sigv4 connector requires `aws_region`")
                    })?;
                    let service_tpl = self.spec.aws_service.as_deref().ok_or_else(|| {
                        ValidationError::new("aws_sigv4 connector requires `aws_service`")
                    })?;
                    let region = interpolate_template(region_tpl, inputs, "aws_region")?;
                    let service = interpolate_template(service_tpl, inputs, "aws_service")?;
                    HttpOutboundAuth::AwsSigV4 {
                        region,
                        service,
                        unsigned_payload: self.spec.aws_unsigned_payload,
                        use_ambient_identity: false,
                    }
                }
            }
        };

        let hooks = HttpAuthHooks::new(outbound_auth, self.spec.default_headers.clone())
            .map_err(ValidationError::new)?;

        let oauth_connect = self.spec.oauth.as_ref().map(|oauth| OAuthConnectSpec {
            authorize_url: oauth.authorize_url.clone(),
            token_url: oauth.token_url.clone(),
            scopes: oauth.scopes.clone(),
            pkce: oauth.pkce,
            authorize_params: oauth
                .authorize_params
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            access_token_header: oauth
                .access_token_header
                .clone()
                .unwrap_or_else(|| "authorization".to_owned()),
            ..Default::default()
        });

        Ok(ResolvedSource {
            handler: self.spec.handler.clone(),
            origins: vec![OriginRoute {
                origin,
                path_prefix: None,
            }],
            retry_max: self.spec.retry_max,
            oauth_connect,
            http_hooks: Some(Arc::new(hooks)),
            db_hooks: None,
        })
    }
}

fn interpolate_template(
    template: &str,
    inputs: &serde_json::Value,
    field_label: &str,
) -> Result<String, ValidationError> {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(start) = rest.find('{') {
        out.push_str(&rest[..start]);
        let after_brace = &rest[start + 1..];
        let Some(end) = after_brace.find('}') else {
            return Err(ValidationError::new(format!(
                "unclosed `{{` in connector {field_label}"
            )));
        };
        let key = &after_brace[..end];
        let val = inputs
            .get(key)
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ValidationError::new(format!("missing {field_label} field `{key}`")))?;
        if !is_valid_template_label(val) {
            return Err(ValidationError::new(format!(
                "invalid characters in {field_label} field `{key}`"
            )));
        }
        out.push_str(val);
        rest = &after_brace[end + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

fn is_valid_template_label(val: &str) -> bool {
    !val.is_empty()
        && val.len() <= 63
        && !val.starts_with('-')
        && !val.ends_with('-')
        && val.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn declarative_interpolates_placeholders() {
        let toml = r#"
slug = "shopify"
name = "Shopify Admin API"
origin = "https://{shop}.myshopify.com"
auth_method = "api_key"
auth_header = "x-shopify-access-token"
retry_max = 3
"#;
        let conn = DeclarativeConnector::from_toml(toml).unwrap();
        let resolved = conn
            .resolve(&serde_json::json!({ "shop": "acme-store" }))
            .unwrap();
        assert_eq!(
            resolved.origins[0].origin,
            "https://acme-store.myshopify.com"
        );
        assert_eq!(resolved.retry_max, 3);
    }

    #[test]
    fn declarative_supports_basic_oauth2_and_aws_sigv4_templates() {
        let basic_toml = r#"
slug = "twilio"
name = "Twilio"
origin = "https://api.twilio.com"
auth_method = "basic"
"#;
        let basic = DeclarativeConnector::from_toml(basic_toml).unwrap();
        assert!(!basic.manifest().needs_login_uri);
        assert!(basic.resolve(&serde_json::json!({})).is_ok());

        let oauth_toml = r#"
slug = "hubspot"
name = "HubSpot"
origin = "https://api.hubapi.com"
auth_method = "oauth2"

[oauth]
authorize_url = "https://app.hubspot.com/oauth/authorize"
token_url = "https://api.hubapi.com/oauth/v1/token"
scopes = "crm.objects.contacts.read"
"#;
        let hs = DeclarativeConnector::from_toml(oauth_toml).unwrap();
        assert!(hs.manifest().needs_login_uri);
        let hs_resolved = hs.resolve(&serde_json::json!({})).unwrap();
        assert!(hs_resolved.oauth_connect.is_some());

        let aws_toml = r#"
slug = "aws-bedrock"
name = "Amazon Bedrock"
origin = "https://bedrock-runtime.{region}.amazonaws.com"
auth_method = "aws_sigv4"
aws_region = "{region}"
aws_service = "bedrock"
"#;
        let bedrock = DeclarativeConnector::from_toml(aws_toml).unwrap();
        let resolved = bedrock
            .resolve(&serde_json::json!({ "region": "us-west-2" }))
            .unwrap();
        assert_eq!(
            resolved.origins[0].origin,
            "https://bedrock-runtime.us-west-2.amazonaws.com"
        );
        assert!(resolved.http_hooks.unwrap().needs_buffered_body());
    }

    #[test]
    fn bundled_connectors_toml_files_parse_and_validate() {
        let reg = crate::connectors::ConnectorRegistry::with_official();
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("connectors");
        let mut count = 0usize;
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().and_then(|s| s.to_str()) == Some("toml") {
                count += 1;
                let raw = std::fs::read_to_string(&path).unwrap();
                let conn = DeclarativeConnector::from_toml(&raw).unwrap();
                let manifest = conn.manifest();
                assert!(
                    reg.get(&manifest.slug).is_some(),
                    "bundled connector `{}` ({}) missing from ConnectorRegistry::with_official()",
                    manifest.slug,
                    path.display()
                );
                let mut inputs = serde_json::Map::new();
                for field in &manifest.fields {
                    if field.kind != "secret" && field.required {
                        let sample = field
                            .default
                            .as_deref()
                            .or(field.placeholder.as_deref())
                            .unwrap_or("sample");
                        inputs.insert(
                            field.name.clone(),
                            serde_json::Value::String(sample.to_owned()),
                        );
                    }
                }
                assert!(
                    conn.resolve(&serde_json::Value::Object(inputs)).is_ok(),
                    "bundled connector {} failed validation",
                    path.display()
                );
            }
        }
        assert!(
            count >= 14,
            "expected at least 14 bundled connectors, found {count}"
        );
    }

    #[test]
    fn declarative_template_rejects_self_reference_and_injection_chars() {
        let toml = r#"
slug = "shopify"
name = "Shopify Admin API"
origin = "https://{shop}.myshopify.com"
auth_method = "api_key"
auth_header = "x-shopify-access-token"
"#;
        let conn = DeclarativeConnector::from_toml(toml).unwrap();

        // C2: Self-referential `{shop}` must terminate immediately with error (no infinite loop/OOM).
        assert!(
            conn.resolve(&serde_json::json!({ "shop": "{shop}" }))
                .is_err()
        );
        // Injection characters (`@`, `/`, `#`, `\`, `:`, `.`) rejected in template label.
        for bad in [
            "evil.com#",
            "evil.com/",
            "user@evil",
            "sub.domain",
            "a\\b",
            "-leading",
            "trailing-",
        ] {
            assert!(
                conn.resolve(&serde_json::json!({ "shop": bad })).is_err(),
                "expected bad template label `{bad}` to be rejected"
            );
        }
    }

    #[test]
    fn github_and_linear_support_dual_mode_static_and_oauth2() {
        let reg = crate::connectors::ConnectorRegistry::with_official();
        for slug in ["github", "linear"] {
            let conn = reg.get(slug).unwrap();
            assert!(conn.manifest().needs_login_uri);

            let static_res = conn.resolve(&serde_json::json!({})).unwrap();
            assert!(static_res.oauth_connect.is_some());

            let oauth_res = conn
                .resolve(&serde_json::json!({ "auth_mode": "oauth2" }))
                .unwrap();
            assert!(oauth_res.oauth_connect.is_some());
            assert!(oauth_res.http_hooks.is_some());
        }
    }
}
