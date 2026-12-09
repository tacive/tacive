//! Official Amazon Selling Partner API (SP-API) connector.
//!
//! Unifies Seller/Vendor Central consent routing (23 stores), LWA OAuth
//! Connect quirks (`application_id`, `spapi_oauth_code`, `selling_partner_id`),
//! runtime request headers (`x-amz-access-token`, `x-amz-date`, `user-agent`),
//! and `x-amzn-RateLimit-Limit` parsing.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use http::{HeaderMap, HeaderValue, StatusCode};
use serde::Deserialize;
use tacive_sdk::{
    Connector, ConnectorManifest, FormField, HandlerError, HttpHooks, OAuthConnectSpec,
    OriginRoute, OutboundHttp, RateHint, RequestCtx, ResolvedSource, ResponseFeedback,
    ValidationError,
};

struct StoreInfo {
    code: &'static str,
    label: &'static str,
    seller_host: &'static str,
    vendor_host: &'static str,
    region: &'static str,
}

const SP_API_STORES: &[StoreInfo] = &[
    StoreInfo {
        code: "us",
        label: "United States",
        seller_host: "sellercentral.amazon.com",
        vendor_host: "vendorcentral.amazon.com",
        region: "na",
    },
    StoreInfo {
        code: "ca",
        label: "Canada",
        seller_host: "sellercentral.amazon.ca",
        vendor_host: "vendorcentral.amazon.ca",
        region: "na",
    },
    StoreInfo {
        code: "mx",
        label: "Mexico",
        seller_host: "sellercentral.amazon.com.mx",
        vendor_host: "vendorcentral.amazon.com.mx",
        region: "na",
    },
    StoreInfo {
        code: "br",
        label: "Brazil",
        seller_host: "sellercentral.amazon.com.br",
        vendor_host: "vendorcentral.amazon.com.br",
        region: "na",
    },
    StoreInfo {
        code: "uk",
        label: "United Kingdom",
        seller_host: "sellercentral-europe.amazon.com",
        vendor_host: "vendorcentral.amazon.co.uk",
        region: "eu",
    },
    StoreInfo {
        code: "de",
        label: "Germany",
        seller_host: "sellercentral-europe.amazon.com",
        vendor_host: "vendorcentral.amazon.de",
        region: "eu",
    },
    StoreInfo {
        code: "fr",
        label: "France",
        seller_host: "sellercentral-europe.amazon.com",
        vendor_host: "vendorcentral.amazon.fr",
        region: "eu",
    },
    StoreInfo {
        code: "it",
        label: "Italy",
        seller_host: "sellercentral-europe.amazon.com",
        vendor_host: "vendorcentral.amazon.it",
        region: "eu",
    },
    StoreInfo {
        code: "es",
        label: "Spain",
        seller_host: "sellercentral-europe.amazon.com",
        vendor_host: "vendorcentral.amazon.es",
        region: "eu",
    },
    StoreInfo {
        code: "ie",
        label: "Ireland",
        seller_host: "sellercentral.amazon.ie",
        vendor_host: "vendorcentral.amazon.ie",
        region: "eu",
    },
    StoreInfo {
        code: "nl",
        label: "Netherlands",
        seller_host: "sellercentral.amazon.nl",
        vendor_host: "vendorcentral.amazon.nl",
        region: "eu",
    },
    StoreInfo {
        code: "be",
        label: "Belgium",
        seller_host: "sellercentral.amazon.com.be",
        vendor_host: "vendorcentral.amazon.com.be",
        region: "eu",
    },
    StoreInfo {
        code: "se",
        label: "Sweden",
        seller_host: "sellercentral.amazon.se",
        vendor_host: "vendorcentral.amazon.se",
        region: "eu",
    },
    StoreInfo {
        code: "pl",
        label: "Poland",
        seller_host: "sellercentral.amazon.pl",
        vendor_host: "vendorcentral.amazon.pl",
        region: "eu",
    },
    StoreInfo {
        code: "tr",
        label: "Turkey",
        seller_host: "sellercentral.amazon.com.tr",
        vendor_host: "vendorcentral.amazon.com.tr",
        region: "eu",
    },
    StoreInfo {
        code: "za",
        label: "South Africa",
        seller_host: "sellercentral.amazon.co.za",
        vendor_host: "vendorcentral.amazon.co.za",
        region: "eu",
    },
    StoreInfo {
        code: "eg",
        label: "Egypt",
        seller_host: "sellercentral.amazon.eg",
        vendor_host: "vendorcentral.amazon.me",
        region: "eu",
    },
    StoreInfo {
        code: "sa",
        label: "Saudi Arabia",
        seller_host: "sellercentral.amazon.sa",
        vendor_host: "vendorcentral.amazon.me",
        region: "eu",
    },
    StoreInfo {
        code: "ae",
        label: "United Arab Emirates",
        seller_host: "sellercentral.amazon.ae",
        vendor_host: "vendorcentral.amazon.me",
        region: "eu",
    },
    StoreInfo {
        code: "in",
        label: "India",
        seller_host: "sellercentral.amazon.in",
        vendor_host: "www.vendorcentral.in",
        region: "eu",
    },
    StoreInfo {
        code: "jp",
        label: "Japan",
        seller_host: "sellercentral.amazon.co.jp",
        vendor_host: "vendorcentral.amazon.co.jp",
        region: "fe",
    },
    StoreInfo {
        code: "au",
        label: "Australia",
        seller_host: "sellercentral.amazon.com.au",
        vendor_host: "vendorcentral.amazon.com.au",
        region: "fe",
    },
    StoreInfo {
        code: "sg",
        label: "Singapore",
        seller_host: "sellercentral.amazon.sg",
        vendor_host: "vendorcentral.amazon.com.sg",
        region: "fe",
    },
];

#[derive(Debug, Clone, Copy, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AccountKind {
    #[default]
    Seller,
    Vendor,
}

#[derive(Debug, Deserialize)]
pub struct SpApiInputs {
    #[serde(default)]
    pub account: AccountKind,
    #[serde(default = "default_store")]
    pub store: String,
    #[serde(default)]
    pub application_id: Option<String>,
    #[serde(default)]
    pub draft: bool,
    #[serde(default)]
    pub sandbox: bool,
}

fn default_store() -> String {
    "us".to_owned()
}

pub struct AmazonSpApi;

impl Connector for AmazonSpApi {
    fn manifest(&self) -> ConnectorManifest {
        ConnectorManifest {
            slug: "amazon-sp-api".to_owned(),
            name: "Amazon Selling Partner API".to_owned(),
            brand: Some("Amazon SP-API".to_owned()),
            handler: "http".to_owned(),
            summary: "One source per seller or vendor account. Authorizes via Seller Central or Vendor Central LWA OAuth.".to_owned(),
            docs: Some("/docs/knowledge-base/amazon-sp-api".to_owned()),
            needs_login_uri: true,
            managed_app_fields: vec![
                "application_id".to_owned(),
                "client_id".to_owned(),
                "client_secret".to_owned(),
            ],
            fields: vec![
                FormField {
                    name: "account".into(),
                    label: "Account type".into(),
                    kind: "select".into(),
                    required: true,
                    default: Some("seller".into()),
                    placeholder: None,
                    hint: Some("Vendor apps authorize in Vendor Central, seller apps in Seller Central.".into()),
                    options: vec![
                        ("seller".into(), "Seller Central".into()),
                        ("vendor".into(), "Vendor Central".into()),
                    ],
                },
                FormField {
                    name: "store".into(),
                    label: "Store".into(),
                    kind: "select".into(),
                    required: true,
                    default: Some("us".into()),
                    placeholder: None,
                    hint: None,
                    options: SP_API_STORES
                        .iter()
                        .map(|s| (s.code.to_owned(), s.label.to_owned()))
                        .collect(),
                },
                FormField {
                    name: "application_id".into(),
                    label: "SP-API application ID".into(),
                    kind: "text".into(),
                    required: false,
                    default: None,
                    placeholder: Some("amzn1.sp.solution....".into()),
                    hint: Some("From your app in Solution Provider Portal (starts with amzn1.).".into()),
                    options: Vec::new(),
                },
                FormField {
                    name: "draft".into(),
                    label: "The app is still in Draft (adds version=beta)".into(),
                    kind: "checkbox".into(),
                    required: false,
                    default: None,
                    placeholder: None,
                    hint: None,
                    options: Vec::new(),
                },
            ],
            default_retry_max: 3,
        }
    }

    fn resolve(&self, inputs: &serde_json::Value) -> Result<ResolvedSource, ValidationError> {
        let parsed: SpApiInputs = serde_json::from_value(inputs.clone())?;
        let store = SP_API_STORES
            .iter()
            .find(|s| s.code == parsed.store)
            .ok_or_else(|| {
                ValidationError::new(format!("unknown Amazon store `{}`", parsed.store))
            })?;

        if let Some(app_id) = parsed
            .application_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && (!app_id.starts_with("amzn1.") || app_id.len() < 10)
        {
            return Err(ValidationError::new(
                "SP-API application_id must start with `amzn1.`",
            ));
        }

        let consent_host = match parsed.account {
            AccountKind::Seller => store.seller_host,
            AccountKind::Vendor => store.vendor_host,
        };
        let host_prefix = if parsed.sandbox {
            "sandbox.sellingpartnerapi"
        } else {
            "sellingpartnerapi"
        };
        let origin = format!("https://{host_prefix}-{}.amazon.com", store.region);

        let mut authorize_params = Vec::new();
        if parsed.draft {
            authorize_params.push(("version".to_owned(), "beta".to_owned()));
        }

        Ok(ResolvedSource {
            handler: "http".to_owned(),
            origins: vec![OriginRoute {
                origin,
                path_prefix: None,
            }],
            retry_max: 3,
            oauth_connect: Some(OAuthConnectSpec {
                authorize_url: format!("https://{consent_host}/apps/authorize/consent"),
                token_url: "https://api.amazon.com/auth/o2/token".to_owned(),
                scopes: String::new(),
                pkce: false,
                oauth_params: false,
                authorize_params,
                client_param: "application_id".to_owned(),
                client_param_value: parsed.application_id,
                code_param: "spapi_oauth_code".to_owned(),
                account_param: Some("selling_partner_id".to_owned()),
                access_token_header: "x-amz-access-token".to_owned(),
            }),
            http_hooks: Some(Arc::new(SpApiHttpHooks)),
            db_hooks: None,
        })
    }
}

pub struct SpApiHttpHooks;

#[async_trait]
impl HttpHooks for SpApiHttpHooks {
    async fn before_send(
        &self,
        ctx: &RequestCtx,
        req: &mut OutboundHttp,
    ) -> Result<(), HandlerError> {
        let token = ctx.oauth2_token().await?;
        let mut token_val = HeaderValue::from_str(&token).map_err(|_| {
            HandlerError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "invalid_credential",
                "LWA access token contains invalid header characters",
            )
        })?;
        token_val.set_sensitive(true);

        req.headers.remove("authorization");
        req.headers.insert("x-amz-access-token", token_val);

        let amz_date = format_amz_utc_now();
        req.headers.insert(
            "x-amz-date",
            HeaderValue::from_str(&amz_date).expect("ASCII ISO basic date"),
        );
        req.headers
            .entry("user-agent")
            .or_insert_with(|| HeaderValue::from_static("tacive"));
        Ok(())
    }

    fn classify_response(
        &self,
        status: StatusCode,
        headers: &HeaderMap,
        _body_peek: Option<&[u8]>,
    ) -> ResponseFeedback {
        let mut fb = ResponseFeedback::standard(status, headers);
        if let Some(rpm) = parse_sp_api_rate_limit(headers) {
            fb.rate_hint = Some(RateHint::rpm(rpm));
        }
        fb
    }
}

fn parse_sp_api_rate_limit(headers: &HeaderMap) -> Option<u32> {
    let raw = headers.get("x-amzn-ratelimit-limit")?.to_str().ok()?.trim();
    let rps: f64 = raw.parse().ok()?;
    if !rps.is_finite() || rps <= 0.0 {
        return None;
    }
    Some((rps * 60.0).floor().max(1.0) as u32)
}

/// Format current UTC timestamp as `YYYYMMDDTHHMMSSZ` without external date crates.
pub fn format_amz_utc_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    format_amz_utc_secs(secs)
}

pub fn format_amz_utc_secs(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    let sod = unix_secs % 86_400;
    let hour = sod / 3_600;
    let min = (sod % 3_600) / 60;
    let sec = sod % 60;

    // Howard Hinnant civil-from-days algorithm (UTC).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };

    format!("{year:04}{m:02}{d:02}T{hour:02}{min:02}{sec:02}Z")
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    #[test]
    fn resolves_eu_seller_and_fe_vendor_stores() {
        let sp = AmazonSpApi;

        let de = sp
            .resolve(&serde_json::json!({
                "account": "seller",
                "store": "de",
                "application_id": "amzn1.sp.solution.abc123",
                "draft": true
            }))
            .unwrap();
        assert_eq!(
            de.origins[0].origin,
            "https://sellingpartnerapi-eu.amazon.com"
        );
        let oauth = de.oauth_connect.as_ref().unwrap();
        assert_eq!(
            oauth.authorize_url,
            "https://sellercentral-europe.amazon.com/apps/authorize/consent"
        );
        assert!(!oauth.pkce);
        assert_eq!(oauth.code_param, "spapi_oauth_code");
        assert_eq!(oauth.account_param.as_deref(), Some("selling_partner_id"));
        assert_eq!(
            oauth.authorize_params,
            vec![("version".to_owned(), "beta".to_owned())]
        );

        let mut cb_query = BTreeMap::new();
        cb_query.insert("spapi_oauth_code".into(), "ANabc123".into());
        cb_query.insert("selling_partner_id".into(), "A3TESTSELLER".into());
        let cb = sp.parse_callback(&cb_query, oauth).unwrap();
        assert_eq!(cb.code, "ANabc123");
        assert_eq!(cb.account_id.as_deref(), Some("A3TESTSELLER"));

        let jp = sp
            .resolve(&serde_json::json!({
                "account": "vendor",
                "store": "jp",
                "sandbox": true
            }))
            .unwrap();
        assert_eq!(
            jp.origins[0].origin,
            "https://sandbox.sellingpartnerapi-fe.amazon.com"
        );
        assert_eq!(
            jp.oauth_connect.unwrap().authorize_url,
            "https://vendorcentral.amazon.co.jp/apps/authorize/consent"
        );
    }

    #[test]
    fn formats_amz_date_and_parses_rate_limit_header() {
        assert_eq!(format_amz_utc_secs(0), "19700101T000000Z");
        assert_eq!(format_amz_utc_secs(1_700_000_000), "20231114T221320Z");

        let mut headers = HeaderMap::new();
        headers.insert("x-amzn-ratelimit-limit", "0.5".parse().unwrap());
        let fb = SpApiHttpHooks.classify_response(StatusCode::OK, &headers, None);
        assert!(!fb.throttled);
        assert_eq!(fb.rate_hint, Some(RateHint::rpm(30)));
    }
}
