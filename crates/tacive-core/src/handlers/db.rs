//! Shared database handler primitives, TLS mode, request/result envelopes, and cancel guards.

#[cfg(any(feature = "postgres", feature = "mysql", feature = "sidecar"))]
use std::collections::HashMap;
#[cfg(any(feature = "postgres", feature = "mysql", feature = "sidecar"))]
use std::sync::{Arc, Mutex};

#[cfg(any(feature = "postgres", feature = "mysql", feature = "sidecar"))]
use axum::body::{Body, to_bytes};
#[cfg(any(feature = "postgres", feature = "mysql", feature = "sidecar"))]
use http::StatusCode;
use http::{HeaderMap, HeaderName, HeaderValue};
#[cfg(any(feature = "postgres", feature = "mysql"))]
use openssl::x509::X509;
#[cfg(any(feature = "postgres", feature = "mysql", feature = "sidecar"))]
use serde::Deserialize;
#[cfg(any(feature = "postgres", feature = "mysql"))]
use serde::Serialize;
#[cfg(any(feature = "postgres", feature = "mysql"))]
use tacive_sdk::RequestCtx;
#[cfg(any(feature = "postgres", feature = "mysql", feature = "sidecar"))]
use tacive_sdk::{CallerIdentity, HandlerError};

#[cfg(any(feature = "postgres", feature = "mysql", feature = "sidecar"))]
pub const MAX_DB_BODY_BYTES: usize = 1024 * 1024;
#[cfg(any(feature = "postgres", feature = "mysql", feature = "sidecar"))]
pub const MAX_BATCH_QUERIES: usize = 16;
#[cfg(any(feature = "postgres", feature = "mysql", feature = "sidecar"))]
pub const MAX_ACTIVE_CANCELS: usize = 4_096;
#[cfg(any(feature = "postgres", feature = "mysql"))]
pub const STRUCTURE_MAX_ROWS: usize = 5_000;
#[cfg(any(feature = "postgres", feature = "mysql"))]
pub const STRUCTURE_MAX_BYTES: usize = 4 * 1024 * 1024;

/// Common TLS verification mode shared by PostgreSQL and MySQL handlers.
#[cfg(any(feature = "postgres", feature = "mysql"))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DbSslMode {
    Disable,
    Prefer,
    Require,
    #[serde(alias = "verify_ca")]
    VerifyCa,
    #[default]
    #[serde(alias = "verify_full")]
    VerifyFull,
}

#[cfg(any(feature = "postgres", feature = "mysql"))]
#[derive(Default, Deserialize)]
pub(crate) struct DbSecret {
    pub username: Option<String>,
    pub user: Option<String>,
    pub password: Option<String>,
    pub token: Option<String>,
}

#[cfg(any(feature = "postgres", feature = "mysql"))]
impl std::fmt::Debug for DbSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DbSecret")
            .field("username", &self.username)
            .field("user", &self.user)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("token", &self.token.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

#[cfg(any(feature = "postgres", feature = "mysql", feature = "sidecar"))]
#[derive(Debug, Clone, Copy, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum RowFormat {
    #[default]
    Objects,
    Arrays,
}

#[cfg(any(feature = "postgres", feature = "mysql", feature = "sidecar"))]
#[derive(Debug, Deserialize)]
pub(crate) struct QueryRequestBody {
    pub sql: Option<String>,
    #[serde(default)]
    pub params: Vec<serde_json::Value>,
    #[serde(default)]
    pub queries: Vec<QueryItemBody>,
    pub max_rows: Option<usize>,
    #[serde(default)]
    pub row_format: RowFormat,
    pub query_id: Option<String>,
}

#[cfg(any(feature = "postgres", feature = "mysql", feature = "sidecar"))]
#[derive(Debug, Deserialize)]
pub(crate) struct QueryItemBody {
    pub sql: String,
    #[serde(default)]
    pub params: Vec<serde_json::Value>,
}

#[cfg(any(feature = "postgres", feature = "mysql", feature = "sidecar"))]
impl QueryRequestBody {
    pub fn to_items(&self) -> Result<(Vec<QueryItemBody>, bool), HandlerError> {
        if !self.queries.is_empty() {
            if self.sql.is_some() {
                return Err(HandlerError::new(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "specify either `sql` or `queries`, not both",
                ));
            }
            if self.queries.len() > MAX_BATCH_QUERIES {
                return Err(HandlerError::new(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    format!("at most {MAX_BATCH_QUERIES} queries allowed per batch"),
                ));
            }
            let items = self
                .queries
                .iter()
                .map(|q| QueryItemBody {
                    sql: q.sql.clone(),
                    params: q.params.clone(),
                })
                .collect();
            return Ok((items, true));
        }
        let Some(sql) = &self.sql else {
            return Err(HandlerError::new(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "missing `sql` query string",
            ));
        };
        Ok((
            vec![QueryItemBody {
                sql: sql.clone(),
                params: self.params.clone(),
            }],
            false,
        ))
    }
}

#[cfg(any(feature = "postgres", feature = "mysql", feature = "sidecar"))]
#[derive(Debug, Deserialize)]
pub(crate) struct CancelBody {
    pub query_id: String,
}

#[cfg(any(feature = "postgres", feature = "mysql", feature = "sidecar"))]
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct LocalCancelPayload {
    pub caller_owner: String,
    pub query_id: String,
}

#[cfg(any(feature = "postgres", feature = "mysql"))]
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ColumnMeta {
    pub name: String,
    pub type_name: String,
}

#[cfg(any(feature = "postgres", feature = "mysql"))]
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct QueryResultPayload {
    pub columns: Vec<ColumnMeta>,
    pub rows: Vec<serde_json::Value>,
    pub row_count: usize,
    pub truncated: bool,
}

#[cfg(any(feature = "postgres", feature = "mysql", feature = "sidecar"))]
pub(crate) struct ActiveCancelEntry<T> {
    #[cfg_attr(not(any(feature = "postgres", feature = "mysql")), allow(dead_code))]
    pub handle: T,
    pub owner: String,
}

#[cfg(any(feature = "postgres", feature = "mysql", feature = "sidecar"))]
pub(crate) struct CancelRegistrationGuard<T> {
    cancels: Arc<Mutex<HashMap<String, ActiveCancelEntry<T>>>>,
    query_id: String,
    registered: bool,
}

#[cfg(any(feature = "postgres", feature = "mysql", feature = "sidecar"))]
impl<T> Drop for CancelRegistrationGuard<T> {
    fn drop(&mut self) {
        if self.registered
            && let Ok(mut map) = self.cancels.lock()
        {
            map.remove(&self.query_id);
        }
    }
}

#[cfg(any(feature = "postgres", feature = "mysql", feature = "sidecar"))]
pub(crate) fn register_cancel<T>(
    cancels: Arc<Mutex<HashMap<String, ActiveCancelEntry<T>>>>,
    query_id: String,
    active: ActiveCancelEntry<T>,
) -> Result<CancelRegistrationGuard<T>, HandlerError> {
    let mut registered = false;
    if let Ok(mut map) = cancels.lock() {
        if map.contains_key(&query_id) {
            return Err(HandlerError::new(
                StatusCode::CONFLICT,
                "duplicate_query_id",
                format!("query `{query_id}` is already active"),
            ));
        }
        if map.len() < MAX_ACTIVE_CANCELS {
            map.insert(query_id.clone(), active);
            registered = true;
        }
    }
    Ok(CancelRegistrationGuard {
        cancels,
        query_id,
        registered,
    })
}

#[cfg(any(feature = "postgres", feature = "mysql", feature = "sidecar"))]
pub(crate) fn caller_owner_key(caller: &CallerIdentity) -> String {
    if let Some(sub) = &caller.subject {
        return format!("sub:{sub}");
    }
    if let Some(kid) = &caller.key_id {
        return format!("key:{kid}");
    }
    if let Some(tid) = &caller.token_id {
        return format!("tok:{tid}");
    }
    "anonymous".to_owned()
}

#[cfg(any(feature = "postgres", feature = "mysql", feature = "sidecar"))]
pub(crate) fn validate_query_id(raw: &str) -> Result<&str, HandlerError> {
    let qid = raw.trim();
    if qid.is_empty() || qid.len() > 128 || !qid.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(HandlerError::new(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "query_id must be 1..=128 printable ASCII non-whitespace characters",
        ));
    }
    Ok(qid)
}

#[cfg(any(feature = "postgres", feature = "mysql", feature = "sidecar"))]
pub(crate) fn scoped_cancel_key(owner: &str, qid: &str) -> String {
    format!("{owner}\0{qid}")
}

#[cfg(any(feature = "postgres", feature = "mysql", feature = "sidecar"))]
pub(crate) async fn parse_cancel_request(
    caller: &CallerIdentity,
    req: http::Request<Body>,
) -> Result<(String, String), HandlerError> {
    let (_, body) = req.into_parts();
    let bytes = to_bytes(body, 16 * 1024).await.map_err(|_| {
        HandlerError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "payload_too_large",
            "cancel payload too large",
        )
    })?;
    let body: CancelBody = serde_json::from_slice(&bytes).map_err(|e| {
        HandlerError::new(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            format!("invalid cancel JSON: {e}"),
        )
    })?;
    let qid = validate_query_id(&body.query_id)?.to_owned();
    let caller_owner = caller_owner_key(caller);
    if caller_owner == "anonymous" {
        return Err(HandlerError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "anonymous callers cannot cancel database queries",
        ));
    }
    Ok((caller_owner, qid))
}

#[cfg(any(feature = "postgres", feature = "mysql", feature = "sidecar"))]
pub(crate) fn parse_local_cancel_payload(
    payload: serde_json::Value,
) -> Result<(String, String), HandlerError> {
    let parsed: LocalCancelPayload = serde_json::from_value(payload).map_err(|e| {
        HandlerError::new(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            format!("invalid cancel_local_query payload: {e}"),
        )
    })?;
    let owner = parsed.caller_owner.trim();
    if owner.is_empty() || owner == "anonymous" {
        return Err(HandlerError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "anonymous callers cannot cancel database queries",
        ));
    }
    let qid = validate_query_id(&parsed.query_id)?.to_owned();
    Ok((owner.to_owned(), qid))
}

#[cfg(any(feature = "postgres", feature = "mysql"))]
pub(crate) fn structure_table_allowed(
    ctx: &RequestCtx,
    dialect: &str,
    schema: &str,
    table: &str,
) -> bool {
    let qualified = format!(
        "{}.{}",
        schema.to_ascii_lowercase(),
        table.to_ascii_lowercase()
    );
    let mut select_attrs = std::collections::BTreeMap::new();
    select_attrs.insert("sql.dialect".to_owned(), serde_json::json!(dialect));
    select_attrs.insert("sql.operation".to_owned(), serde_json::json!("select"));
    let select_dec = ctx.evaluate_policy(
        &tacive_sdk::PolicyInput {
            action: "sql:select".to_owned(),
            resources: vec![qualified.clone()],
            attrs: select_attrs,
        },
        None,
    );
    if select_dec.effect == "deny" {
        return false;
    }

    let mut struct_attrs = std::collections::BTreeMap::new();
    struct_attrs.insert("sql.dialect".to_owned(), serde_json::json!(dialect));
    struct_attrs.insert("sql.operation".to_owned(), serde_json::json!("structure"));
    ctx.evaluate_policy(
        &tacive_sdk::PolicyInput {
            action: "sql:structure".to_owned(),
            resources: vec![qualified],
            attrs: struct_attrs,
        },
        None,
    )
    .allowed
}

pub(crate) fn add_governor_headers(headers: &mut HeaderMap, queued_ms: u64, remaining_slots: u32) {
    if let Ok(v) = HeaderValue::from_str(&queued_ms.to_string()) {
        headers.insert(HeaderName::from_static("x-tacive-queued-ms"), v);
    }
    if let Ok(v) = HeaderValue::from_str(&remaining_slots.to_string()) {
        headers.insert(HeaderName::from_static("x-tacive-remaining-slots"), v);
    }
}

#[cfg(any(feature = "postgres", feature = "mysql"))]
pub(crate) fn validate_pem_certs(pem: &str, field_name: &str) -> Result<(), String> {
    let trimmed = pem.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    let certs = X509::stack_from_pem(trimmed.as_bytes())
        .map_err(|e| format!("invalid {field_name}: {e}"))?;
    if certs.is_empty() {
        return Err(format!("{field_name} contained no X.509 certificates"));
    }
    Ok(())
}
