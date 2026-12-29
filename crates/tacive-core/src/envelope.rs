//! Non-bypassable platform request envelope:
//!   1. Resolve source (`path` or `subdomain`)
//!   2. Authorize caller (IP policy, `tc_at_`/`sv_at_` Ed25519 tokens, API keys, read-only verbs)
//!   3. Delegate to the source's [`tacive_sdk::Handler`]
//!   4. Guarantee an access log record on every exit path.

use std::borrow::Cow;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use axum::body::Body;
use axum::extract::{ConnectInfo, State};
use axum::response::{IntoResponse, Response};
use http::{HeaderName, Request, StatusCode, Uri};
use serde::Deserialize;
use tacive_sdk::{CallerIdentity, HandlerError, RequestCtx};

use crate::auth::authorize_request;
use crate::governor::now_ms;
use crate::registry::{AccessLogEntry, SourceEntry};
use crate::server::AppState;

/// How inbound requests name their target source.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum ResolverMode {
    /// `/{source_id}/{rest}`
    #[default]
    Path,
    /// `{source_id}.{suffix}` (matches `*.tacive.cloud`).
    Subdomain { suffix: String },
}

impl ResolverMode {
    pub fn resolve(&self, host: Option<&str>, path_and_query: &str) -> Option<(String, String)> {
        match self {
            ResolverMode::Path => {
                let rest = path_and_query.strip_prefix('/')?;
                let end = rest.find(['/', '?']).unwrap_or(rest.len());
                let (source, tail) = rest.split_at(end);
                if source.is_empty() {
                    return None;
                }
                let upstream = if tail.starts_with('/') {
                    tail.to_owned()
                } else {
                    format!("/{tail}")
                };
                Some((source.to_owned(), upstream))
            }
            ResolverMode::Subdomain { suffix } => {
                let normalized_suffix =
                    format!(".{}", suffix.trim_start_matches('.').to_ascii_lowercase());
                let host_only = host?.split(':').next()?.to_ascii_lowercase();
                let source = host_only.strip_suffix(&normalized_suffix)?;
                if source.is_empty() || source.contains('.') {
                    return None;
                }
                Some((source.to_owned(), path_and_query.to_owned()))
            }
        }
    }
}

/// Core entrypoint for all caller traffic after `/__admin/*` routes.
pub async fn handle_envelope(State(state): State<Arc<AppState>>, req: Request<Body>) -> Response {
    let started = Instant::now();
    let host = req
        .headers()
        .get(http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .or_else(|| req.uri().host())
        .map(str::to_owned);

    let path_and_query = req
        .uri()
        .path_and_query()
        .map_or("/", |pq| pq.as_str())
        .to_owned();

    let Some((source_id, upstream_path)) = state.resolver.resolve(host.as_deref(), &path_and_query)
    else {
        return StatusCode::NOT_FOUND.into_response();
    };

    let Some(source) = state.sources.get(&source_id) else {
        return StatusCode::NOT_FOUND.into_response();
    };

    let peer_ip = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip());

    let method_str = req.method().as_str().to_owned();
    let request_kind = source
        .handler
        .request_kind_for_request(req.method(), &upstream_path);
    let now_sec = now_ms() / 1000;

    let auth_outcome = match authorize_request(
        req.method(),
        req.headers(),
        &source_id,
        &source.auth,
        peer_ip,
        source.enforces_method_scopes,
        now_sec,
    )
    .await
    {
        Ok(c) => c,
        Err(err) => {
            emit_access_log(
                &state,
                AccessLogEntry {
                    ts_ms: now_ms(),
                    source_id,
                    request_kind: Cow::Borrowed(request_kind),
                    method: method_str,
                    path: redact_log_path(&upstream_path),
                    status: err.status.as_u16(),
                    subject: None,
                    token_id: None,
                    error: Some(Cow::Borrowed(err.code)),
                    total_ms: started.elapsed().as_millis() as u64,
                    attrs: serde_json::Map::new(),
                },
            );
            return err.into_response();
        }
    };

    let mut caller = auth_outcome.caller;
    caller.peer_ip = peer_ip.map(|ip| ip.to_string());
    if let Some(jti) = caller.token_id.as_deref() {
        let revoked_err = match source.governor.is_token_revoked(jti).await {
            Ok(true) => Some(HandlerError::new(
                StatusCode::UNAUTHORIZED,
                "token_revoked",
                "access token has been revoked",
            )),
            Ok(false) => None,
            Err(err) => Some(err),
        };
        if let Some(err) = revoked_err {
            let mut attrs = serde_json::Map::new();
            attach_caller_session_attr(&caller, &mut attrs);
            emit_access_log(
                &state,
                AccessLogEntry {
                    ts_ms: now_ms(),
                    source_id,
                    request_kind: Cow::Borrowed(request_kind),
                    method: method_str,
                    path: redact_log_path(&upstream_path),
                    status: err.status.as_u16(),
                    subject: caller.subject,
                    token_id: caller.token_id,
                    error: Some(Cow::Borrowed(err.code)),
                    total_ms: started.elapsed().as_millis() as u64,
                    attrs,
                },
            );
            return err.into_response();
        }
    }
    dispatch_to_source(
        &state,
        source_id,
        source,
        caller,
        upstream_path,
        req,
        started,
        auth_outcome.strip_authorization,
        &auth_outcome.headers_to_strip,
        None,
    )
    .await
}

/// Dispatches an already-authenticated caller request directly through Layer 1's
/// non-bypassable envelope (credential hygiene, handler execution, policy checks,
/// governor admission, and per-operation access logging).
pub async fn dispatch_source_request(
    state: &AppState,
    source_id: &str,
    caller: CallerIdentity,
    upstream_path: String,
    req: Request<Body>,
    extra_log_attrs: Option<serde_json::Map<String, serde_json::Value>>,
) -> Response {
    let started = Instant::now();
    let Some(source) = state.sources.get(source_id) else {
        return HandlerError::new(
            StatusCode::NOT_FOUND,
            "unknown_source",
            format!("no source named `{source_id}`"),
        )
        .into_response();
    };
    dispatch_to_source(
        state,
        source_id.to_owned(),
        source,
        caller,
        upstream_path,
        req,
        started,
        true,
        &[],
        extra_log_attrs,
    )
    .await
}

/// Dispatch an already-authorized request through Layer 1's non-bypassable envelope
/// (credential stripping, handler execution, and access-log emission).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn dispatch_to_source(
    state: &AppState,
    source_id: String,
    source: Arc<SourceEntry>,
    caller: CallerIdentity,
    upstream_path: String,
    mut req: Request<Body>,
    started: Instant,
    strip_authorization: bool,
    headers_to_strip: &[HeaderName],
    extra_log_attrs: Option<serde_json::Map<String, serde_json::Value>>,
) -> Response {
    let method_str = req.method().as_str().to_owned();
    let request_kind = source
        .handler
        .request_kind_for_request(req.method(), &upstream_path);
    let logged_path = redact_log_path(&upstream_path);

    // Enforce credential hygiene in Layer 1 so neither built-in nor community
    // handlers can leak gateway keys/tokens upstream, while preserving caller
    // Bearer headers only on explicit unkeyed anonymous passthrough sources.
    req.headers_mut().remove("x-tacive-key");
    if strip_authorization {
        req.headers_mut().remove(http::header::AUTHORIZATION);
    }
    for hdr in headers_to_strip {
        req.headers_mut().remove(hdr);
    }

    let rewritten_uri = if upstream_path.starts_with('/') && !upstream_path.starts_with("//") {
        upstream_path.parse::<Uri>().ok()
    } else {
        None
    };
    let Some(rewritten) = rewritten_uri else {
        let err = HandlerError::new(
            StatusCode::BAD_REQUEST,
            "invalid_uri",
            "malformed request URI",
        );
        let mut attrs = extra_log_attrs.unwrap_or_default();
        attach_caller_session_attr(&caller, &mut attrs);
        emit_access_log(
            state,
            AccessLogEntry {
                ts_ms: now_ms(),
                source_id,
                request_kind: Cow::Borrowed(request_kind),
                method: method_str,
                path: logged_path,
                status: err.status.as_u16(),
                subject: caller.subject,
                token_id: caller.token_id,
                error: Some(Cow::Borrowed(err.code)),
                total_ms: started.elapsed().as_millis() as u64,
                attrs,
            },
        );
        return err.into_response();
    };
    *req.uri_mut() = rewritten;

    let mut initial_attrs = extra_log_attrs.unwrap_or_default();
    attach_caller_session_attr(&caller, &mut initial_attrs);
    let log_attrs = Arc::new(Mutex::new(initial_attrs));
    let runtime = source.runtime_for_request(caller.clone(), Arc::clone(&log_attrs));
    let ctx = RequestCtx::new(
        source_id.clone(),
        caller.clone(),
        Arc::clone(&source.config),
        runtime,
    );

    let outcome = source.handler.handle(ctx, req).await;
    let (status, error_code, response) = match outcome {
        Ok(res) => (res.status().as_u16(), None, res),
        Err(err) => {
            let st = err.status.as_u16();
            let code = err.code;
            (st, Some(code), err.into_response())
        }
    };

    let attrs = log_attrs.lock().map(|m| m.clone()).unwrap_or_default();
    emit_access_log(
        state,
        AccessLogEntry {
            ts_ms: now_ms(),
            source_id,
            request_kind: Cow::Borrowed(request_kind),
            method: method_str,
            path: logged_path,
            status,
            subject: caller.subject,
            token_id: caller.token_id,
            error: error_code.map(Cow::Borrowed),
            total_ms: started.elapsed().as_millis() as u64,
            attrs,
        },
    );

    response
}

pub(crate) fn attach_caller_session_attr(
    caller: &CallerIdentity,
    attrs: &mut serde_json::Map<String, serde_json::Value>,
) {
    if attrs.contains_key("session") || attrs.contains_key("sessionId") {
        return;
    }
    if let Some(session_id) = caller
        .claims
        .get("ses")
        .or_else(|| caller.claims.get("session"))
        .or_else(|| {
            caller
                .claims
                .iter()
                .find(|(k, _)| k.ends_with(".ccr:session_id"))
                .map(|(_, v)| v)
        })
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        attrs.insert(
            "session".to_owned(),
            serde_json::Value::String(session_id.to_owned()),
        );
    }
}

/// Mask sensitive query parameter values before persisting or streaming access logs.
pub(crate) fn redact_log_path(path_and_query: &str) -> String {
    let Some((path, query)) = path_and_query.split_once('?') else {
        return path_and_query.to_owned();
    };
    if query.is_empty() {
        return path_and_query.to_owned();
    }
    let redacted_pairs: Vec<String> = query
        .split('&')
        .map(|part| {
            let Some((k, _v)) = part.split_once('=') else {
                return part.to_owned();
            };
            let lower = k.to_ascii_lowercase();
            let is_sensitive = matches!(
                lower.as_str(),
                "api_key"
                    | "apikey"
                    | "key"
                    | "token"
                    | "access_token"
                    | "refresh_token"
                    | "id_token"
                    | "client_secret"
                    | "secret"
                    | "password"
                    | "passwd"
                    | "pwd"
                    | "auth"
                    | "authorization"
                    | "code"
                    | "sig"
                    | "signature"
                    | "x-amz-signature"
                    | "x-amz-security-token"
                    | "x-amz-credential"
                    | "x-goog-signature"
                    | "jwt"
            ) || lower.ends_with("_secret")
                || lower.ends_with("_token")
                || lower.ends_with("_key")
                || lower.ends_with("password");
            if is_sensitive {
                format!("{k}=[REDACTED]")
            } else {
                part.to_owned()
            }
        })
        .collect();
    format!("{path}?{}", redacted_pairs.join("&"))
}

pub(crate) fn emit_access_log(state: &AppState, entry: AccessLogEntry) {
    state.log_sink.log(&entry);
    state.live_hub.publish_access_log(entry);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_path_and_subdomain_modes() {
        let path = ResolverMode::Path;
        assert_eq!(
            path.resolve(None, "/spapi-eu/orders/v0?a=1"),
            Some(("spapi-eu".into(), "/orders/v0?a=1".into()))
        );
        assert_eq!(
            path.resolve(None, "/stripe"),
            Some(("stripe".into(), "/".into()))
        );

        let sub = ResolverMode::Subdomain {
            suffix: "tacive.cloud".into(),
        };
        assert_eq!(
            sub.resolve(Some("crm-acme.tacive.cloud:443"), "/v1/items"),
            Some(("crm-acme".into(), "/v1/items".into()))
        );
        assert_eq!(sub.resolve(Some("a.b.tacive.cloud"), "/x"), None);
    }

    #[test]
    fn redact_log_path_masks_sensitive_query_params() {
        assert_eq!(
            redact_log_path("/v1/items?q=shoes&api_key=sk_live_123&client_secret=s3cr3t&page=2"),
            "/v1/items?q=shoes&api_key=[REDACTED]&client_secret=[REDACTED]&page=2"
        );
        assert_eq!(redact_log_path("/v1/items"), "/v1/items");
    }
}
