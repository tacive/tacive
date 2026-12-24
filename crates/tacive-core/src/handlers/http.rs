//! Built-in HTTP proxy handler implementing [`tacive_sdk::Handler`].
//!
//! Handles pinned origin selection, header sanitization, 10 MiB bounded retry
//! body buffering, 429 retry loops, [`HttpHooks`] invocation, and RAII slot
//! holding until the streaming response body ends or the client disconnects.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use axum::body::{Body, to_bytes};
use axum::response::Response;
use bytes::Bytes;
use futures_util::{Stream, TryStreamExt};
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri};
use tacive_sdk::{
    AdmitOptions, CachedResponse, Handler, HandlerError, HandlerManifest, HttpHooks,
    MAX_CACHE_ENTRY_BYTES, OriginRoute, OutboundHttp, PolicyInput, ReleaseOutcome, RequestCtx,
    ResponseFeedback, SourceCapability,
};

use crate::cache::{
    build_http_cache_key, parse_caller_cache_ttl, request_eligible_for_cache,
    response_allows_cache_store,
};
use crate::governor::now_ms;
use crate::policy::{JSON_ATTR_AMBIGUOUS_KEY, flatten_json_attrs, parse_json_strict_no_dup_keys};
use crate::tunnel::{
    OutboundHttpRequest, OutboundHttpTransport, OutboundRequestBody, ReqwestOutboundTransport,
};

pub const MAX_BUFFERED_BODY_BYTES: usize = 10 * 1024 * 1024;
pub const MAX_POLICY_BODY_BYTES: usize = 1024 * 1024;
const RETRY_BACKOFF_MS: &[u64] = &[0, 1_000, 2_000];

const HOP_BY_HOP: [&str; 8] = [
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

#[derive(Clone)]
pub struct HttpHandler {
    transport: Arc<dyn OutboundHttpTransport>,
    origins: Vec<OriginRoute>,
    retry_max: u8,
    hooks: Option<Arc<dyn HttpHooks>>,
}

impl HttpHandler {
    pub fn new(
        client: reqwest::Client,
        origins: Vec<OriginRoute>,
        retry_max: u8,
        hooks: Option<Arc<dyn HttpHooks>>,
    ) -> anyhow::Result<Self> {
        Self::new_with_policy(client, origins, retry_max, hooks, false)
    }

    pub fn new_with_policy(
        client: reqwest::Client,
        origins: Vec<OriginRoute>,
        retry_max: u8,
        hooks: Option<Arc<dyn HttpHooks>>,
        block_private: bool,
    ) -> anyhow::Result<Self> {
        anyhow::ensure!(
            !origins.is_empty(),
            "http handler requires at least one origin"
        );
        let mut normalized = Vec::with_capacity(origins.len());
        for route in origins {
            let origin = route.origin.trim().to_owned();
            crate::net_guard::validate_outbound_url(&origin, false, block_private)
                .map_err(|e| anyhow::anyhow!("invalid origin `{origin}`: {e}"))?;
            let path_prefix = route
                .path_prefix
                .as_deref()
                .map(str::trim)
                .filter(|p| !p.is_empty())
                .map(str::to_owned);
            if let Some(prefix) = &path_prefix {
                validate_origin_path_prefix(prefix)?;
            }
            normalized.push(OriginRoute {
                origin,
                path_prefix,
            });
        }
        Ok(Self {
            transport: Arc::new(ReqwestOutboundTransport::new(client)),
            origins: normalized,
            retry_max,
            hooks,
        })
    }

    pub fn with_transport(mut self, transport: Arc<dyn OutboundHttpTransport>) -> Self {
        self.transport = transport;
        self
    }

    fn resolve_target(
        &self,
        path_and_query: &str,
        requested_origin: Option<&HeaderValue>,
    ) -> Result<(String, String), HandlerError> {
        let path_only = path_and_query.split('?').next().unwrap_or(path_and_query);
        if path_only.contains('\\') || path_only.split('/').any(|seg| matches!(seg, "." | "..")) {
            return Err(HandlerError::new(
                StatusCode::BAD_REQUEST,
                "invalid_uri",
                "dot-segments and backslashes are not permitted in request paths",
            ));
        }

        let best = if let Some(header_val) = requested_origin {
            let raw = header_val.to_str().map(str::trim).unwrap_or("");
            let requested_key = canonical_origin_key(raw).ok_or_else(|| {
                HandlerError::new(
                    StatusCode::BAD_REQUEST,
                    "invalid_origin",
                    "X-Tacive-Origin must be a valid http:// or https:// origin matching a configured origin",
                )
            })?;
            self.origins
                .iter()
                .find(|route| canonical_origin_key(&route.origin).as_ref() == Some(&requested_key))
                .ok_or_else(|| {
                    HandlerError::new(
                        StatusCode::BAD_REQUEST,
                        "invalid_origin",
                        "X-Tacive-Origin does not match any configured origin for this source",
                    )
                })?
        } else {
            self.origins
                .iter()
                .filter_map(|route| {
                    let prefix = route.path_prefix.as_deref()?;
                    let norm = prefix.trim_end_matches('/');
                    let matched = if norm.is_empty() {
                        path_only.starts_with('/')
                    } else {
                        path_only == norm || path_only.starts_with(&format!("{norm}/"))
                    };
                    if matched {
                        Some((norm.len(), route))
                    } else {
                        None
                    }
                })
                .max_by_key(|(len, _)| *len)
                .map(|(_, r)| r)
                .or_else(|| self.origins.iter().find(|r| r.path_prefix.is_none()))
                .ok_or_else(|| {
                    HandlerError::new(
                        StatusCode::BAD_REQUEST,
                        "invalid_origin",
                        "No configured origin matched this request; send X-Tacive-Origin matching a configured origin",
                    )
                })?
        };

        let origin = best.origin.trim_end_matches('/');
        let base_url = reqwest::Url::parse(origin).map_err(|_| {
            HandlerError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "invalid_origin",
                "configured upstream origin URL is invalid",
            )
        })?;
        let candidate = if path_and_query.starts_with('/') {
            format!("{origin}{path_and_query}")
        } else {
            format!("{origin}/{path_and_query}")
        };
        let target_url = reqwest::Url::parse(&candidate).map_err(|_| {
            HandlerError::new(
                StatusCode::BAD_REQUEST,
                "invalid_uri",
                "malformed upstream request target",
            )
        })?;

        if target_url.scheme() != base_url.scheme()
            || target_url.host_str() != base_url.host_str()
            || target_url.port_or_known_default() != base_url.port_or_known_default()
            || !target_url.username().is_empty()
            || target_url.password().is_some()
        {
            return Err(HandlerError::new(
                StatusCode::BAD_REQUEST,
                "invalid_uri",
                "request target escaped configured upstream origin",
            ));
        }

        let base_prefix = base_url.path().trim_end_matches('/');
        if !base_prefix.is_empty()
            && target_url.path() != base_prefix
            && !target_url.path().starts_with(&format!("{base_prefix}/"))
        {
            return Err(HandlerError::new(
                StatusCode::BAD_REQUEST,
                "invalid_uri",
                "request path escaped configured upstream origin base path",
            ));
        }

        Ok((best.origin.clone(), target_url.into()))
    }
}

#[async_trait]
impl Handler for HttpHandler {
    fn manifest(&self) -> HandlerManifest {
        HandlerManifest {
            kind: "http",
            request_kind: "proxy",
            enforces_method_scopes: true,
            capabilities: vec![SourceCapability::Http],
            config_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "origin": { "type": "string" },
                    "origins": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "origin": { "type": "string" },
                                "path_prefix": { "type": "string" }
                            },
                            "required": ["origin"]
                        }
                    },
                    "retry_max": { "type": "integer", "minimum": 0, "maximum": 3 },
                    "max_response_bytes": { "type": "integer", "minimum": 1024, "maximum": 16777216 }
                }
            }),
        }
    }

    async fn handle(
        &self,
        ctx: RequestCtx,
        req: http::Request<Body>,
    ) -> Result<Response, HandlerError> {
        let (parts, body) = req.into_parts();
        let path_and_query = parts.uri.path_and_query().map_or("/", |pq| pq.as_str());
        let mut origin_headers = parts.headers.get_all("x-tacive-origin").iter();
        let requested_origin = origin_headers.next();
        if origin_headers.next().is_some() {
            return Err(HandlerError::new(
                StatusCode::BAD_REQUEST,
                "invalid_origin",
                "Duplicate X-Tacive-Origin headers are not permitted",
            ));
        }
        let (selected_origin, target_url) =
            self.resolve_target(path_and_query, requested_origin)?;
        if self.origins.len() > 1 {
            ctx.log_attr("origin", selected_origin);
        }

        let needs_policy_body = ctx.policy_needs_attr_prefix("http.json.")
            || ctx.policy_needs_attr_prefix("request.body_bytes");
        let hooks_need_body = self.hooks.as_ref().is_some_and(|h| h.needs_buffered_body());
        let needs_retry_or_hooks = self.retry_max > 0 || hooks_need_body;
        let needs_buffer = needs_retry_or_hooks || needs_policy_body;
        let buffer_cap = if needs_retry_or_hooks {
            MAX_BUFFERED_BODY_BYTES
        } else {
            MAX_POLICY_BODY_BYTES
        };

        let has_body = !matches!(parts.method, Method::GET | Method::HEAD);
        let (buffered_body, stream_body): (Option<Bytes>, Option<Body>) = if !has_body {
            (None, None)
        } else if needs_buffer {
            let bytes = to_bytes(body, buffer_cap).await.map_err(|_| {
                HandlerError::new(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "payload_too_large",
                    format!("request body exceeds {buffer_cap} byte limit"),
                )
            })?;
            (Some(bytes), None)
        } else {
            (None, Some(body))
        };

        let policy_input = build_http_policy_input(
            &parts.method,
            &parts.uri,
            &parts.headers,
            buffered_body.as_deref(),
            needs_policy_body,
        );
        ctx.check_policy(&policy_input)?;

        let cache_ttl = parse_caller_cache_ttl(&parts.headers, ctx.cache_max_ttl_secs());
        let cache_key =
            if cache_ttl.is_some() && request_eligible_for_cache(&parts.method, &parts.headers) {
                Some(build_http_cache_key(
                    &ctx.source_id,
                    &parts.method,
                    &target_url,
                    &ctx.caller,
                    &parts.headers,
                ))
            } else {
                None
            };

        if let Some(key) = &cache_key
            && let Some(hit) = ctx.cache_get(key).await
        {
            return build_cached_hit_response(&parts.method, hit, &ctx);
        }

        let eligible_miss = cache_key.is_some();
        if eligible_miss {
            ctx.log_attr("cacheStatus", "MISS");
        }

        let opts = acquire_options_from_headers(&parts.headers);
        let mut guard = ctx.admit(opts).await?;
        let queued_ms = guard.queued_ms;
        let remaining_slots = guard.stats.remaining_slots;
        let deadline = guard.request_deadline;

        let max_attempts = if buffered_body.is_some() || !has_body {
            usize::from(self.retry_max).min(RETRY_BACKOFF_MS.len())
        } else {
            0
        };

        let mut stream_body = stream_body;
        let mut attempt = 0usize;
        let mut throttled_count = 0u32;
        let mut refreshed_401 = false;
        let can_retry_req = buffered_body.is_some() || !has_body;
        let upstream_started = Instant::now();

        let upstream_res = loop {
            let mut outbound = OutboundHttp {
                method: parts.method.clone(),
                url: target_url.clone(),
                headers: sanitize_outbound_headers(&parts.headers),
                body: buffered_body.clone(),
            };
            if let Some(hooks) = &self.hooks {
                outbound.headers.remove(http::header::AUTHORIZATION);
                hooks.before_send(&ctx, &mut outbound).await?;
            }

            let req_body = if let Some(bytes) = outbound.body {
                OutboundRequestBody::Bytes(bytes)
            } else if let Some(b) = stream_body.take() {
                OutboundRequestBody::Stream(Box::pin(
                    b.into_data_stream().map_err(std::io::Error::other),
                ))
            } else {
                OutboundRequestBody::Empty
            };

            let sent = self
                .transport
                .send(OutboundHttpRequest {
                    method: outbound.method,
                    url: outbound.url,
                    headers: outbound.headers,
                    body: req_body,
                    deadline,
                    timeout_err_code: "request_timeout",
                    timeout_err_msg: "origin did not respond within source request timeout"
                        .to_owned(),
                    unreachable_err_prefix: "origin request failed: ".to_owned(),
                    max_body_bytes: None,
                })
                .await?;

            let status = sent.status;
            let headers = sent.headers.clone();

            if status == StatusCode::UNAUTHORIZED
                && !refreshed_401
                && self.hooks.is_some()
                && can_retry_req
                && ctx.invalidate_oauth2_token().await
            {
                refreshed_401 = true;
                drop(sent);
                continue;
            }

            let feedback = if let Some(hooks) = &self.hooks {
                hooks.classify_response(status, &headers, None)
            } else {
                ResponseFeedback::standard(status, &headers)
            };

            if feedback.throttled && attempt < max_attempts {
                throttled_count += 1;
                let wait_ms = backoff_ms(feedback.retry_after_ms, attempt);
                drop(sent);
                tokio::time::sleep(Duration::from_millis(wait_ms)).await;
                attempt += 1;
                continue;
            }

            if feedback.throttled {
                throttled_count += 1;
            }
            break (sent, feedback);
        };

        let (sent, feedback) = upstream_res;
        ctx.log_attr("upstreamMs", upstream_started.elapsed().as_millis() as u64);
        if let Some(v) = sent.log_attrs.get("tunnelId") {
            ctx.log_attr("tunnelId", v.clone());
        }
        if let Some(v) = sent.log_attrs.get("replicaId") {
            ctx.log_attr("replicaId", v.clone());
        }

        let status = sent.status;
        let mut res_headers = sent.headers;
        strip_hop_by_hop(&mut res_headers);
        let expected_len = res_headers
            .get(http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<usize>().ok());
        let cache_store = cache_key
            .zip(cache_ttl)
            .filter(|_| response_allows_cache_store(status, &res_headers))
            .map(|(key, ttl_secs)| (key, ttl_secs, snapshot_cache_headers(&res_headers)));

        if let Ok(v) = HeaderValue::from_str(&queued_ms.to_string()) {
            res_headers.insert(HeaderName::from_static("x-tacive-queued-ms"), v);
        }
        if let Ok(v) = HeaderValue::from_str(&remaining_slots.to_string()) {
            res_headers.insert(HeaderName::from_static("x-tacive-remaining-slots"), v);
        }
        if eligible_miss {
            res_headers.insert(
                HeaderName::from_static("x-tacive-cache"),
                HeaderValue::from_static("MISS"),
            );
        }

        guard.set_outcome(ReleaseOutcome {
            status: Some(status.as_u16()),
            throttled: throttled_count,
            rate_hint: feedback.rate_hint,
        });

        let stream = sent.body;
        let body = if let Some((key, ttl_secs, headers)) = cache_store {
            Body::from_stream(CachingStream {
                inner: stream,
                buffer: Some(Vec::new()),
                max_bytes: MAX_CACHE_ENTRY_BYTES,
                expected_len,
                pending_chunk: None,
                put_future: None,
                ctx,
                key,
                status: status.as_u16(),
                headers,
                ttl_secs,
            })
        } else {
            Body::from_stream(stream)
        };
        let held_body = guard.attach_to_body(body);

        let mut response = Response::builder().status(status);
        if let Some(h) = response.headers_mut() {
            *h = res_headers;
        }
        response.body(held_body).map_err(|e| {
            HandlerError::new(
                StatusCode::BAD_GATEWAY,
                "bad_upstream_response",
                e.to_string(),
            )
        })
    }
}

struct CachingStream<S> {
    inner: S,
    buffer: Option<Vec<u8>>,
    max_bytes: usize,
    expected_len: Option<usize>,
    pending_chunk: Option<Bytes>,
    put_future: Option<Pin<Box<dyn Future<Output = ()> + Send>>>,
    ctx: RequestCtx,
    key: String,
    status: u16,
    headers: Vec<(String, String)>,
    ttl_secs: u64,
}

impl<S> CachingStream<S> {
    fn start_put(&mut self, buf: Vec<u8>) -> Pin<Box<dyn Future<Output = ()> + Send>> {
        let entry = CachedResponse {
            status: self.status,
            headers: std::mem::take(&mut self.headers),
            body: Bytes::from(buf),
            stored_at_ms: now_ms(),
            ttl_secs: self.ttl_secs,
        };
        let ctx = self.ctx.clone();
        let key = std::mem::take(&mut self.key);
        Box::pin(async move {
            ctx.cache_put(&key, entry).await;
        })
    }
}

impl<S> Stream for CachingStream<S>
where
    S: Stream<Item = Result<Bytes, std::io::Error>> + Unpin,
{
    type Item = Result<Bytes, std::io::Error>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        if let Some(fut) = &mut this.put_future {
            return match fut.as_mut().poll(cx) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(()) => {
                    this.put_future = None;
                    if let Some(chunk) = this.pending_chunk.take() {
                        Poll::Ready(Some(Ok(chunk)))
                    } else {
                        Poll::Ready(None)
                    }
                }
            };
        }

        match Pin::new(&mut this.inner).poll_next(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Some(Ok(chunk))) => {
                let reached_expected = if let Some(buf) = &mut this.buffer {
                    if buf.len().saturating_add(chunk.len()) <= this.max_bytes {
                        buf.extend_from_slice(&chunk);
                        this.expected_len.is_some_and(|exp| buf.len() == exp)
                    } else {
                        this.buffer = None;
                        false
                    }
                } else {
                    false
                };
                if reached_expected && let Some(buf) = this.buffer.take() {
                    let mut fut = this.start_put(buf);
                    if fut.as_mut().poll(cx).is_pending() {
                        this.put_future = Some(fut);
                        this.pending_chunk = Some(chunk);
                        return Poll::Pending;
                    }
                }
                Poll::Ready(Some(Ok(chunk)))
            }
            Poll::Ready(Some(Err(err))) => {
                this.buffer = None;
                Poll::Ready(Some(Err(err)))
            }
            Poll::Ready(None) => {
                if let Some(buf) = this.buffer.take()
                    && this.expected_len.is_none_or(|exp| buf.len() == exp)
                {
                    let mut fut = this.start_put(buf);
                    if fut.as_mut().poll(cx).is_pending() {
                        this.put_future = Some(fut);
                        return Poll::Pending;
                    }
                }
                Poll::Ready(None)
            }
        }
    }
}

fn snapshot_cache_headers(headers: &HeaderMap) -> Vec<(String, String)> {
    headers
        .iter()
        .filter_map(|(name, value)| {
            let lower = name.as_str().to_ascii_lowercase();
            if matches!(
                lower.as_str(),
                "x-tacive-queued-ms" | "x-tacive-remaining-slots" | "x-tacive-cache"
            ) {
                return None;
            }
            let val_str = value.to_str().ok()?;
            Some((name.as_str().to_owned(), val_str.to_owned()))
        })
        .collect()
}

fn build_cached_hit_response(
    method: &Method,
    hit: CachedResponse,
    ctx: &RequestCtx,
) -> Result<Response, HandlerError> {
    ctx.log_attr("cacheStatus", "HIT");
    ctx.log_attr("upstreamStatus", hit.status);
    let age_secs = hit.age_secs(None);
    let status = StatusCode::from_u16(hit.status).unwrap_or(StatusCode::OK);

    let mut headers = HeaderMap::new();
    for (name, val) in &hit.headers {
        if let (Ok(hname), Ok(hval)) = (
            HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_str(val),
        ) {
            headers.append(hname, hval);
        }
    }
    headers.insert(
        HeaderName::from_static("x-tacive-cache"),
        HeaderValue::from_static("HIT"),
    );
    if let Ok(age_val) = HeaderValue::from_str(&age_secs.to_string()) {
        headers.insert(HeaderName::from_static("x-tacive-cache-age"), age_val);
    }

    let body = if *method == Method::HEAD {
        Body::empty()
    } else {
        Body::from(hit.body)
    };

    let mut response = Response::builder().status(status);
    if let Some(h) = response.headers_mut() {
        *h = headers;
    }
    response.body(body).map_err(|e| {
        HandlerError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "cache_response_build_failed",
            e.to_string(),
        )
    })
}

fn backoff_ms(retry_after_ms: Option<u64>, attempt: usize) -> u64 {
    let scheduled = RETRY_BACKOFF_MS
        .get(attempt)
        .copied()
        .unwrap_or(*RETRY_BACKOFF_MS.last().unwrap_or(&2_000));
    match retry_after_ms {
        Some(ra) => ra.min(scheduled),
        None => scheduled,
    }
}

pub(crate) fn acquire_options_from_headers(headers: &HeaderMap) -> AdmitOptions {
    let no_queue = read_flag(headers, "x-tacive-no-queue").unwrap_or(false);
    let queue_timeout_ms = headers
        .get("x-tacive-queue-timeout-ms")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok());
    AdmitOptions {
        no_queue,
        queue_timeout_ms,
    }
}

fn read_flag(headers: &HeaderMap, name: &str) -> Option<bool> {
    let val = headers.get(name)?.to_str().ok()?.trim();
    Some(val == "1" || val.eq_ignore_ascii_case("true"))
}

pub(crate) fn sanitize_outbound_headers(incoming: &HeaderMap) -> HeaderMap {
    let mut headers = incoming.clone();
    strip_hop_by_hop(&mut headers);
    headers.remove(http::header::HOST);
    headers.remove(http::header::CONTENT_LENGTH);
    headers.remove(http::header::COOKIE);
    headers.remove("x-http-method-override");
    headers.remove("x-method-override");
    headers.remove("x-http-method");
    headers.remove("x-original-method");
    headers.remove("x-override-method");
    headers.remove("x-original-url");
    headers.remove("x-rewrite-url");
    let strip_keys: Vec<HeaderName> = headers
        .keys()
        .filter(|k| k.as_str().starts_with("x-tacive-"))
        .cloned()
        .collect();
    for k in strip_keys {
        headers.remove(k);
    }
    headers
}

pub fn strip_hop_by_hop(headers: &mut HeaderMap) {
    let connection_nominated: Vec<HeaderName> = headers
        .get_all(http::header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .filter_map(|tok| HeaderName::from_bytes(tok.trim().as_bytes()).ok())
        .collect();
    for name in connection_nominated {
        headers.remove(name);
    }
    for name in HOP_BY_HOP {
        headers.remove(name);
    }
}

pub(crate) fn build_http_policy_input(
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
    buffered_body: Option<&[u8]>,
    parse_json_body: bool,
) -> PolicyInput {
    let verb = method.as_str().to_ascii_uppercase();
    let path = uri.path().to_owned();
    let mut attrs = BTreeMap::new();
    attrs.insert(
        "http.method".to_owned(),
        serde_json::Value::String(verb.clone()),
    );
    attrs.insert(
        "http.path".to_owned(),
        serde_json::Value::String(path.clone()),
    );

    if let Some(q) = uri.query() {
        for (k, v) in url::form_urlencoded::parse(q.as_bytes()) {
            let key = format!("http.query.{k}");
            let next_val = serde_json::Value::String(v.into_owned());
            match attrs.get_mut(&key) {
                None => {
                    attrs.insert(key, next_val);
                }
                Some(serde_json::Value::Array(arr)) => {
                    arr.push(next_val);
                }
                Some(existing) => {
                    let prev = std::mem::replace(existing, serde_json::Value::Null);
                    *existing = serde_json::Value::Array(vec![prev, next_val]);
                }
            }
        }
    }

    for (name, val) in headers {
        let lower = name.as_str().to_ascii_lowercase();
        if is_sensitive_header(&lower) {
            continue;
        }
        if let Ok(text) = val.to_str() {
            let key = format!("http.header.{lower}");
            let next_val = serde_json::Value::String(text.to_owned());
            match attrs.get_mut(&key) {
                None => {
                    attrs.insert(key, next_val);
                }
                Some(serde_json::Value::Array(arr)) => {
                    arr.push(next_val);
                }
                Some(existing) => {
                    let prev = std::mem::replace(existing, serde_json::Value::Null);
                    *existing = serde_json::Value::Array(vec![prev, next_val]);
                }
            }
        }
    }

    if let Some(bytes) = buffered_body {
        attrs.insert(
            "request.body_bytes".to_owned(),
            serde_json::json!(bytes.len()),
        );
        if parse_json_body {
            match parse_json_strict_no_dup_keys(bytes) {
                Ok(val) => flatten_json_attrs("http.json", &val, &mut attrs),
                Err(err) if err.contains("duplicate JSON object key") => {
                    attrs.insert(
                        JSON_ATTR_AMBIGUOUS_KEY.to_owned(),
                        serde_json::Value::Bool(true),
                    );
                }
                Err(_) => {}
            }
        }
    } else if let Some(cl) = headers
        .get(http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
    {
        attrs.insert("request.body_bytes".to_owned(), serde_json::json!(cl));
    }

    PolicyInput {
        action: format!("http:{verb}"),
        resources: vec![path],
        attrs,
    }
}

fn is_sensitive_header(lower_name: &str) -> bool {
    matches!(
        lower_name,
        "authorization"
            | "proxy-authorization"
            | "cookie"
            | "set-cookie"
            | "x-api-key"
            | "x-amz-access-token"
    ) || lower_name.starts_with("x-tacive-")
}

/// Buffer a bounded `reqwest::Response` stream under an absolute deadline.
pub(crate) async fn read_reqwest_bytes_limited(
    resp: reqwest::Response,
    max_bytes: usize,
    deadline: tokio::time::Instant,
) -> Result<Vec<u8>, HandlerError> {
    let mut stream = resp.bytes_stream();
    let mut out = Vec::new();

    while let Some(chunk_res) = tokio::time::timeout_at(deadline, stream.try_next())
        .await
        .map_err(|_| {
            HandlerError::new(
                StatusCode::GATEWAY_TIMEOUT,
                "request_timeout",
                "upstream response timed out before completion",
            )
        })?
        .map_err(|e| {
            let sanitized = e.without_url();
            HandlerError::new(
                StatusCode::BAD_GATEWAY,
                "bad_upstream_response",
                format!("failed reading upstream response: {sanitized}"),
            )
        })?
    {
        if out.len().saturating_add(chunk_res.len()) > max_bytes {
            return Err(HandlerError::new(
                StatusCode::BAD_GATEWAY,
                "upstream_payload_too_large",
                format!("upstream response exceeded {max_bytes} byte limit"),
            ));
        }
        out.extend_from_slice(&chunk_res);
    }

    Ok(out)
}

fn validate_origin_path_prefix(prefix: &str) -> anyhow::Result<()> {
    anyhow::ensure!(
        prefix.starts_with('/'),
        "origin path_prefix `{prefix}` must start with `/`"
    );
    anyhow::ensure!(
        prefix.len() <= 256,
        "origin path_prefix `{prefix}` exceeds 256 characters"
    );
    anyhow::ensure!(
        !prefix.chars().any(char::is_whitespace)
            && !prefix.contains('?')
            && !prefix.contains('#')
            && !prefix.contains('\\')
            && !prefix.split('/').any(|seg| matches!(seg, "." | "..")),
        "origin path_prefix `{prefix}` contains invalid path characters"
    );
    Ok(())
}

fn canonical_origin_key(raw: &str) -> Option<(String, String, Option<u16>, String)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let parsed = reqwest::Url::parse(trimmed).ok()?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return None;
    }
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return None;
    }
    let host = parsed.host_str()?.to_ascii_lowercase();
    if host.is_empty() {
        return None;
    }
    let path = parsed.path().trim_end_matches('/').to_owned();
    Some((
        parsed.scheme().to_owned(),
        host,
        parsed.port_or_known_default(),
        path,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_handler(origins: Vec<OriginRoute>) -> HttpHandler {
        HttpHandler::new(reqwest::Client::new(), origins, 0, None).unwrap()
    }

    #[test]
    fn resolve_target_honors_x_tacive_origin_longest_prefix_and_default() {
        let handler = test_handler(vec![
            OriginRoute {
                origin: "https://primary.example.com".to_owned(),
                path_prefix: None,
            },
            OriginRoute {
                origin: "https://restlets.example.com".to_owned(),
                path_prefix: Some("/restlets".to_owned()),
            },
            OriginRoute {
                origin: "https://restlets-v2.example.com".to_owned(),
                path_prefix: Some("/restlets/v2".to_owned()),
            },
        ]);

        // 1. Explicit X-Tacive-Origin header overrides path prefix (case/trailing-slash normalized).
        let hdr = HeaderValue::from_static("https://RESTLETS.example.com/");
        let (orig, url) = handler
            .resolve_target("/services/rest/record/v1/customer?limit=5", Some(&hdr))
            .unwrap();
        assert_eq!(orig, "https://restlets.example.com");
        assert_eq!(
            url,
            "https://restlets.example.com/services/rest/record/v1/customer?limit=5"
        );

        // 2. Unconfigured X-Tacive-Origin fails closed with 400 invalid_origin.
        let evil = HeaderValue::from_static("https://evil.example.com");
        let err = handler.resolve_target("/items", Some(&evil)).unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
        assert_eq!(err.code, "invalid_origin");

        // 3. Longest matching path_prefix wins when no header is supplied.
        let (orig, url) = handler.resolve_target("/restlets/v2/run", None).unwrap();
        assert_eq!(orig, "https://restlets-v2.example.com");
        assert_eq!(url, "https://restlets-v2.example.com/restlets/v2/run");

        let (orig, url) = handler.resolve_target("/restlets/run", None).unwrap();
        assert_eq!(orig, "https://restlets.example.com");
        assert_eq!(url, "https://restlets.example.com/restlets/run");

        // 4. Segment boundary: /restlets2 must NOT match /restlets, falls back to default origin.
        let (orig, url) = handler.resolve_target("/restlets2/run", None).unwrap();
        assert_eq!(orig, "https://primary.example.com");
        assert_eq!(url, "https://primary.example.com/restlets2/run");
    }

    #[test]
    fn resolve_target_returns_400_when_all_origins_have_prefixes_and_none_match() {
        let handler = test_handler(vec![
            OriginRoute {
                origin: "https://a.example.com".to_owned(),
                path_prefix: Some("/v1".to_owned()),
            },
            OriginRoute {
                origin: "https://b.example.com".to_owned(),
                path_prefix: Some("/v2".to_owned()),
            },
        ]);

        let err = handler.resolve_target("/v3/items", None).unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
        assert_eq!(err.code, "invalid_origin");

        // Explicit X-Tacive-Origin still works.
        let hdr = HeaderValue::from_static("https://b.example.com");
        let (orig, url) = handler.resolve_target("/v3/items", Some(&hdr)).unwrap();
        assert_eq!(orig, "https://b.example.com");
        assert_eq!(url, "https://b.example.com/v3/items");
    }
}
