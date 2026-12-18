//! Local execution engine for `tacive-runner`:
//! - Hardened streaming HTTP/MCP forwarder (immediate chunk flush, corporate CA trust, `RateHint`)
//! - Native pooled Postgres & MySQL execution with `RunnerGuardrails` IP pinning & rotation
//! - Non-overridable local guardrails (`TACIVE_READ_ONLY`, `HostAllowlist`, metadata/loopback block)

use std::collections::{BTreeMap, HashMap};
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use axum::body::{Body, to_bytes};
use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use ring::digest::SHA256;
#[cfg(test)]
use tacive_core::runner::resolve_secret_value_with;
use tacive_core::runner::{
    DispatchHead, MAX_CHUNK_BYTES, RunnerDnsResolver, RunnerGuardrails, load_ca_certificates,
    resolve_secret_value,
};
use tacive_core::{MemoryVaultStore, SecretSealer, Vault, parse_json_strict_no_dup_keys};
#[cfg(feature = "mysql")]
use tacive_core::{MysqlHandler, MysqlSourceConfig};
#[cfg(feature = "postgres")]
use tacive_core::{PostgresHandler, PostgresSourceConfig};
#[cfg(any(feature = "postgres", feature = "mysql"))]
use tacive_sdk::Handler;
use tacive_sdk::{
    AdmitOptions, CachedResponse, CallerIdentity, ControlCtx, HandlerError, PolicyDecision,
    PolicyInput, RateHint, RequestCtx, RuntimeHandle, SlotGuard, SlotReleaser,
};
use tokio::sync::{Mutex as TokioMutex, mpsc, watch};
use uuid::Uuid;

const DB_POOL_IDLE_TTL: Duration = Duration::from_secs(300);
const MAX_CACHED_DB_POOLS: usize = 256;
const MAX_LOCAL_HTTP_BODY_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug)]
pub enum StreamItem {
    ResponseHead {
        status: u16,
        headers: Vec<(String, String)>,
        rate_hint: Option<RateHint>,
        log_attrs: BTreeMap<String, serde_json::Value>,
    },
    Chunk(Bytes),
    End,
    Error {
        status: u16,
        code: String,
        message: String,
        retryable: bool,
    },
}

enum CachedSqlHandler {
    #[cfg(feature = "postgres")]
    Postgres(Arc<PostgresHandler>),
    #[cfg(feature = "mysql")]
    Mysql(Arc<MysqlHandler>),
}

struct CachedPoolEntry {
    fingerprint: [u8; 32],
    last_used: Instant,
    handler: Arc<CachedSqlHandler>,
}

#[derive(Clone)]
struct ActiveRequestControl {
    cancel_tx: watch::Sender<bool>,
    handler_name: String,
    source_id: String,
    config: serde_json::Value,
    query_id: Option<String>,
    sql_handler: Option<Arc<CachedSqlHandler>>,
}

pub struct RunnerExecutor {
    guardrails: Arc<RunnerGuardrails>,
    dns_resolver: Arc<RunnerDnsResolver>,
    http_client: reqwest::Client,
    db_pools: TokioMutex<HashMap<String, CachedPoolEntry>>,
    active: Mutex<HashMap<String, ActiveRequestControl>>,
    #[cfg(test)]
    env_overrides: Option<Arc<HashMap<String, String>>>,
}

impl RunnerExecutor {
    pub fn new(guardrails: Arc<RunnerGuardrails>) -> anyhow::Result<Self> {
        let dns_resolver = Arc::new(RunnerDnsResolver::new(Arc::clone(&guardrails)));
        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .dns_resolver(Arc::clone(&dns_resolver));

        if let Some(ca_path) = &guardrails.ca_cert_file {
            let certs = load_ca_certificates(ca_path).map_err(anyhow::Error::msg)?;
            for cert in certs {
                builder = builder.add_root_certificate(cert);
            }
        }

        let http_client = builder.build()?;
        Ok(Self {
            guardrails,
            dns_resolver,
            http_client,
            db_pools: TokioMutex::new(HashMap::new()),
            active: Mutex::new(HashMap::new()),
            #[cfg(test)]
            env_overrides: None,
        })
    }

    #[cfg(test)]
    pub fn with_env_overrides(mut self, envs: HashMap<String, String>) -> Self {
        self.env_overrides = Some(Arc::new(envs));
        self
    }

    pub async fn evict_idle_pools(&self) {
        let now = Instant::now();
        let mut guard = self.db_pools.lock().await;
        guard.retain(|_, entry| now.duration_since(entry.last_used) < DB_POOL_IDLE_TTL);
    }

    /// Synchronously register an in-flight request before spawning its execution task
    /// so immediate `Cancel` frames never race ahead of registration.
    pub fn register_active(&self, head: &DispatchHead) -> watch::Receiver<bool> {
        let (cancel_tx, cancel_rx) = watch::channel(false);
        if let Ok(mut map) = self.active.lock() {
            map.insert(
                head.req_id.clone(),
                ActiveRequestControl {
                    cancel_tx,
                    handler_name: head.handler.trim().to_ascii_lowercase(),
                    source_id: head.source_id.clone(),
                    config: head.config.clone(),
                    query_id: head.query_id.clone(),
                    sql_handler: None,
                },
            );
        }
        cancel_rx
    }

    pub fn unregister_active(&self, req_id: &str) {
        if let Ok(mut map) = self.active.lock() {
            map.remove(req_id);
        }
    }

    pub async fn cancel_request(&self, req_id: &str, query_id: Option<&str>) {
        let active = self.active.lock().ok().and_then(|m| m.get(req_id).cloned());
        let Some(ctrl) = active else {
            return;
        };
        let _ = ctrl.cancel_tx.send(true);

        if let Some(qid) = query_id.or(ctrl.query_id.as_deref())
            && matches!(ctrl.handler_name.as_str(), "postgres" | "mysql")
            && let Some(sql_handler) = ctrl.sql_handler
        {
            let _ = forward_sql_cancel_on_handler(
                &ctrl.source_id,
                &ctrl.config,
                &sql_handler,
                req_id,
                qid,
            )
            .await;
        }
    }

    pub async fn execute(
        self: &Arc<Self>,
        head: DispatchHead,
        mut req_body_rx: mpsc::Receiver<Bytes>,
        out_tx: mpsc::Sender<StreamItem>,
        mut cancel_rx: watch::Receiver<bool>,
    ) {
        let req_id = head.req_id.clone();
        let _cleanup = ActiveCleanup {
            active: &self.active,
            req_id: req_id.clone(),
        };

        if *cancel_rx.borrow() {
            return;
        }

        let handler_name = head.handler.trim().to_ascii_lowercase();
        if !self.guardrails.allows_capability(&handler_name) {
            let _ = out_tx
                .send(StreamItem::Error {
                    status: 403,
                    code: "runner_capability_disabled".to_owned(),
                    message: format!("private runner does not allow `{handler_name}` sources"),
                    retryable: false,
                })
                .await;
            return;
        }

        let mut req_body_bytes = Vec::new();
        let max_req_bytes = head.max_body_bytes.clamp(1024, MAX_LOCAL_HTTP_BODY_BYTES);
        loop {
            tokio::select! {
                _ = cancel_rx.changed() => {
                    return;
                }
                chunk_opt = req_body_rx.recv() => {
                    match chunk_opt {
                        Some(chunk) => {
                            if req_body_bytes.len().saturating_add(chunk.len()) > max_req_bytes {
                                let _ = out_tx.send(StreamItem::Error {
                                    status: 413,
                                    code: "payload_too_large".to_owned(),
                                    message: format!("request body exceeded {max_req_bytes} byte limit"),
                                    retryable: false,
                                }).await;
                                return;
                            }
                            req_body_bytes.extend_from_slice(&chunk);
                        }
                        None => break,
                    }
                }
            }
        }

        let resolved_secrets = match &head.secrets_or_refs {
            Some(val) => {
                #[cfg(test)]
                let res = if let Some(overrides) = &self.env_overrides {
                    resolve_secret_value_with(val, |k| {
                        overrides.get(k).cloned().or_else(|| std::env::var(k).ok())
                    })
                } else {
                    resolve_secret_value(val)
                };
                #[cfg(not(test))]
                let res = resolve_secret_value(val);
                match res {
                    Ok(v) => Some(v),
                    Err(err) => {
                        let _ = out_tx
                            .send(StreamItem::Error {
                                status: 500,
                                code: "runner_secret_error".to_owned(),
                                message: err.safe_message(),
                                retryable: false,
                            })
                            .await;
                        return;
                    }
                }
            }
            None => None,
        };

        match handler_name.as_str() {
            "http" | "mcp" => {
                self.execute_http_or_mcp(
                    head,
                    handler_name,
                    Bytes::from(req_body_bytes),
                    resolved_secrets,
                    out_tx,
                    cancel_rx,
                )
                .await;
            }
            "postgres" | "mysql" => {
                self.execute_sql(
                    head,
                    handler_name,
                    Bytes::from(req_body_bytes),
                    resolved_secrets,
                    out_tx,
                    cancel_rx,
                )
                .await;
            }
            other => {
                let _ = out_tx
                    .send(StreamItem::Error {
                        status: 400,
                        code: "unsupported_handler".to_owned(),
                        message: format!("runner does not support handler `{other}`"),
                        retryable: false,
                    })
                    .await;
            }
        }
    }

    async fn execute_http_or_mcp(
        &self,
        head: DispatchHead,
        handler_name: String,
        req_body: Bytes,
        resolved_secrets: Option<serde_json::Value>,
        out_tx: mpsc::Sender<StreamItem>,
        mut cancel_rx: watch::Receiver<bool>,
    ) {
        let method_str = head.method.as_deref().unwrap_or("GET");
        let Ok(method) = Method::from_bytes(method_str.as_bytes()) else {
            let _ = out_tx
                .send(StreamItem::Error {
                    status: 400,
                    code: "invalid_method".to_owned(),
                    message: format!("invalid HTTP method `{method_str}`"),
                    retryable: false,
                })
                .await;
            return;
        };

        if self.guardrails.read_only
            && let Err((code, msg)) =
                enforce_local_http_read_only(&handler_name, &method, &req_body)
        {
            let _ = out_tx
                .send(StreamItem::Error {
                    status: 403,
                    code: code.to_owned(),
                    message: msg,
                    retryable: false,
                })
                .await;
            return;
        }

        let target_url = match resolve_http_target_url(&head.origin, head.path.as_deref()) {
            Ok(u) => u,
            Err(msg) => {
                let _ = out_tx
                    .send(StreamItem::Error {
                        status: 400,
                        code: "invalid_uri".to_owned(),
                        message: msg,
                        retryable: false,
                    })
                    .await;
                return;
            }
        };

        if let Err(msg) = self.dns_resolver.validate_and_pin_url(&target_url).await {
            let _ = out_tx
                .send(StreamItem::Error {
                    status: 403,
                    code: "runner_target_blocked".to_owned(),
                    message: msg,
                    retryable: false,
                })
                .await;
            return;
        }

        let mut headers = sanitize_runner_http_headers(&head.headers);
        apply_local_http_secrets(&head.config, resolved_secrets.as_ref(), &mut headers);

        let timeout = Duration::from_millis(head.timeout_ms.clamp(100, 300_000));
        let deadline = tokio::time::Instant::now() + timeout;

        let mut builder = self
            .http_client
            .request(method, &target_url)
            .headers(headers);
        if !req_body.is_empty() {
            builder = builder.body(req_body);
        }

        let send_fut = builder.send();
        let mut resp = tokio::select! {
            _ = cancel_rx.changed() => return,
            res = tokio::time::timeout_at(deadline, send_fut) => {
                match res {
                    Ok(Ok(r)) => r,
                    Ok(Err(err)) => {
                        let detail = describe_reqwest_error(err);
                        let _ = out_tx.send(StreamItem::Error {
                            status: 502,
                            code: "upstream_unreachable".to_owned(),
                            message: format!("origin request failed: {detail}"),
                            retryable: true,
                        }).await;
                        return;
                    }
                    Err(_) => {
                        let _ = out_tx.send(StreamItem::Error {
                            status: 504,
                            code: "request_timeout".to_owned(),
                            message: "origin did not respond within timeout".to_owned(),
                            retryable: false,
                        }).await;
                        return;
                    }
                }
            }
        };

        let status = resp.status();
        let res_headers = resp.headers().clone();
        let rate_hint = extract_rate_hint(status, &res_headers);
        let header_pairs: Vec<(String, String)> = res_headers
            .iter()
            .filter_map(|(k, v)| {
                v.to_str()
                    .ok()
                    .map(|s| (k.as_str().to_owned(), s.to_owned()))
            })
            .collect();

        if out_tx
            .send(StreamItem::ResponseHead {
                status: status.as_u16(),
                headers: header_pairs,
                rate_hint,
                log_attrs: BTreeMap::new(),
            })
            .await
            .is_err()
        {
            return;
        }

        loop {
            tokio::select! {
                _ = cancel_rx.changed() => return,
                next_res = tokio::time::timeout_at(deadline, resp.chunk()) => {
                    match next_res {
                        Ok(Ok(Some(chunk))) => {
                            if chunk.is_empty() {
                                continue;
                            }
                            let mut offset = 0;
                            while offset < chunk.len() {
                                let end = (offset + MAX_CHUNK_BYTES).min(chunk.len());
                                let slice = chunk.slice(offset..end);
                                if out_tx.send(StreamItem::Chunk(slice)).await.is_err() {
                                    return;
                                }
                                offset = end;
                            }
                        }
                        Ok(Ok(None)) => {
                            let _ = out_tx.send(StreamItem::End).await;
                            return;
                        }
                        Ok(Err(err)) => {
                            let detail = describe_reqwest_error(err);
                            let _ = out_tx.send(StreamItem::Error {
                                status: 502,
                                code: "bad_upstream_response".to_owned(),
                                message: format!("upstream stream error: {detail}"),
                                retryable: false,
                            }).await;
                            return;
                        }
                        Err(_) => {
                            let _ = out_tx.send(StreamItem::Error {
                                status: 504,
                                code: "request_timeout".to_owned(),
                                message: "upstream stream timed out".to_owned(),
                                retryable: false,
                            }).await;
                            return;
                        }
                    }
                }
            }
        }
    }

    #[allow(unused_variables)]
    async fn execute_sql(
        &self,
        head: DispatchHead,
        handler_name: String,
        req_body: Bytes,
        resolved_secrets: Option<serde_json::Value>,
        out_tx: mpsc::Sender<StreamItem>,
        mut cancel_rx: watch::Receiver<bool>,
    ) {
        let handler = match self
            .get_or_build_sql_handler(
                &head.source_id,
                &handler_name,
                &head.config,
                resolved_secrets.as_ref(),
            )
            .await
        {
            Ok(h) => h,
            Err(err) => {
                let _ = out_tx
                    .send(StreamItem::Error {
                        status: err.status.as_u16(),
                        code: err.code.to_owned(),
                        message: err.message,
                        retryable: false,
                    })
                    .await;
                return;
            }
        };

        if let Ok(mut map) = self.active.lock()
            && let Some(entry) = map.get_mut(&head.req_id)
        {
            entry.sql_handler = Some(Arc::clone(&handler));
        }

        let path = head.path.as_deref().unwrap_or("/query");
        let timeout = Duration::from_millis(head.timeout_ms.clamp(100, 300_000));
        let deadline = tokio::time::Instant::now() + timeout;

        if path == "/__runner_preflight" {
            let ctx = ControlCtx {
                source_id: head.source_id.clone(),
                config: Arc::new(head.config.clone()),
            };
            let fut = async {
                match handler.as_ref() {
                    #[cfg(feature = "postgres")]
                    CachedSqlHandler::Postgres(pg) => {
                        pg.control_action(ctx, "preflight", serde_json::json!({}))
                            .await
                    }
                    #[cfg(feature = "mysql")]
                    CachedSqlHandler::Mysql(my) => {
                        my.control_action(ctx, "preflight", serde_json::json!({}))
                            .await
                    }
                    #[allow(unreachable_patterns)]
                    _ => Err::<serde_json::Value, HandlerError>(HandlerError::unsupported(
                        "SQL feature not enabled",
                    )),
                }
            };
            let res = tokio::select! {
                _ = cancel_rx.changed() => return,
                r = tokio::time::timeout_at(deadline, fut) => r,
            };
            match res {
                Ok(Ok(val)) => {
                    let bytes = Bytes::from(serde_json::to_vec(&val).unwrap_or_default());
                    let _ = send_buffered_json_response(&out_tx, 200, bytes).await;
                }
                Ok(Err(err)) => {
                    let _ = out_tx
                        .send(StreamItem::Error {
                            status: err.status.as_u16(),
                            code: err.code.to_owned(),
                            message: err.message,
                            retryable: false,
                        })
                        .await;
                }
                Err(_) => {
                    let _ = out_tx
                        .send(StreamItem::Error {
                            status: 504,
                            code: "preflight_timeout".to_owned(),
                            message: "preflight timed out".to_owned(),
                            retryable: false,
                        })
                        .await;
                }
            }
            return;
        }

        let effective_read_only = self.guardrails.read_only || head.read_only;
        let caller = CallerIdentity {
            subject: Some(format!("runner:{}", head.req_id)),
            read_only: effective_read_only,
            ..Default::default()
        };
        let runtime = Arc::new(RunnerLocalRuntime {
            deadline,
            secret: resolved_secrets,
        });
        let ctx = RequestCtx::new(
            head.source_id.clone(),
            caller,
            Arc::new(head.config.clone()),
            runtime,
        );

        let method = head
            .method
            .as_deref()
            .and_then(|m| Method::from_bytes(m.as_bytes()).ok())
            .unwrap_or(Method::POST);

        let mut req_builder = http::Request::builder().method(method).uri(path);
        for (k, v) in &head.headers {
            if let (Ok(name), Ok(val)) = (
                HeaderName::from_bytes(k.as_bytes()),
                HeaderValue::from_str(v),
            ) {
                req_builder = req_builder.header(name, val);
            }
        }
        let http_req = match req_builder.body(Body::from(req_body)) {
            Ok(r) => r,
            Err(e) => {
                let _ = out_tx
                    .send(StreamItem::Error {
                        status: 400,
                        code: "invalid_request".to_owned(),
                        message: e.to_string(),
                        retryable: false,
                    })
                    .await;
                return;
            }
        };

        let fut = async {
            match handler.as_ref() {
                #[cfg(feature = "postgres")]
                CachedSqlHandler::Postgres(pg) => pg.handle(ctx, http_req).await,
                #[cfg(feature = "mysql")]
                CachedSqlHandler::Mysql(my) => my.handle(ctx, http_req).await,
                #[allow(unreachable_patterns)]
                _ => Err::<http::Response<Body>, HandlerError>(HandlerError::unsupported(
                    "SQL feature not enabled",
                )),
            }
        };

        let outcome = tokio::select! {
            _ = cancel_rx.changed() => return,
            res = tokio::time::timeout_at(deadline, fut) => res,
        };

        match outcome {
            Ok(Ok(resp)) => {
                let status = resp.status().as_u16();
                let hdrs: Vec<(String, String)> = resp
                    .headers()
                    .iter()
                    .filter_map(|(k, v)| {
                        v.to_str()
                            .ok()
                            .map(|s| (k.as_str().to_owned(), s.to_owned()))
                    })
                    .collect();
                let max_res_bytes = head
                    .max_body_bytes
                    .clamp(64 * 1024, MAX_LOCAL_HTTP_BODY_BYTES);
                let bytes = match to_bytes(resp.into_body(), max_res_bytes).await {
                    Ok(b) => b,
                    Err(e) => {
                        let _ = out_tx
                            .send(StreamItem::Error {
                                status: 502,
                                code: "bad_upstream_response".to_owned(),
                                message: format!("SQL response exceeded limit: {e}"),
                                retryable: false,
                            })
                            .await;
                        return;
                    }
                };
                if out_tx
                    .send(StreamItem::ResponseHead {
                        status,
                        headers: hdrs,
                        rate_hint: None,
                        log_attrs: BTreeMap::new(),
                    })
                    .await
                    .is_err()
                {
                    return;
                }
                let mut offset = 0;
                while offset < bytes.len() {
                    let end = (offset + MAX_CHUNK_BYTES).min(bytes.len());
                    if out_tx
                        .send(StreamItem::Chunk(bytes.slice(offset..end)))
                        .await
                        .is_err()
                    {
                        return;
                    }
                    offset = end;
                }
                let _ = out_tx.send(StreamItem::End).await;
            }
            Ok(Err(err)) => {
                let _ = out_tx
                    .send(StreamItem::Error {
                        status: err.status.as_u16(),
                        code: err.code.to_owned(),
                        message: err.message,
                        retryable: false,
                    })
                    .await;
            }
            Err(_) => {
                let _ = out_tx
                    .send(StreamItem::Error {
                        status: 504,
                        code: "request_timeout".to_owned(),
                        message: "database query timed out".to_owned(),
                        retryable: false,
                    })
                    .await;
            }
        }
    }

    async fn get_or_build_sql_handler(
        &self,
        source_id: &str,
        handler_name: &str,
        raw_config: &serde_json::Value,
        resolved_secret: Option<&serde_json::Value>,
    ) -> Result<Arc<CachedSqlHandler>, HandlerError> {
        let mut effective_cfg = raw_config.clone();
        if self.guardrails.read_only
            && let Some(obj) = effective_cfg.as_object_mut()
        {
            obj.insert("read_only".to_owned(), serde_json::Value::Bool(true));
        }

        let (host, port) = extract_db_host_port(handler_name, &effective_cfg)
            .map_err(|m| HandlerError::new(StatusCode::BAD_REQUEST, "invalid_source_config", m))?;
        self.guardrails
            .validate_and_resolve(&host, port)
            .await
            .map_err(|m| HandlerError::new(StatusCode::FORBIDDEN, "runner_target_blocked", m))?;

        let fingerprint =
            compute_pool_fingerprint(source_id, handler_name, &effective_cfg, resolved_secret);

        let mut pools = self.db_pools.lock().await;
        if let Some(entry) = pools.get_mut(source_id) {
            if entry.fingerprint == fingerprint {
                entry.last_used = Instant::now();
                return Ok(Arc::clone(&entry.handler));
            }
            pools.remove(source_id);
        }

        if pools.len() >= MAX_CACHED_DB_POOLS
            && let Some(oldest_key) = pools
                .iter()
                .min_by_key(|(_, e)| e.last_used)
                .map(|(k, _)| k.clone())
        {
            pools.remove(&oldest_key);
        }

        let vault = Arc::new(Vault::new(
            SecretSealer::ephemeral().map_err(|e| {
                HandlerError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "vault_error",
                    e.to_string(),
                )
            })?,
            Arc::new(MemoryVaultStore::default()),
            self.http_client.clone(),
        ));
        if let Some(sec) = resolved_secret {
            vault.put_secret(source_id, sec).await.map_err(|e| {
                HandlerError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "vault_error",
                    e.to_string(),
                )
            })?;
        }

        let built = match handler_name {
            #[cfg(feature = "postgres")]
            "postgres" => {
                let mut pg_cfg: PostgresSourceConfig = serde_json::from_value(effective_cfg)
                    .map_err(|e| {
                        HandlerError::new(
                            StatusCode::BAD_REQUEST,
                            "invalid_source_config",
                            format!("invalid postgres config: {e}"),
                        )
                    })?;
                if self.guardrails.read_only {
                    pg_cfg.read_only = true;
                }
                let pool_max = self.guardrails.max_in_flight.clamp(4, 32);
                let pg = PostgresHandler::new_with_policy(
                    source_id.to_owned(),
                    pg_cfg,
                    vault,
                    pool_max,
                    false,
                )
                .map_err(|e| {
                    HandlerError::new(StatusCode::BAD_REQUEST, "invalid_source_config", e)
                })?
                .with_guardrails(Arc::clone(&self.guardrails));
                Arc::new(CachedSqlHandler::Postgres(Arc::new(pg)))
            }
            #[cfg(feature = "mysql")]
            "mysql" => {
                let mut my_cfg: MysqlSourceConfig =
                    serde_json::from_value(effective_cfg).map_err(|e| {
                        HandlerError::new(
                            StatusCode::BAD_REQUEST,
                            "invalid_source_config",
                            format!("invalid mysql config: {e}"),
                        )
                    })?;
                if self.guardrails.read_only {
                    my_cfg.read_only = true;
                }
                let pool_max = self.guardrails.max_in_flight.clamp(4, 32);
                let my = MysqlHandler::new_with_policy(
                    source_id.to_owned(),
                    my_cfg,
                    vault,
                    pool_max,
                    false,
                )
                .map_err(|e| {
                    HandlerError::new(StatusCode::BAD_REQUEST, "invalid_source_config", e)
                })?
                .with_guardrails(Arc::clone(&self.guardrails));
                Arc::new(CachedSqlHandler::Mysql(Arc::new(my)))
            }
            _ => {
                return Err(HandlerError::new(
                    StatusCode::BAD_REQUEST,
                    "unsupported_handler",
                    format!("SQL handler `{handler_name}` is not enabled in this build"),
                ));
            }
        };

        #[allow(unreachable_code)]
        {
            pools.insert(
                source_id.to_owned(),
                CachedPoolEntry {
                    fingerprint,
                    last_used: Instant::now(),
                    handler: Arc::clone(&built),
                },
            );
            Ok(built)
        }
    }
}

#[allow(unused_variables)]
async fn forward_sql_cancel_on_handler(
    source_id: &str,
    config: &serde_json::Value,
    handler: &CachedSqlHandler,
    orig_req_id: &str,
    query_id: &str,
) -> Result<(), HandlerError> {
    let runtime = Arc::new(RunnerLocalRuntime {
        deadline: tokio::time::Instant::now() + Duration::from_secs(5),
        secret: None,
    });
    let ctx = RequestCtx::new(
        source_id.to_owned(),
        CallerIdentity {
            subject: Some(format!("runner:{orig_req_id}")),
            ..Default::default()
        },
        Arc::new(config.clone()),
        runtime,
    );
    let req = http::Request::builder()
        .method(Method::POST)
        .uri("/cancel")
        .header(http::header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            serde_json::to_vec(&serde_json::json!({ "query_id": query_id })).unwrap_or_default(),
        ))
        .map_err(|e| {
            HandlerError::new(StatusCode::BAD_REQUEST, "invalid_request", e.to_string())
        })?;

    match handler {
        #[cfg(feature = "postgres")]
        CachedSqlHandler::Postgres(pg) => {
            let _ = pg.handle(ctx, req).await?;
        }
        #[cfg(feature = "mysql")]
        CachedSqlHandler::Mysql(my) => {
            let _ = my.handle(ctx, req).await?;
        }
        #[allow(unreachable_patterns)]
        _ => {}
    }
    Ok(())
}

struct ActiveCleanup<'a> {
    active: &'a Mutex<HashMap<String, ActiveRequestControl>>,
    req_id: String,
}

impl Drop for ActiveCleanup<'_> {
    fn drop(&mut self) {
        if let Ok(mut map) = self.active.lock() {
            map.remove(&self.req_id);
        }
    }
}

struct NoopSlotReleaser;

impl SlotReleaser for NoopSlotReleaser {
    fn release(&self, _slot_id: Uuid, _outcome: Option<tacive_sdk::ReleaseOutcome>) {}
}

struct RunnerLocalRuntime {
    deadline: tokio::time::Instant,
    secret: Option<serde_json::Value>,
}

#[async_trait]
impl RuntimeHandle for RunnerLocalRuntime {
    async fn admit(
        &self,
        _token_id: Option<&str>,
        _opts: AdmitOptions,
    ) -> Result<SlotGuard, HandlerError> {
        Ok(SlotGuard::new(
            Uuid::new_v4(),
            0,
            self.deadline,
            tacive_sdk::GovernorStats {
                remaining_slots: 1,
                queue_depth: 0,
                effective_limit: 1,
                effective_rpm: None,
                remaining_rpm: None,
                retry_after_ms: None,
            },
            Arc::new(NoopSlotReleaser),
            None,
        ))
    }

    async fn secret_raw(&self) -> Result<Option<serde_json::Value>, HandlerError> {
        Ok(self.secret.clone())
    }

    async fn oauth2_token(&self, _subject: Option<&str>) -> Result<String, HandlerError> {
        Err(HandlerError::new(
            StatusCode::BAD_GATEWAY,
            "oauth2_token_missing",
            "oauth2 tokens are managed by cloud control plane",
        ))
    }

    async fn invalidate_oauth2_token(&self, _subject: Option<&str>) -> bool {
        false
    }

    fn policy_needs_attr_prefix(&self, _prefix: &str) -> bool {
        false
    }

    fn evaluate_policy(
        &self,
        _input: &PolicyInput,
        _deferred_attr_prefix: Option<&str>,
    ) -> PolicyDecision {
        PolicyDecision {
            allowed: true,
            effect: "allow".to_owned(),
            matched_statement_id: None,
            matched_description: None,
            reason: "evaluated by cloud gateway".to_owned(),
        }
    }

    fn check_policy(&self, _input: &PolicyInput) -> Result<PolicyDecision, HandlerError> {
        Ok(PolicyDecision {
            allowed: true,
            effect: "allow".to_owned(),
            matched_statement_id: None,
            matched_description: None,
            reason: "evaluated by cloud gateway".to_owned(),
        })
    }

    fn record_log_attr(&self, _key: &'static str, _value: serde_json::Value) {}

    fn cache_max_ttl_secs(&self) -> u64 {
        0
    }

    async fn cache_get(&self, _key: &str) -> Option<CachedResponse> {
        None
    }

    async fn cache_put(&self, _key: &str, _entry: CachedResponse) {}
}

async fn send_buffered_json_response(
    out_tx: &mpsc::Sender<StreamItem>,
    status: u16,
    bytes: Bytes,
) -> Result<(), ()> {
    out_tx
        .send(StreamItem::ResponseHead {
            status,
            headers: vec![("content-type".to_owned(), "application/json".to_owned())],
            rate_hint: None,
            log_attrs: BTreeMap::new(),
        })
        .await
        .map_err(|_| ())?;
    if !bytes.is_empty() {
        out_tx
            .send(StreamItem::Chunk(bytes))
            .await
            .map_err(|_| ())?;
    }
    out_tx.send(StreamItem::End).await.map_err(|_| ())
}

fn extract_db_host_port(
    handler_name: &str,
    cfg: &serde_json::Value,
) -> Result<(String, u16), String> {
    let host = cfg
        .get("host")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "database config missing `host`".to_owned())?
        .to_owned();
    let default_port = if handler_name == "mysql" { 3306 } else { 5432 };
    let port = cfg
        .get("port")
        .and_then(|v| v.as_u64())
        .and_then(|p| u16::try_from(p).ok())
        .unwrap_or(default_port);
    Ok((host, port))
}

fn compute_pool_fingerprint(
    source_id: &str,
    handler_name: &str,
    config: &serde_json::Value,
    secret: Option<&serde_json::Value>,
) -> [u8; 32] {
    let mut ctx = ring::digest::Context::new(&SHA256);
    ctx.update(source_id.as_bytes());
    ctx.update(&[0]);
    ctx.update(handler_name.as_bytes());
    ctx.update(&[0]);
    let cfg_bytes = serde_json::to_vec(config).unwrap_or_default();
    ctx.update(&cfg_bytes);
    ctx.update(&[0]);
    if let Some(s) = secret {
        let sec_bytes = serde_json::to_vec(s).unwrap_or_default();
        ctx.update(&sec_bytes);
    }
    let d = ctx.finish();
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

fn resolve_http_target_url(origin: &str, path: Option<&str>) -> Result<String, String> {
    let base_trimmed = origin.trim().trim_end_matches('/');
    let base = reqwest::Url::parse(base_trimmed).map_err(|e| format!("invalid origin: {e}"))?;
    if !matches!(base.scheme(), "http" | "https")
        || !base.username().is_empty()
        || base.password().is_some()
        || base.query().is_some()
        || base.fragment().is_some()
    {
        return Err("invalid configured upstream origin URL".to_owned());
    }

    let path_str = path.unwrap_or("").trim();
    if path_str.contains("://") {
        return Err("absolute URLs are not permitted in runner request paths".to_owned());
    }
    let path_only = path_str.split('?').next().unwrap_or(path_str);
    if path_only.contains('\\')
        || path_only.split('/').any(|seg| {
            let lower = seg.to_ascii_lowercase();
            matches!(
                lower.as_str(),
                "." | ".." | "%2e" | "%2e%2e" | ".%2e" | "%2e."
            )
        })
    {
        return Err("dot-segments and backslashes are not permitted".to_owned());
    }

    let candidate = if path_str.is_empty() {
        base.as_str().to_owned()
    } else if path_str.starts_with('/') || path_str.starts_with('?') {
        format!("{base_trimmed}{path_str}")
    } else {
        format!("{base_trimmed}/{path_str}")
    };

    let target = reqwest::Url::parse(&candidate).map_err(|e| format!("invalid target URL: {e}"))?;
    if target.scheme() != base.scheme()
        || target.host_str() != base.host_str()
        || target.port_or_known_default() != base.port_or_known_default()
        || !target.username().is_empty()
        || target.password().is_some()
    {
        return Err("request target escaped configured upstream origin".to_owned());
    }

    let base_prefix = base.path().trim_end_matches('/');
    if !base_prefix.is_empty()
        && target.path() != base_prefix
        && !target.path().starts_with(&format!("{base_prefix}/"))
    {
        return Err("request path escaped configured upstream origin base path".to_owned());
    }

    Ok(target.into())
}

fn sanitize_runner_http_headers(raw_headers: &[(String, String)]) -> HeaderMap {
    let mut headers = HeaderMap::new();
    for (k, v) in raw_headers {
        let lower = k.trim().to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "host"
                | "connection"
                | "keep-alive"
                | "proxy-authenticate"
                | "proxy-authorization"
                | "te"
                | "trailer"
                | "transfer-encoding"
                | "upgrade"
                | "x-http-method-override"
                | "x-method-override"
                | "x-http-method"
                | "x-original-method"
                | "x-override-method"
                | "x-forwarded-method"
                | "x-original-url"
                | "x-rewrite-url"
        ) {
            continue;
        }
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            headers.append(name, val);
        }
    }
    headers
}

fn enforce_local_http_read_only(
    handler: &str,
    method: &Method,
    body: &[u8],
) -> Result<(), (&'static str, String)> {
    if handler == "http" {
        if !matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS) {
            return Err((
                "read_only_violation",
                format!("runner is in read-only mode and blocked HTTP {method}"),
            ));
        }
        return Ok(());
    }

    if handler == "mcp" {
        if *method == Method::GET {
            return Ok(());
        }
        if *method != Method::POST {
            return Err((
                "read_only_violation",
                format!("runner is in read-only mode and blocked MCP {method}"),
            ));
        }
        let parsed = parse_json_strict_no_dup_keys(body).map_err(|_| {
            (
                "read_only_violation",
                "runner is in read-only mode and requires a single JSON-RPC object for MCP POST"
                    .to_owned(),
            )
        })?;
        let Some(obj) = parsed.as_object() else {
            return Err((
                "read_only_violation",
                "runner is in read-only mode and rejects batched/non-object MCP payloads"
                    .to_owned(),
            ));
        };
        let rpc_method = obj.get("method").and_then(|v| v.as_str()).unwrap_or("");
        let allowed_read = matches!(
            rpc_method,
            "initialize"
                | "ping"
                | "tools/list"
                | "resources/list"
                | "resources/templates/list"
                | "resources/read"
                | "prompts/list"
                | "prompts/get"
                | "notifications/initialized"
                | "notifications/cancelled"
        );
        if !allowed_read {
            return Err((
                "read_only_violation",
                format!("runner is in read-only mode and blocked MCP `{rpc_method}`"),
            ));
        }
    }
    Ok(())
}

fn apply_local_http_secrets(
    config: &serde_json::Value,
    secrets: Option<&serde_json::Value>,
    headers: &mut HeaderMap,
) {
    let Some(sec) = secrets.and_then(|v| v.as_object()) else {
        return;
    };
    let token_val = sec
        .get("token")
        .or_else(|| sec.get("api_key"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if let Some(tok) = token_val {
        let header_name = config
            .get("auth_header")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("authorization");
        let default_prefix = if header_name.eq_ignore_ascii_case("authorization") {
            "Bearer "
        } else {
            ""
        };
        let prefix = config
            .get("auth_prefix")
            .and_then(|v| v.as_str())
            .unwrap_or(default_prefix);
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_str(header_name),
            HeaderValue::from_str(&format!("{prefix}{tok}")),
        ) {
            headers.insert(name, val);
        }
        return;
    }

    if let (Some(user), Some(pass)) = (
        sec.get("username").and_then(|v| v.as_str()),
        sec.get("password").and_then(|v| v.as_str()),
    ) {
        use base64::Engine as _;
        let encoded = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
        if let Ok(val) = HeaderValue::from_str(&format!("Basic {encoded}")) {
            headers.insert(http::header::AUTHORIZATION, val);
        }
    }
}

fn extract_rate_hint(status: StatusCode, headers: &HeaderMap) -> Option<RateHint> {
    let retry_after_ms = headers
        .get(http::header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
        .map(|secs| secs.saturating_mul(1_000));
    let limit_rpm = headers
        .get("x-ratelimit-limit")
        .or_else(|| headers.get("ratelimit-limit"))
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u32>().ok());
    let remaining = headers
        .get("x-ratelimit-remaining")
        .or_else(|| headers.get("ratelimit-remaining"))
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u32>().ok());

    if status == StatusCode::TOO_MANY_REQUESTS
        || retry_after_ms.is_some()
        || limit_rpm.is_some()
        || remaining.is_some()
    {
        Some(RateHint {
            limit_rpm,
            remaining,
            reset_ms: retry_after_ms,
        })
    } else {
        None
    }
}

fn describe_reqwest_error(err: reqwest::Error) -> String {
    let sanitized = err.without_url();
    let mut parts: Vec<String> = Vec::new();
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(&sanitized);
    for _ in 0..6 {
        let Some(e) = cur else {
            break;
        };
        let msg: String = e
            .to_string()
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect::<String>()
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        if !msg.is_empty() && parts.last().is_none_or(|prev| prev != &msg) {
            parts.push(msg);
        }
        cur = e.source();
    }
    let combined = parts.join(": ");
    if combined.chars().count() > 240 {
        let mut truncated: String = combined.chars().take(237).collect();
        truncated.push_str("...");
        truncated
    } else {
        combined
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn register_active_retains_query_id_and_cancels_on_none() {
        let executor = RunnerExecutor::new(Arc::new(RunnerGuardrails::default())).unwrap();
        let head = DispatchHead {
            req_id: "req-q-1".to_owned(),
            source_id: "pg-src".to_owned(),
            handler: "postgres".to_owned(),
            origin: String::new(),
            config: serde_json::json!({}),
            secrets_or_refs: None,
            timeout_ms: 5_000,
            max_rows: Some(10),
            max_body_bytes: 64 * 1024,
            read_only: true,
            method: Some("POST".to_owned()),
            path: Some("/query".to_owned()),
            headers: Vec::new(),
            query_id: Some("q-retained-123".to_owned()),
        };

        let cancel_rx = executor.register_active(&head);
        {
            let map = executor.active.lock().unwrap();
            let entry = map.get("req-q-1").expect("active entry registered");
            assert_eq!(entry.query_id.as_deref(), Some("q-retained-123"));
        }

        executor.cancel_request("req-q-1", None).await;
        assert!(*cancel_rx.borrow());
    }

    #[tokio::test]
    async fn describe_reqwest_error_surfaces_root_cause_without_leaking_url() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);

        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(2))
            .build()
            .unwrap();
        let err = client
            .get(format!(
                "http://secretuser:secretpass@127.0.0.1:{port}/private-path?token=supersecret"
            ))
            .send()
            .await
            .unwrap_err();

        let msg = describe_reqwest_error(err);
        assert!(msg.contains(": "), "expected full cause chain, got: {msg}");
        assert!(
            msg.to_ascii_lowercase().contains("refused"),
            "expected underlying connection refused cause, got: {msg}"
        );
        assert!(!msg.contains("secretuser"));
        assert!(!msg.contains("secretpass"));
        assert!(!msg.contains("private-path"));
        assert!(!msg.contains("supersecret"));
    }
}
