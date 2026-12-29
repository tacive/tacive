//! Local execution engine for `tacive-tunnel`:
//! - Hardened streaming HTTP/MCP forwarder (immediate chunk flush, corporate CA trust, `RateHint`)
//! - Native pooled Postgres & MySQL execution with `TunnelGuardrails` IP pinning & rotation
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
use tacive_core::cloud_identity::{CloudIdentityRuntime, ensure_tls_for_cloud_identity};
use tacive_core::http_auth::sign_aws_sigv4_now;
use tacive_core::tunnel::{
    DispatchHead, MAX_CHUNK_BYTES, SecretRefResolver, TunnelDnsResolver, TunnelGuardrails,
    load_ca_certificates,
};
use tacive_core::{MemoryVaultStore, SecretSealer, Vault, parse_json_strict_no_dup_keys};
#[cfg(feature = "mysql")]
use tacive_core::{MysqlHandler, MysqlSourceConfig};
#[cfg(feature = "postgres")]
use tacive_core::{PostgresHandler, PostgresSourceConfig};
#[cfg(any(feature = "postgres", feature = "mysql"))]
use tacive_sdk::Handler;
use tacive_sdk::{
    AdmitOptions, CachedResponse, CallerIdentity, ControlCtx, HandlerError, OutboundHttp,
    PolicyDecision, PolicyInput, RateHint, RequestCtx, RuntimeHandle, SlotGuard, SlotReleaser,
};
use tokio::sync::{Mutex as TokioMutex, mpsc, watch};
use uuid::Uuid;

const DB_POOL_IDLE_TTL: Duration = Duration::from_secs(300);
const MAX_CACHED_DB_POOLS: usize = 256;
const MAX_LOCAL_HTTP_BODY_BYTES: usize = 16 * 1024 * 1024;
#[cfg(feature = "files")]
const MAX_LOCAL_FILE_JSON_BODY_BYTES: usize = 48 * 1024 * 1024;

#[cfg(feature = "files")]
enum TunnelFileBody {
    Buffered(Bytes),
    Stream(mpsc::Receiver<Bytes>),
}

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

#[cfg(feature = "files")]
struct CachedFilesHandlerEntry {
    fingerprint: [u8; 32],
    last_used: Instant,
    handler: Arc<tacive_core::FilesHandler>,
}

pub struct TunnelExecutor {
    guardrails: Arc<TunnelGuardrails>,
    dns_resolver: Arc<TunnelDnsResolver>,
    http_client: reqwest::Client,
    cloud_identity: Arc<CloudIdentityRuntime>,
    secret_resolver: SecretRefResolver,
    db_pools: TokioMutex<HashMap<String, CachedPoolEntry>>,
    #[cfg(feature = "files")]
    files_handlers: TokioMutex<HashMap<String, CachedFilesHandlerEntry>>,
    active: Mutex<HashMap<String, ActiveRequestControl>>,
    #[cfg(test)]
    env_overrides: Option<Arc<HashMap<String, String>>>,
}

impl TunnelExecutor {
    pub fn new(guardrails: Arc<TunnelGuardrails>) -> anyhow::Result<Self> {
        let dns_resolver = Arc::new(TunnelDnsResolver::new(Arc::clone(&guardrails)));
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
        let cloud_identity = Arc::new(CloudIdentityRuntime::new()?);
        let secret_resolver = if guardrails.allow_cloud_secrets {
            SecretRefResolver::new(Some(Arc::clone(&cloud_identity)))
        } else {
            SecretRefResolver::local_only()
        };
        Ok(Self {
            guardrails,
            dns_resolver,
            http_client,
            cloud_identity,
            secret_resolver,
            db_pools: TokioMutex::new(HashMap::new()),
            #[cfg(feature = "files")]
            files_handlers: TokioMutex::new(HashMap::new()),
            active: Mutex::new(HashMap::new()),
            #[cfg(test)]
            env_overrides: None,
        })
    }

    #[cfg(test)]
    pub fn with_env_overrides(mut self, envs: HashMap<String, String>) -> Self {
        let envs_arc = Arc::new(envs);
        let envs_for_cloud = Arc::clone(&envs_arc);
        let cloud_identity = Arc::new(
            CloudIdentityRuntime::with_env_lookup(Arc::new(move |k| {
                envs_for_cloud
                    .get(k)
                    .cloned()
                    .or_else(|| std::env::var(k).ok())
            }))
            .expect("test cloud identity runtime"),
        );
        self.secret_resolver = if self.guardrails.allow_cloud_secrets {
            SecretRefResolver::new(Some(Arc::clone(&cloud_identity)))
        } else {
            SecretRefResolver::local_only()
        };
        self.cloud_identity = cloud_identity;
        self.env_overrides = Some(envs_arc);
        self
    }

    pub async fn evict_idle_pools(&self) {
        let now = Instant::now();
        let mut guard = self.db_pools.lock().await;
        guard.retain(|_, entry| now.duration_since(entry.last_used) < DB_POOL_IDLE_TTL);
        drop(guard);
        #[cfg(feature = "files")]
        {
            let mut fguard = self.files_handlers.lock().await;
            fguard.retain(|_, entry| now.duration_since(entry.last_used) < DB_POOL_IDLE_TTL);
        }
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
                    code: "tunnel_capability_disabled".to_owned(),
                    message: format!("private tunnel does not allow `{handler_name}` sources"),
                    retryable: false,
                })
                .await;
            return;
        }

        #[cfg(feature = "files")]
        let is_streaming_file_op = handler_name == "files"
            && head
                .path
                .as_deref()
                .is_some_and(|p| p.starts_with("/object/"));
        #[cfg(not(feature = "files"))]
        let is_streaming_file_op = false;

        let mut req_body_bytes = Vec::new();
        if !is_streaming_file_op {
            #[cfg(feature = "files")]
            let cap = if handler_name == "files" {
                MAX_LOCAL_FILE_JSON_BODY_BYTES
            } else {
                MAX_LOCAL_HTTP_BODY_BYTES
            };
            #[cfg(not(feature = "files"))]
            let cap = MAX_LOCAL_HTTP_BODY_BYTES;
            let max_req_bytes = head.max_body_bytes.clamp(1024, cap);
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
        }

        let resolved_secrets = match &head.secrets_or_refs {
            Some(val) => {
                #[cfg(test)]
                let res = if let Some(overrides) = &self.env_overrides {
                    self.secret_resolver
                        .resolve_value_with(val, |k| {
                            overrides.get(k).cloned().or_else(|| std::env::var(k).ok())
                        })
                        .await
                } else {
                    self.secret_resolver.resolve_value(val).await
                };
                #[cfg(not(test))]
                let res = self.secret_resolver.resolve_value(val).await;
                match res {
                    Ok(v) => Some(v),
                    Err(err) => {
                        let status =
                            if matches!(err, tacive_core::SecretRefError::CloudSecretsDisabled) {
                                403
                            } else {
                                500
                            };
                        let _ = out_tx
                            .send(StreamItem::Error {
                                status,
                                code: "tunnel_secret_error".to_owned(),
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
            #[cfg(feature = "files")]
            "files" => {
                let input_body = if is_streaming_file_op {
                    TunnelFileBody::Stream(req_body_rx)
                } else {
                    TunnelFileBody::Buffered(Bytes::from(req_body_bytes))
                };
                self.execute_files(head, input_body, resolved_secrets, out_tx, cancel_rx)
                    .await;
            }
            other => {
                let _ = out_tx
                    .send(StreamItem::Error {
                        status: 400,
                        code: "unsupported_handler".to_owned(),
                        message: format!("tunnel does not support handler `{other}`"),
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
                    code: "tunnel_target_blocked".to_owned(),
                    message: msg,
                    retryable: false,
                })
                .await;
            return;
        }

        let mut headers = sanitize_tunnel_http_headers(&head.headers);
        if let Err(err) = self
            .apply_local_http_auth(
                &head.config,
                &method,
                &target_url,
                &req_body,
                resolved_secrets.as_ref(),
                &mut headers,
            )
            .await
        {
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

    #[cfg(feature = "files")]
    async fn get_or_build_files_handler(
        &self,
        source_id: &str,
        files_cfg: tacive_core::FilesSourceConfig,
        resolved_secrets: Option<&serde_json::Value>,
    ) -> Result<Arc<tacive_core::FilesHandler>, (u16, &'static str, String)> {
        let max_in_flight = self.guardrails.max_in_flight.clamp(1, 4);
        let cfg_value = serde_json::json!({
            "config": &files_cfg,
            "maxInFlight": max_in_flight,
        });
        let fingerprint =
            compute_pool_fingerprint(source_id, "files", &cfg_value, resolved_secrets);

        let mut cache = self.files_handlers.lock().await;
        if let Some(entry) = cache.get_mut(source_id) {
            if entry.fingerprint == fingerprint {
                entry.last_used = Instant::now();
                return Ok(Arc::clone(&entry.handler));
            }
            cache.remove(source_id);
        }

        if cache.len() >= MAX_CACHED_DB_POOLS
            && let Some(oldest_key) = cache
                .iter()
                .min_by_key(|(_, e)| e.last_used)
                .map(|(k, _)| k.clone())
        {
            cache.remove(&oldest_key);
        }

        let vault = Arc::new(Vault::new(
            SecretSealer::ephemeral().map_err(|e| {
                (
                    500,
                    "internal_error",
                    format!("failed initializing tunnel secret store: {e}"),
                )
            })?,
            Arc::new(MemoryVaultStore::default()),
            self.http_client.clone(),
        ));
        if let Some(sec) = resolved_secrets {
            vault.put_secret(source_id, sec).await.map_err(|e| {
                (
                    500,
                    "internal_error",
                    format!("failed sealing tunnel secret: {e}"),
                )
            })?;
        }

        let guardrails = Arc::clone(&self.guardrails);
        let resolver: tacive_core::SftpHostResolver = Arc::new(move |host, port| {
            let g = Arc::clone(&guardrails);
            Box::pin(async move {
                let addrs = g.validate_and_resolve(&host, port).await?;
                addrs
                    .first()
                    .copied()
                    .ok_or_else(|| "SFTP host resolved to no addresses".to_owned())
            })
        });

        let handler = tacive_core::FilesHandler::new_with_policy(
            source_id.to_owned(),
            files_cfg,
            self.http_client.clone(),
            vault,
            max_in_flight,
            false,
        )
        .and_then(|h| h.with_sftp_host_resolver(resolver))
        .map_err(|msg| (400, "invalid_config", msg))?;

        let arc = Arc::new(handler);
        cache.insert(
            source_id.to_owned(),
            CachedFilesHandlerEntry {
                fingerprint,
                last_used: Instant::now(),
                handler: Arc::clone(&arc),
            },
        );
        Ok(arc)
    }

    #[cfg(feature = "files")]
    async fn execute_files(
        &self,
        head: DispatchHead,
        input_body: TunnelFileBody,
        resolved_secrets: Option<serde_json::Value>,
        out_tx: mpsc::Sender<StreamItem>,
        mut cancel_rx: watch::Receiver<bool>,
    ) {
        let mut files_cfg =
            match tacive_core::FilesSourceConfig::from_json_value(&head.config, None) {
                Ok(c) => c,
                Err(e) => {
                    let _ = out_tx
                        .send(StreamItem::Error {
                            status: 400,
                            code: "invalid_config".to_owned(),
                            message: format!("invalid files config: {e}"),
                            retryable: false,
                        })
                        .await;
                    return;
                }
            };
        if let Err(e) = files_cfg.validate() {
            let _ = out_tx
                .send(StreamItem::Error {
                    status: 400,
                    code: "invalid_config".to_owned(),
                    message: e,
                    retryable: false,
                })
                .await;
            return;
        }
        if self.guardrails.read_only || head.read_only {
            files_cfg.read_only = true;
        }

        // Enforce tunnel guardrails against the exact target host/endpoint that the handler connects to.
        let check_target = match files_cfg.protocol {
            tacive_core::FileProtocol::Sftp => files_cfg
                .host
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|h| (h.to_owned(), files_cfg.port)),
            tacive_core::FileProtocol::S3 => {
                files_cfg.s3_base_url().ok().and_then(|(url_str, _)| {
                    let u = url::Url::parse(&url_str).ok()?;
                    let host = u.host_str()?.to_owned();
                    let port = u.port_or_known_default().unwrap_or(443);
                    Some((host, port))
                })
            }
        };
        let Some((target_host, target_port)) = check_target else {
            let _ = out_tx
                .send(StreamItem::Error {
                    status: 403,
                    code: "tunnel_guardrail_denied".to_owned(),
                    message: "could not determine file source target host for guardrail check"
                        .to_owned(),
                    retryable: false,
                })
                .await;
            return;
        };
        if let Err(msg) = self
            .guardrails
            .validate_and_resolve(&target_host, target_port)
            .await
        {
            let _ = out_tx
                .send(StreamItem::Error {
                    status: 403,
                    code: "tunnel_guardrail_denied".to_owned(),
                    message: msg,
                    retryable: false,
                })
                .await;
            return;
        }

        let handler = match self
            .get_or_build_files_handler(&head.source_id, files_cfg, resolved_secrets.as_ref())
            .await
        {
            Ok(h) => h,
            Err((status, code, message)) => {
                let _ = out_tx
                    .send(StreamItem::Error {
                        status,
                        code: code.to_owned(),
                        message,
                        retryable: false,
                    })
                    .await;
                return;
            }
        };

        let path = head.path.as_deref().unwrap_or("/list");
        let is_stream_op = path.starts_with("/object/");
        let timeout_cap = if is_stream_op { 1_800_000 } else { 120_000 };
        let timeout = Duration::from_millis(head.timeout_ms.clamp(100, timeout_cap));
        let deadline = tokio::time::Instant::now() + timeout;

        if path == "/__tunnel_preflight" {
            let ctx = ControlCtx {
                source_id: head.source_id.clone(),
                config: Arc::new(head.config.clone()),
            };
            let outcome = tokio::select! {
                _ = cancel_rx.changed() => return,
                r = tokio::time::timeout_at(deadline, handler.control_action(ctx, "preflight", serde_json::json!({}))) => r,
            };
            match outcome {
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
                            code: "tunnel_timeout".to_owned(),
                            message: "file preflight timed out".to_owned(),
                            retryable: false,
                        })
                        .await;
                }
            }
            return;
        }

        let effective_read_only = self.guardrails.read_only || head.read_only;
        let caller = CallerIdentity {
            subject: Some(format!("tunnel:{}", head.req_id)),
            read_only: effective_read_only,
            ..Default::default()
        };
        let runtime = Arc::new(TunnelLocalRuntime {
            deadline,
            secret: resolved_secrets,
        });
        let ctx = RequestCtx::new(
            head.source_id.clone(),
            caller,
            Arc::new(head.config.clone()),
            runtime,
        );
        let method = if is_stream_op {
            head.method
                .as_deref()
                .and_then(|m| Method::from_bytes(m.as_bytes()).ok())
                .unwrap_or(Method::GET)
        } else {
            Method::POST
        };
        let mut req_builder = http::Request::builder().method(method).uri(path);
        if is_stream_op {
            for (k, v) in &head.headers {
                if let (Ok(name), Ok(val)) = (
                    HeaderName::from_bytes(k.as_bytes()),
                    HeaderValue::from_str(v),
                ) {
                    req_builder = req_builder.header(name, val);
                }
            }
        } else {
            req_builder = req_builder.header(http::header::CONTENT_TYPE, "application/json");
        }
        let body = match input_body {
            TunnelFileBody::Buffered(b) => Body::from(b),
            TunnelFileBody::Stream(rx) => {
                let s = futures_util::stream::unfold(rx, |mut rx| async {
                    rx.recv()
                        .await
                        .map(|chunk| (Ok::<Bytes, std::io::Error>(chunk), rx))
                });
                Body::from_stream(s)
            }
        };
        let http_req = match req_builder.body(body) {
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

        let outcome = tokio::select! {
            _ = cancel_rx.changed() => return,
            r = tokio::time::timeout_at(deadline, handler.handle(ctx, http_req)) => r,
        };
        match outcome {
            Ok(Ok(resp)) => {
                let status = resp.status().as_u16();
                if is_stream_op {
                    let header_pairs: Vec<(String, String)> = resp
                        .headers()
                        .iter()
                        .filter_map(|(k, v)| {
                            v.to_str()
                                .ok()
                                .map(|s| (k.as_str().to_owned(), s.to_owned()))
                        })
                        .collect();
                    if out_tx
                        .send(StreamItem::ResponseHead {
                            status,
                            headers: header_pairs,
                            rate_hint: None,
                            log_attrs: BTreeMap::new(),
                        })
                        .await
                        .is_err()
                    {
                        return;
                    }
                    use futures_util::StreamExt as _;
                    let mut stream = resp.into_body().into_data_stream();
                    loop {
                        tokio::select! {
                            _ = cancel_rx.changed() => return,
                            next = tokio::time::timeout_at(deadline, stream.next()) => {
                                match next {
                                    Ok(Some(Ok(chunk))) => {
                                        let mut offset = 0;
                                        while offset < chunk.len() {
                                            let end = (offset + MAX_CHUNK_BYTES).min(chunk.len());
                                            if out_tx.send(StreamItem::Chunk(chunk.slice(offset..end))).await.is_err() {
                                                return;
                                            }
                                            offset = end;
                                        }
                                    }
                                    Ok(Some(Err(err))) => {
                                        let _ = out_tx.send(StreamItem::Error {
                                            status: 502,
                                            code: "bad_upstream_response".to_owned(),
                                            message: format!("file stream error: {err}"),
                                            retryable: false,
                                        }).await;
                                        return;
                                    }
                                    Ok(None) => {
                                        let _ = out_tx.send(StreamItem::End).await;
                                        return;
                                    }
                                    Err(_) => {
                                        let _ = out_tx.send(StreamItem::Error {
                                            status: 504,
                                            code: "tunnel_timeout".to_owned(),
                                            message: "file stream timed out".to_owned(),
                                            retryable: false,
                                        }).await;
                                        return;
                                    }
                                }
                            }
                        }
                    }
                } else {
                    let max_res_bytes = head
                        .max_body_bytes
                        .clamp(64 * 1024, MAX_LOCAL_FILE_JSON_BODY_BYTES);
                    match to_bytes(resp.into_body(), max_res_bytes).await {
                        Ok(bytes) => {
                            let _ = send_buffered_json_response(&out_tx, status, bytes).await;
                        }
                        Err(_) => {
                            let _ = out_tx
                                .send(StreamItem::Error {
                                    status: 502,
                                    code: "response_too_large".to_owned(),
                                    message: "file response exceeded tunnel size limit".to_owned(),
                                    retryable: false,
                                })
                                .await;
                        }
                    }
                }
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
                        code: "tunnel_timeout".to_owned(),
                        message: "file operation timed out".to_owned(),
                        retryable: false,
                    })
                    .await;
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

        if path == "/__tunnel_preflight" {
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
            subject: Some(format!("tunnel:{}", head.req_id)),
            read_only: effective_read_only,
            ..Default::default()
        };
        let runtime = Arc::new(TunnelLocalRuntime {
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
            .map_err(|m| HandlerError::new(StatusCode::FORBIDDEN, "tunnel_target_blocked", m))?;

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
    let runtime = Arc::new(TunnelLocalRuntime {
        deadline: tokio::time::Instant::now() + Duration::from_secs(5),
        secret: None,
    });
    let ctx = RequestCtx::new(
        source_id.to_owned(),
        CallerIdentity {
            subject: Some(format!("tunnel:{orig_req_id}")),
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

struct TunnelLocalRuntime {
    deadline: tokio::time::Instant,
    secret: Option<serde_json::Value>,
}

#[async_trait]
impl RuntimeHandle for TunnelLocalRuntime {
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
        return Err("absolute URLs are not permitted in tunnel request paths".to_owned());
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

fn sanitize_tunnel_http_headers(raw_headers: &[(String, String)]) -> HeaderMap {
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
                format!("tunnel is in read-only mode and blocked HTTP {method}"),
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
                format!("tunnel is in read-only mode and blocked MCP {method}"),
            ));
        }
        let parsed = parse_json_strict_no_dup_keys(body).map_err(|_| {
            (
                "read_only_violation",
                "tunnel is in read-only mode and requires a single JSON-RPC object for MCP POST"
                    .to_owned(),
            )
        })?;
        let Some(obj) = parsed.as_object() else {
            return Err((
                "read_only_violation",
                "tunnel is in read-only mode and rejects batched/non-object MCP payloads"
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
                format!("tunnel is in read-only mode and blocked MCP `{rpc_method}`"),
            ));
        }
    }
    Ok(())
}

impl TunnelExecutor {
    async fn apply_local_http_auth(
        &self,
        config: &serde_json::Value,
        method: &Method,
        target_url: &str,
        req_body: &Bytes,
        secrets: Option<&serde_json::Value>,
        headers: &mut HeaderMap,
    ) -> Result<(), HandlerError> {
        let auth_type = config
            .get("auth_type")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .map(str::to_ascii_lowercase);

        match auth_type.as_deref() {
            Some("aws_iam") => {
                self.require_tunnel_cloud_identity()?;
                ensure_tls_for_cloud_identity(target_url)?;
                let creds = self.cloud_identity.aws_credentials().await?;
                sign_tunnel_aws_sigv4(
                    config,
                    method,
                    target_url,
                    req_body,
                    headers,
                    &creds.access_key_id,
                    &creds.secret_access_key,
                    creds.session_token.as_deref(),
                )?;
                return Ok(());
            }
            Some("aws_sigv4") => {
                let use_ambient = config
                    .get("use_ambient_identity")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if use_ambient {
                    self.require_tunnel_cloud_identity()?;
                    ensure_tls_for_cloud_identity(target_url)?;
                    let creds = self.cloud_identity.aws_credentials().await?;
                    sign_tunnel_aws_sigv4(
                        config,
                        method,
                        target_url,
                        req_body,
                        headers,
                        &creds.access_key_id,
                        &creds.secret_access_key,
                        creds.session_token.as_deref(),
                    )?;
                    return Ok(());
                }
                if let Some(sec) = secrets.and_then(|v| v.as_object())
                    && let (Some(akid), Some(sak)) = (
                        sec.get("access_key_id")
                            .and_then(|v| v.as_str())
                            .map(str::trim)
                            .filter(|s| !s.is_empty()),
                        sec.get("secret_access_key")
                            .and_then(|v| v.as_str())
                            .map(str::trim)
                            .filter(|s| !s.is_empty()),
                    )
                {
                    let st = sec
                        .get("session_token")
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    sign_tunnel_aws_sigv4(
                        config, method, target_url, req_body, headers, akid, sak, st,
                    )?;
                    return Ok(());
                }
            }
            Some("gcp_access_token") => {
                self.require_tunnel_cloud_identity()?;
                ensure_tls_for_cloud_identity(target_url)?;
                let scopes: Vec<String> = config
                    .get("scopes")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|v| v.as_str().map(str::to_owned))
                            .collect()
                    })
                    .unwrap_or_default();
                let tok = self.cloud_identity.gcp_access_token(&scopes).await?;
                inject_tunnel_token_header(config, &tok, headers);
                return Ok(());
            }
            Some("gcp_id_token") => {
                self.require_tunnel_cloud_identity()?;
                ensure_tls_for_cloud_identity(target_url)?;
                let audience = config
                    .get("audience")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .unwrap_or_else(|| {
                        reqwest::Url::parse(target_url)
                            .map(|u| u.origin().ascii_serialization())
                            .unwrap_or_else(|_| target_url.to_owned())
                    });
                let tok = self.cloud_identity.gcp_id_token(&audience).await?;
                inject_tunnel_token_header(config, &tok, headers);
                return Ok(());
            }
            _ => {}
        }

        apply_local_http_secrets(config, secrets, headers);
        Ok(())
    }

    fn require_tunnel_cloud_identity(&self) -> Result<(), HandlerError> {
        if !self.guardrails.allow_cloud_identity {
            return Err(HandlerError::new(
                StatusCode::FORBIDDEN,
                "cloud_identity_disabled",
                "tunnel cloud identity signing requires `--allow-cloud-identity` (`TACIVE_ALLOW_CLOUD_IDENTITY=true`)",
            ));
        }
        if self.guardrails.allow_hosts.is_empty() {
            return Err(HandlerError::new(
                StatusCode::FORBIDDEN,
                "cloud_identity_host_list_required",
                "tunnel cloud identity signing requires an explicit `--allow-hosts` allowlist",
            ));
        }
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
fn sign_tunnel_aws_sigv4(
    config: &serde_json::Value,
    method: &Method,
    target_url: &str,
    req_body: &Bytes,
    headers: &mut HeaderMap,
    access_key_id: &str,
    secret_access_key: &str,
    session_token: Option<&str>,
) -> Result<(), HandlerError> {
    let region = config
        .get("aws_region")
        .or_else(|| config.get("region"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            HandlerError::new(
                StatusCode::BAD_REQUEST,
                "invalid_auth_config",
                "tunnel aws_sigv4 config missing `region`",
            )
        })?;
    let service = config
        .get("aws_service")
        .or_else(|| config.get("service"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            HandlerError::new(
                StatusCode::BAD_REQUEST,
                "invalid_auth_config",
                "tunnel aws_sigv4 config missing `service`",
            )
        })?;
    let unsigned_payload = config
        .get("unsigned_payload")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let mut outbound = OutboundHttp {
        method: method.clone(),
        url: target_url.to_owned(),
        headers: headers.clone(),
        body: if req_body.is_empty() {
            None
        } else {
            Some(req_body.clone())
        },
    };
    sign_aws_sigv4_now(
        &mut outbound,
        access_key_id,
        secret_access_key,
        session_token,
        region,
        service,
        unsigned_payload,
    )?;
    *headers = outbound.headers;
    Ok(())
}

fn inject_tunnel_token_header(config: &serde_json::Value, token: &str, headers: &mut HeaderMap) {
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
    if let (Ok(name), Ok(mut val)) = (
        HeaderName::from_str(header_name),
        HeaderValue::from_str(&format!("{prefix}{token}")),
    ) {
        val.set_sensitive(true);
        headers.insert(name, val);
    }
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
        inject_tunnel_token_header(config, tok, headers);
        return;
    }

    if let (Some(user), Some(pass)) = (
        sec.get("username").and_then(|v| v.as_str()),
        sec.get("password").and_then(|v| v.as_str()),
    ) {
        use base64::Engine as _;
        let encoded = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
        if let Ok(mut val) = HeaderValue::from_str(&format!("Basic {encoded}")) {
            val.set_sensitive(true);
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
        let executor = TunnelExecutor::new(Arc::new(TunnelGuardrails::default())).unwrap();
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

    #[cfg(feature = "files")]
    #[tokio::test]
    async fn files_handler_cache_reuses_instance_and_invalidates_on_change() {
        let executor = TunnelExecutor::new(Arc::new(TunnelGuardrails::default())).unwrap();
        let cfg = tacive_core::FilesSourceConfig {
            protocol: tacive_core::FileProtocol::S3,
            bucket: Some("demo-bucket".to_owned()),
            region: Some("us-east-1".to_owned()),
            endpoint: Some("https://storage.example.com".to_owned()),
            path_style: false,
            access_key_id: None,
            host: None,
            port: 22,
            username: None,
            host_key_fingerprint: None,
            verify_host_key: true,
            max_connections: None,
            root_prefix: None,
            read_only: true,
            max_list_entries: 100,
            max_read_bytes: 1024 * 1024,
            max_write_bytes: 1024 * 1024,
            max_stream_bytes: 16 * 1024 * 1024,
            timeout_ms: 5_000,
            stream_timeout_ms: 60_000,
        };
        let sec1 = serde_json::json!({ "access_key_id": "A", "secret_access_key": "S1" });
        let sec2 = serde_json::json!({ "access_key_id": "A", "secret_access_key": "S2" });

        let h1 = executor
            .get_or_build_files_handler("src-1", cfg.clone(), Some(&sec1))
            .await
            .unwrap();
        let h2 = executor
            .get_or_build_files_handler("src-1", cfg.clone(), Some(&sec1))
            .await
            .unwrap();
        assert!(Arc::ptr_eq(&h1, &h2), "expected cached FilesHandler reuse");

        let h3 = executor
            .get_or_build_files_handler("src-1", cfg, Some(&sec2))
            .await
            .unwrap();
        assert!(
            !Arc::ptr_eq(&h1, &h3),
            "expected invalidation on secret change"
        );
    }

    #[cfg(feature = "files")]
    #[tokio::test]
    async fn execute_files_guardrail_checks_virtual_hosted_custom_endpoint() {
        let guardrails = Arc::new(TunnelGuardrails {
            allow_hosts: vec![tacive_core::HostPattern::parse("storage.example.com").unwrap()],
            ..TunnelGuardrails::default()
        });
        let executor = TunnelExecutor::new(guardrails).unwrap();
        let head = DispatchHead {
            req_id: "req-vh-1".to_owned(),
            source_id: "vh-src".to_owned(),
            handler: "files".to_owned(),
            origin: String::new(),
            config: serde_json::json!({
                "protocol": "s3",
                "bucket": "other-bucket",
                "region": "us-east-1",
                "endpoint": "https://storage.example.com",
                "path_style": false,
                "read_only": true
            }),
            secrets_or_refs: None,
            timeout_ms: 5_000,
            max_rows: None,
            max_body_bytes: 64 * 1024,
            read_only: true,
            method: Some("POST".to_owned()),
            path: Some("/list".to_owned()),
            headers: Vec::new(),
            query_id: None,
        };
        let (out_tx, mut out_rx) = mpsc::channel(4);
        let (_cancel_tx, cancel_rx) = watch::channel(false);
        executor
            .execute_files(
                head,
                TunnelFileBody::Buffered(Bytes::new()),
                None,
                out_tx,
                cancel_rx,
            )
            .await;
        match out_rx.recv().await {
            Some(StreamItem::Error { status, code, .. }) => {
                assert_eq!(status, 403);
                assert_eq!(code, "tunnel_guardrail_denied");
            }
            other => panic!("expected 403 tunnel_guardrail_denied, got {other:?}"),
        }
    }
}
