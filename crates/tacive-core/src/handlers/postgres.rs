//! Native pooled PostgreSQL handler using `tokio-postgres`, `deadpool-postgres`, and `postgres-openssl`.

use std::collections::{BTreeMap, HashMap};
use std::error::Error as StdError;
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use axum::body::{Body, to_bytes};
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use futures_util::TryStreamExt;
use futures_util::future::{BoxFuture, try_join};
use http::{Method, StatusCode};
use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};
use postgres_openssl::MakeTlsConnector;
use serde::{Deserialize, Serialize};
use tacive_sdk::{
    ControlCtx, Handler, HandlerError, HandlerManifest, PolicyInput, ReleaseOutcome, RequestCtx,
    SourceCapability,
};
use tokio::sync::OnceCell;
use tokio_postgres::Socket;
use tokio_postgres::tls::{MakeTlsConnect, TlsConnect};
use tokio_postgres::types::{Format, FromSql, IsNull, Json as PgJson, Kind, ToSql, Type};
use tokio_postgres::{NoTls, Row};
use uuid::Uuid;

use crate::handlers::db::{
    AWS_RDS_GLOBAL_CA_BUNDLE_PEM, ActiveCancelEntry, CancelRegistrationGuard, ColumnMeta, DbSecret,
    DbSslMode, MAX_DB_BODY_BYTES, QueryRequestBody, QueryResultPayload, RowFormat,
    STRUCTURE_MAX_BYTES, STRUCTURE_MAX_ROWS, add_governor_headers, add_pem_certs_to_store,
    caller_owner_key, format_error_chain, is_aws_rds_host, json_encoded_len, parse_cancel_request,
    parse_local_cancel_payload, register_cancel, scoped_cancel_key, structure_table_allowed,
    validate_pem_certs, validate_query_id,
};
use crate::handlers::http::acquire_options_from_headers;
use crate::handlers::sql_policy::{SqlDialectKind, analyze_sql, build_sql_policy_input};
use crate::net_guard::PinnedHost;
use crate::vault::Vault;

/// PostgreSQL TLS verification mode (alias of [`DbSslMode`]).
pub type PgSslMode = DbSslMode;

/// Source `settings` configuration for [`PostgresHandler`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PostgresSourceConfig {
    pub host: String,
    #[serde(default = "default_pg_port")]
    pub port: u16,
    pub database: String,
    #[serde(default, alias = "user")]
    pub username: Option<String>,
    #[serde(default)]
    pub ssl_mode: PgSslMode,
    #[serde(default)]
    pub ca_cert_pem: Option<String>,
    #[serde(default)]
    pub read_only: bool,
    #[serde(default = "default_pg_schema")]
    pub default_schema: String,
    #[serde(default = "default_statement_timeout_ms")]
    pub statement_timeout_ms: u64,
    #[serde(default = "default_connect_timeout_ms")]
    pub connect_timeout_ms: u64,
    #[serde(default = "default_max_rows")]
    pub max_rows: usize,
    #[serde(default = "default_max_response_bytes")]
    pub max_response_bytes: usize,
    #[serde(default)]
    pub application_name: Option<String>,
}

fn default_pg_port() -> u16 {
    5432
}

fn default_pg_schema() -> String {
    "public".to_owned()
}

fn default_statement_timeout_ms() -> u64 {
    30_000
}

fn default_connect_timeout_ms() -> u64 {
    10_000
}

fn default_max_rows() -> usize {
    1_000
}

fn default_max_response_bytes() -> usize {
    4 * 1024 * 1024
}

impl PostgresSourceConfig {
    /// Validate connection, timeout, row/byte limits, and optional CA certificate PEM.
    pub fn validate(&self) -> Result<(), String> {
        self.validate_with_policy(false)
    }

    /// Validate connection, timeout, row/byte limits, CA certificate PEM, and private-network policy.
    pub fn validate_with_policy(&self, block_private: bool) -> Result<(), String> {
        if self.host.trim().is_empty() {
            return Err("postgres.host cannot be empty".to_owned());
        }
        crate::net_guard::validate_host_str(&self.host, block_private)
            .map_err(|e| format!("invalid postgres.host: {e}"))?;
        if self.database.trim().is_empty() {
            return Err("postgres.database cannot be empty".to_owned());
        }
        if self.port == 0 {
            return Err("postgres.port must be between 1 and 65535".to_owned());
        }
        if !(100..=300_000).contains(&self.statement_timeout_ms) {
            return Err("postgres.statement_timeout_ms must be between 100 and 300000".to_owned());
        }
        if !(500..=60_000).contains(&self.connect_timeout_ms) {
            return Err("postgres.connect_timeout_ms must be between 500 and 60000".to_owned());
        }
        if !(1..=10_000).contains(&self.max_rows) {
            return Err("postgres.max_rows must be between 1 and 10000".to_owned());
        }
        if !(1_024..=16 * 1024 * 1024).contains(&self.max_response_bytes) {
            return Err("postgres.max_response_bytes must be between 1024 and 16777216".to_owned());
        }
        let has_ca_pem = self
            .ca_cert_pem
            .as_deref()
            .is_some_and(|p| !p.trim().is_empty());
        if let Some(pem) = &self.ca_cert_pem {
            validate_pem_certs(pem, "postgres.ca_cert_pem")?;
        }
        if has_ca_pem
            && matches!(
                self.ssl_mode,
                PgSslMode::Disable | PgSslMode::Prefer | PgSslMode::Require
            )
        {
            return Err(
                "postgres.ca_cert_pem requires ssl_mode `verify-ca` or `verify-full`".to_owned(),
            );
        }
        if self.ssl_mode == PgSslMode::VerifyCa && !has_ca_pem {
            return Err(
                "postgres ssl_mode `verify-ca` requires `ca_cert_pem` (use `verify-full` for system CA roots)"
                    .to_owned(),
            );
        }
        Ok(())
    }
}

enum PgPoolKind {
    Tls(deadpool_postgres::Pool),
    NoTls(deadpool_postgres::Pool),
}

impl PgPoolKind {
    async fn get(&self) -> Result<deadpool_postgres::Object, deadpool_postgres::PoolError> {
        match self {
            Self::Tls(pool) | Self::NoTls(pool) => pool.get().await,
        }
    }
}

fn build_pinned_pg_config(
    base: &tokio_postgres::Config,
    host: &str,
    ips: &[IpAddr],
) -> tokio_postgres::Config {
    let mut cfg = base.clone();
    for ip in ips {
        cfg.host(host);
        cfg.hostaddr(*ip);
    }
    cfg
}

struct PinnedPgConnect<T> {
    pinned: Arc<PinnedHost>,
    tls: T,
}

impl<T> deadpool_postgres::Connect for PinnedPgConnect<T>
where
    T: MakeTlsConnect<Socket> + Clone + Sync + Send + 'static,
    T::Stream: Sync + Send,
    T::TlsConnect: Sync + Send,
    <T::TlsConnect as TlsConnect<Socket>>::Future: Send,
{
    fn connect(
        &self,
        pg_config: &tokio_postgres::Config,
    ) -> BoxFuture<
        '_,
        Result<(tokio_postgres::Client, tokio::task::JoinHandle<()>), tokio_postgres::Error>,
    > {
        let pinned = Arc::clone(&self.pinned);
        let tls = self.tls.clone();
        let base_cfg = pg_config.clone();
        Box::pin(async move {
            // Re-resolve and validate on every new TCP connection to block DNS rebinding
            // between pool init and reconnects while still picking up failover IPs.
            let Ok(ips) = pinned.resolve().await else {
                match tokio_postgres::Config::new().connect(NoTls).await {
                    Ok(_) => unreachable!("empty tokio_postgres config fails without network I/O"),
                    Err(err) => return Err(err),
                }
            };
            let cfg = build_pinned_pg_config(&base_cfg, pinned.host(), &ips);
            let (client, connection) = cfg.connect(tls).await?;
            let conn_task = tokio::spawn(async move {
                let _ = connection.await;
            });
            Ok((client, conn_task))
        })
    }
}

fn build_pinned_pg_pool<T>(
    pg_config: tokio_postgres::Config,
    pinned: Arc<PinnedHost>,
    tls: T,
    manager_cfg: deadpool_postgres::ManagerConfig,
    pool_cfg: deadpool_postgres::PoolConfig,
) -> Result<deadpool_postgres::Pool, HandlerError>
where
    T: MakeTlsConnect<Socket> + Clone + Sync + Send + 'static,
    T::Stream: Sync + Send,
    T::TlsConnect: Sync + Send,
    <T::TlsConnect as TlsConnect<Socket>>::Future: Send,
{
    let manager = deadpool_postgres::Manager::from_connect(
        pg_config,
        PinnedPgConnect { pinned, tls },
        manager_cfg,
    );
    deadpool_postgres::Pool::builder(manager)
        .config(pool_cfg)
        .runtime(deadpool_postgres::Runtime::Tokio1)
        .build()
        .map_err(|e| {
            HandlerError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "pg_pool_init_failed",
                e.to_string(),
            )
        })
}

/// Built-in Postgres handler supporting `/query`, `/`, `/structure`, `/cancel`, and `preflight`.
pub struct PostgresHandler {
    source_id: String,
    config: PostgresSourceConfig,
    vault: Arc<Vault>,
    max_pool_size: usize,
    pinned: Option<Arc<PinnedHost>>,
    pool: OnceCell<PgPoolKind>,
    cancels: Arc<Mutex<HashMap<String, ActiveCancelEntry<tokio_postgres::CancelToken>>>>,
}

impl PostgresHandler {
    pub fn new(
        source_id: String,
        config: PostgresSourceConfig,
        vault: Arc<Vault>,
        max_concurrent: u32,
    ) -> Result<Self, String> {
        Self::new_with_policy(source_id, config, vault, max_concurrent, false)
    }

    pub fn new_with_policy(
        source_id: String,
        config: PostgresSourceConfig,
        vault: Arc<Vault>,
        max_concurrent: u32,
        block_private: bool,
    ) -> Result<Self, String> {
        config.validate_with_policy(block_private)?;
        let pinned = block_private.then(|| Arc::new(PinnedHost::new(&config.host, config.port)));
        Ok(Self {
            source_id,
            config,
            vault,
            max_pool_size: max_concurrent.max(1) as usize,
            pinned,
            pool: OnceCell::new(),
            cancels: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    /// Enforce [`TunnelGuardrails`](crate::tunnel::TunnelGuardrails) on every physical
    /// PostgreSQL TCP connection (blocks DNS rebinding post-init).
    pub fn with_guardrails(mut self, guardrails: Arc<crate::tunnel::TunnelGuardrails>) -> Self {
        self.pinned = Some(Arc::new(PinnedHost::with_guardrails(
            &self.config.host,
            self.config.port,
            guardrails,
        )));
        self
    }

    fn map_pool_error(&self, err: deadpool_postgres::PoolError) -> HandlerError {
        if let deadpool_postgres::PoolError::Backend(_) = &err
            && let Some(reason) = self.pinned.as_ref().and_then(|p| p.blocked_reason())
        {
            return HandlerError::new(StatusCode::FORBIDDEN, "blocked_upstream", reason);
        }
        map_pool_error(err)
    }

    async fn get_or_init_pool(&self) -> Result<&PgPoolKind, HandlerError> {
        self.pool
            .get_or_try_init(|| async {
                if let Some(pinned) = &self.pinned {
                    pinned.resolve().await.map_err(|msg| {
                        HandlerError::new(StatusCode::FORBIDDEN, "blocked_upstream", msg)
                    })?;
                }

                let raw_secret = self.vault.get_secret(&self.source_id).await?;
                let parsed_secret: Option<DbSecret> = raw_secret
                    .map(serde_json::from_value)
                    .transpose()
                    .map_err(|err| {
                        HandlerError::new(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "invalid_credential",
                            format!("failed to decode postgres credential: {err}"),
                        )
                    })?;

                let username = parsed_secret
                    .as_ref()
                    .and_then(|s| s.username.as_deref().or(s.user.as_deref()))
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .or_else(|| {
                        self.config
                            .username
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned)
                    });

                let password = parsed_secret
                    .as_ref()
                    .and_then(|s| s.password.as_deref().or(s.token.as_deref()))
                    .map(str::to_owned);

                let app_name = self
                    .config
                    .application_name
                    .clone()
                    .unwrap_or_else(|| "tacive".to_owned());
                let connect_timeout = Duration::from_millis(self.config.connect_timeout_ms);
                let manager_cfg = deadpool_postgres::ManagerConfig {
                    recycling_method: deadpool_postgres::RecyclingMethod::Clean,
                };
                let pool_cfg = deadpool_postgres::PoolConfig {
                    max_size: self.max_pool_size,
                    timeouts: deadpool_postgres::Timeouts {
                        wait: Some(connect_timeout),
                        create: Some(connect_timeout),
                        recycle: Some(Duration::from_secs(5)),
                    },
                    ..Default::default()
                };

                if let Some(pinned) = &self.pinned {
                    // Build base tokio_postgres::Config with no `host` so PinnedPgConnect
                    // injects paired `(host, hostaddr)` per connection.
                    let mut pg_cfg = tokio_postgres::Config::new();
                    pg_cfg.port(self.config.port);
                    pg_cfg.dbname(self.config.database.trim());
                    if let Some(u) = username.as_deref().filter(|s| !s.is_empty()) {
                        pg_cfg.user(u);
                    }
                    if let Some(p) = password.as_deref() {
                        pg_cfg.password(p);
                    }
                    pg_cfg.application_name(&app_name);
                    pg_cfg.connect_timeout(connect_timeout);
                    pg_cfg.ssl_mode(match self.config.ssl_mode {
                        PgSslMode::Disable => tokio_postgres::config::SslMode::Disable,
                        PgSslMode::Prefer => tokio_postgres::config::SslMode::Prefer,
                        PgSslMode::Require | PgSslMode::VerifyCa | PgSslMode::VerifyFull => {
                            tokio_postgres::config::SslMode::Require
                        }
                    });

                    if self.config.ssl_mode == PgSslMode::Disable {
                        let pool = build_pinned_pg_pool(
                            pg_cfg,
                            Arc::clone(pinned),
                            NoTls,
                            manager_cfg,
                            pool_cfg,
                        )?;
                        Ok(PgPoolKind::NoTls(pool))
                    } else {
                        let connector = build_openssl_connector(
                            self.config.ssl_mode,
                            self.config.ca_cert_pem.as_deref(),
                            &self.config.host,
                        )
                        .map_err(|e| {
                            HandlerError::new(
                                StatusCode::INTERNAL_SERVER_ERROR,
                                "pg_tls_config_error",
                                e,
                            )
                        })?;
                        let pool = build_pinned_pg_pool(
                            pg_cfg,
                            Arc::clone(pinned),
                            connector,
                            manager_cfg,
                            pool_cfg,
                        )?;
                        Ok(PgPoolKind::Tls(pool))
                    }
                } else {
                    let mut cfg = deadpool_postgres::Config::new();
                    cfg.host = Some(self.config.host.trim().to_owned());
                    cfg.port = Some(self.config.port);
                    cfg.dbname = Some(self.config.database.trim().to_owned());
                    cfg.user = username;
                    cfg.password = password;
                    cfg.application_name = Some(app_name);
                    cfg.connect_timeout = Some(connect_timeout);
                    cfg.ssl_mode = Some(match self.config.ssl_mode {
                        PgSslMode::Disable => deadpool_postgres::SslMode::Disable,
                        PgSslMode::Prefer => deadpool_postgres::SslMode::Prefer,
                        PgSslMode::Require | PgSslMode::VerifyCa | PgSslMode::VerifyFull => {
                            deadpool_postgres::SslMode::Require
                        }
                    });
                    cfg.manager = Some(manager_cfg);
                    cfg.pool = Some(pool_cfg);

                    if self.config.ssl_mode == PgSslMode::Disable {
                        let pool = cfg
                            .create_pool(Some(deadpool_postgres::Runtime::Tokio1), NoTls)
                            .map_err(|e| {
                                HandlerError::new(
                                    StatusCode::INTERNAL_SERVER_ERROR,
                                    "pg_pool_init_failed",
                                    e.to_string(),
                                )
                            })?;
                        Ok(PgPoolKind::NoTls(pool))
                    } else {
                        let connector = build_openssl_connector(
                            self.config.ssl_mode,
                            self.config.ca_cert_pem.as_deref(),
                            &self.config.host,
                        )
                        .map_err(|e| {
                            HandlerError::new(
                                StatusCode::INTERNAL_SERVER_ERROR,
                                "pg_tls_config_error",
                                e,
                            )
                        })?;
                        let pool = cfg
                            .create_pool(Some(deadpool_postgres::Runtime::Tokio1), connector)
                            .map_err(|e| {
                                HandlerError::new(
                                    StatusCode::INTERNAL_SERVER_ERROR,
                                    "pg_pool_init_failed",
                                    e.to_string(),
                                )
                            })?;
                        Ok(PgPoolKind::Tls(pool))
                    }
                }
            })
            .await
    }

    async fn handle_query(
        &self,
        ctx: RequestCtx,
        req: http::Request<Body>,
    ) -> Result<Response, HandlerError> {
        let (parts, body) = req.into_parts();
        let bytes = to_bytes(body, MAX_DB_BODY_BYTES).await.map_err(|_| {
            HandlerError::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                "payload_too_large",
                format!("query payload exceeds {MAX_DB_BODY_BYTES} byte limit"),
            )
        })?;
        let parsed: QueryRequestBody = serde_json::from_slice(&bytes).map_err(|e| {
            HandlerError::new(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                format!("invalid query JSON: {e}"),
            )
        })?;
        let (items, is_batch) = parsed.to_items()?;

        let enforce_read_only = self.config.read_only || ctx.caller.read_only;
        let mut analyzed = Vec::with_capacity(items.len());
        for item in &items {
            let analysis = analyze_sql(
                SqlDialectKind::Postgres,
                &item.sql,
                &self.config.default_schema,
            )?;
            if enforce_read_only && !analysis.is_read_only {
                return Err(HandlerError::new(
                    StatusCode::FORBIDDEN,
                    "read_only_violation",
                    format!(
                        "read-only callers cannot execute `{}` statements",
                        analysis.operation
                    ),
                ));
            }
            let policy_input = build_sql_policy_input("postgres", &analysis);
            ctx.check_policy(&policy_input)?;
            analyzed.push(analysis);
        }

        let query_id = match parsed.query_id.as_deref() {
            Some(raw) => validate_query_id(raw)?.to_owned(),
            None => Uuid::new_v4().to_string(),
        };
        let all_queries_read_only = analyzed.iter().all(|a| a.is_read_only);
        let max_rows = parsed
            .max_rows
            .unwrap_or(self.config.max_rows)
            .clamp(1, self.config.max_rows);
        let row_format = parsed.row_format;

        if let Some(first) = analyzed.first() {
            ctx.log_attr("dbEngine", "postgres");
            ctx.log_attr("dbOperation", first.operation.clone());
            ctx.log_attr("dbReadOnly", enforce_read_only);
            ctx.log_attr("queryId", query_id.clone());
        }

        let opts = acquire_options_from_headers(&parts.headers);
        let mut guard = ctx.admit(opts).await?;
        let queued_ms = guard.queued_ms;
        let remaining_slots = guard.stats.remaining_slots;
        let deadline = guard.request_deadline;

        let pool = self.get_or_init_pool().await?;
        let mut client = tokio::time::timeout_at(deadline, pool.get())
            .await
            .map_err(|_| {
                HandlerError::new(
                    StatusCode::GATEWAY_TIMEOUT,
                    "request_timeout",
                    "timed out waiting for postgres connection",
                )
            })?
            .map_err(|e| self.map_pool_error(e))?;

        let cancel_token = client.cancel_token();
        let owner = caller_owner_key(&ctx.caller);
        let cancel_key = scoped_cancel_key(&owner, &query_id);
        let _cancel_guard: CancelRegistrationGuard<tokio_postgres::CancelToken> = register_cancel(
            Arc::clone(&self.cancels),
            cancel_key,
            ActiveCancelEntry {
                handle: cancel_token.clone(),
                owner,
            },
        )?;

        let stmt_timeout_ms = self.config.statement_timeout_ms;
        let max_bytes = self.config.max_response_bytes;
        let tx_read_only = enforce_read_only || all_queries_read_only;
        let exec_fut = async {
            let tx = client
                .build_transaction()
                .read_only(tx_read_only)
                .start()
                .await
                .map_err(map_pg_error)?;
            let timeout_sql = format!("SET LOCAL statement_timeout = '{stmt_timeout_ms}'");
            // Pipeline SET LOCAL before the first Parse in one round trip (try_join polls left-first).
            let (_, first_prepared) =
                try_join(tx.batch_execute(&timeout_sql), tx.prepare(&items[0].sql))
                    .await
                    .map_err(map_pg_error)?;
            let mut first_prepared = Some(first_prepared);

            let mut results = Vec::with_capacity(items.len());
            let mut batch_total_bytes = 0usize;
            for (idx, item) in items.iter().enumerate() {
                let prepared = if idx == 0 {
                    first_prepared.take().expect("first statement prepared")
                } else {
                    tx.prepare(&item.sql).await.map_err(map_pg_error)?
                };
                let param_types = prepared.params();
                if item.params.len() != param_types.len() {
                    return Err(HandlerError::new(
                        StatusCode::BAD_REQUEST,
                        "invalid_params",
                        format!(
                            "query expects {} parameters, got {}",
                            param_types.len(),
                            item.params.len()
                        ),
                    ));
                }
                let mut coerced = Vec::with_capacity(item.params.len());
                for (raw, ty) in item.params.iter().zip(param_types.iter()) {
                    coerced.push(coerce_json_param(raw, ty).map_err(|msg| {
                        HandlerError::new(StatusCode::BAD_REQUEST, "invalid_params", msg)
                    })?);
                }
                let refs: Vec<&(dyn ToSql + Sync)> =
                    coerced.iter().map(|p| p as &(dyn ToSql + Sync)).collect();
                let stream = tx.query_raw(&prepared, refs).await.map_err(map_pg_error)?;
                tokio::pin!(stream);

                let columns: Vec<ColumnMeta> = prepared
                    .columns()
                    .iter()
                    .map(|c| ColumnMeta {
                        name: c.name().to_owned(),
                        type_name: c.type_().name().to_owned(),
                    })
                    .collect();

                let mut rows = Vec::new();
                let mut truncated = false;

                while let Some(row) = stream.try_next().await.map_err(map_pg_error)? {
                    if rows.len() >= max_rows || batch_total_bytes >= max_bytes {
                        truncated = true;
                        break;
                    }
                    let encoded = encode_pg_row(&row, &columns, row_format);
                    let row_bytes = json_encoded_len(&encoded);
                    if batch_total_bytes.saturating_add(row_bytes) > max_bytes {
                        if rows.is_empty() && results.is_empty() {
                            return Err(HandlerError::new(
                                StatusCode::PAYLOAD_TOO_LARGE,
                                "response_too_large",
                                format!("postgres row exceeds max_response_bytes ({max_bytes})"),
                            ));
                        }
                        truncated = true;
                        break;
                    }
                    batch_total_bytes = batch_total_bytes.saturating_add(row_bytes);
                    rows.push(encoded);
                }

                results.push(QueryResultPayload {
                    columns,
                    row_count: rows.len(),
                    rows,
                    truncated,
                });
            }

            tx.commit().await.map_err(map_pg_error)?;
            Ok::<_, HandlerError>(results)
        };

        let results = match tokio::time::timeout_at(deadline, exec_fut).await {
            Ok(Ok(res)) => res,
            Ok(Err(err)) => {
                guard.set_outcome(ReleaseOutcome {
                    status: Some(err.status.as_u16()),
                    throttled: 0,
                    rate_hint: None,
                });
                return Err(err);
            }
            Err(_) => {
                let ssl_mode = self.config.ssl_mode;
                let ca_pem = self.config.ca_cert_pem.clone();
                let host = self.config.host.clone();
                tokio::spawn(async move {
                    let _ =
                        send_cancel_token(&cancel_token, ssl_mode, ca_pem.as_deref(), &host).await;
                });
                guard.set_outcome(ReleaseOutcome {
                    status: Some(504),
                    throttled: 0,
                    rate_hint: None,
                });
                return Err(HandlerError::new(
                    StatusCode::GATEWAY_TIMEOUT,
                    "request_timeout",
                    "postgres query timed out and cancellation was requested",
                ));
            }
        };

        let total_rows: usize = results.iter().map(|r| r.row_count).sum();
        let any_truncated = results.iter().any(|r| r.truncated);
        ctx.log_attr("dbRowCount", total_rows);
        ctx.log_attr("dbTruncated", any_truncated);
        guard.finish(ReleaseOutcome {
            status: Some(200),
            throttled: 0,
            rate_hint: None,
        });

        let payload = if is_batch {
            serde_json::json!({
                "queryId": query_id,
                "results": results,
            })
        } else {
            let single = results.into_iter().next().unwrap();
            serde_json::json!({
                "queryId": query_id,
                "columns": single.columns,
                "rows": single.rows,
                "rowCount": single.row_count,
                "truncated": single.truncated,
            })
        };

        let mut resp = axum::Json(payload).into_response();
        add_governor_headers(resp.headers_mut(), queued_ms, remaining_slots);
        Ok(resp)
    }

    async fn handle_structure(
        &self,
        ctx: RequestCtx,
        req: http::Request<Body>,
    ) -> Result<Response, HandlerError> {
        let (parts, _) = req.into_parts();
        let mut schema_filter: Option<String> = None;
        let mut table_filter: Option<String> = None;
        if let Some(q) = parts.uri.query() {
            for (k, v) in url::form_urlencoded::parse(q.as_bytes()) {
                match k.as_ref() {
                    "schema" if !v.trim().is_empty() => schema_filter = Some(v.into_owned()),
                    "table" if !v.trim().is_empty() => table_filter = Some(v.into_owned()),
                    _ => {}
                }
            }
        }

        let target_resource = match (&schema_filter, &table_filter) {
            (Some(s), Some(t)) => format!("{}.{}", s.to_ascii_lowercase(), t.to_ascii_lowercase()),
            (Some(s), None) => format!("{}.*", s.to_ascii_lowercase()),
            (None, Some(t)) => format!(
                "{}.{}",
                self.config.default_schema.to_ascii_lowercase(),
                t.to_ascii_lowercase()
            ),
            (None, None) => "*".to_owned(),
        };
        let mut attrs = BTreeMap::new();
        attrs.insert("sql.dialect".to_owned(), serde_json::json!("postgres"));
        attrs.insert("sql.operation".to_owned(), serde_json::json!("structure"));
        ctx.check_policy(&PolicyInput {
            action: "sql:structure".to_owned(),
            resources: vec![target_resource],
            attrs,
        })?;
        ctx.log_attr("dbEngine", "postgres");
        ctx.log_attr("dbOperation", "structure");

        let opts = acquire_options_from_headers(&parts.headers);
        let guard = ctx.admit(opts).await?;
        let queued_ms = guard.queued_ms;
        let remaining_slots = guard.stats.remaining_slots;
        let deadline = guard.request_deadline;

        let pool = self.get_or_init_pool().await?;
        let mut client = tokio::time::timeout_at(deadline, pool.get())
            .await
            .map_err(|_| {
                HandlerError::new(
                    StatusCode::GATEWAY_TIMEOUT,
                    "request_timeout",
                    "timed out waiting for postgres connection",
                )
            })?
            .map_err(|e| self.map_pool_error(e))?;

        let stmt_timeout_ms = self.config.statement_timeout_ms;
        let default_schema = self.config.default_schema.clone();
        let catalog = tokio::time::timeout_at(deadline, async {
            let tx = client
                .build_transaction()
                .read_only(true)
                .start()
                .await
                .map_err(map_pg_error)?;
            let timeout_sql = format!("SET LOCAL statement_timeout = '{stmt_timeout_ms}'");
            let tables_sql = "SELECT table_schema, table_name, table_type \
                              FROM information_schema.tables \
                              WHERE table_schema NOT IN ('pg_catalog', 'information_schema') \
                                AND ($1::text IS NULL OR table_schema = $1) \
                                AND ($2::text IS NULL OR table_name = $2) \
                              ORDER BY table_schema, table_name \
                              LIMIT $3";
            let limit_i64 = (STRUCTURE_MAX_ROWS + 1) as i64;
            let (_, t_rows) = try_join(
                tx.batch_execute(&timeout_sql),
                tx.query(tables_sql, &[&schema_filter, &table_filter, &limit_i64]),
            )
            .await
            .map_err(map_pg_error)?;

            let mut truncated = t_rows.len() > STRUCTURE_MAX_ROWS;
            let mut tables = Vec::new();
            let mut schemas = std::collections::BTreeSet::new();
            let mut approx_bytes = 0usize;

            for row in t_rows.into_iter().take(STRUCTURE_MAX_ROWS) {
                let schema: String = row.get(0);
                let name: String = row.get(1);
                let table_type: String = row.get(2);
                if !structure_table_allowed(&ctx, "postgres", &schema, &name) {
                    continue;
                }
                approx_bytes += schema.len() + name.len() + table_type.len() + 32;
                if approx_bytes > STRUCTURE_MAX_BYTES {
                    truncated = true;
                    break;
                }
                schemas.insert(schema.clone());
                tables.push(serde_json::json!({
                    "schema": schema,
                    "name": name,
                    "type": table_type,
                }));
            }

            let columns = if let Some(ref table_name) = table_filter {
                let schema_for_cols = schema_filter.as_deref().unwrap_or(&default_schema);
                if !structure_table_allowed(&ctx, "postgres", schema_for_cols, table_name) {
                    return Err(HandlerError::new(
                        StatusCode::FORBIDDEN,
                        "policy_denied",
                        format!(
                            "policy denied structure introspection on `{schema_for_cols}.{table_name}`"
                        ),
                    ));
                }
                let col_sql = "SELECT column_name, data_type, udt_name, is_nullable, column_default \
                               FROM information_schema.columns \
                               WHERE table_schema = $1 AND table_name = $2 \
                               ORDER BY ordinal_position \
                               LIMIT $3";
                let c_rows = tx
                    .query(col_sql, &[&schema_for_cols, &table_name, &limit_i64])
                    .await
                    .map_err(map_pg_error)?;
                let cols: Vec<serde_json::Value> = c_rows
                    .into_iter()
                    .take(STRUCTURE_MAX_ROWS)
                    .map(|r| {
                        serde_json::json!({
                            "name": r.get::<_, String>(0),
                            "dataType": r.get::<_, String>(1),
                            "udtName": r.get::<_, String>(2),
                            "nullable": r.get::<_, String>(3) == "YES",
                            "default": r.get::<_, Option<String>>(4),
                        })
                    })
                    .collect();
                Some(cols)
            } else {
                None
            };

            tx.commit().await.map_err(map_pg_error)?;
            Ok::<_, HandlerError>(serde_json::json!({
                "engine": "postgres",
                "schemas": schemas.into_iter().collect::<Vec<_>>(),
                "tables": tables,
                "columns": columns,
                "truncated": truncated,
            }))
        })
        .await
        .map_err(|_| {
            HandlerError::new(
                StatusCode::GATEWAY_TIMEOUT,
                "request_timeout",
                "postgres structure introspection timed out",
            )
        })??;

        guard.finish(ReleaseOutcome {
            status: Some(200),
            throttled: 0,
            rate_hint: None,
        });

        let mut resp = axum::Json(catalog).into_response();
        add_governor_headers(resp.headers_mut(), queued_ms, remaining_slots);
        Ok(resp)
    }

    async fn cancel_local_query(
        &self,
        caller_owner: &str,
        qid: &str,
    ) -> Result<bool, HandlerError> {
        let cancel_key = scoped_cancel_key(caller_owner, qid);
        let token = {
            let map = self.cancels.lock().unwrap_or_else(|e| e.into_inner());
            let Some(active) = map.get(&cancel_key) else {
                return Ok(false);
            };
            if active.owner != caller_owner {
                return Err(HandlerError::new(
                    StatusCode::FORBIDDEN,
                    "forbidden",
                    "cannot cancel another caller's query",
                ));
            }
            active.handle.clone()
        };

        send_cancel_token(
            &token,
            self.config.ssl_mode,
            self.config.ca_cert_pem.as_deref(),
            &self.config.host,
        )
        .await
        .map_err(|msg| HandlerError::new(StatusCode::BAD_GATEWAY, "pg_cancel_failed", msg))?;

        Ok(true)
    }

    async fn handle_cancel(
        &self,
        ctx: RequestCtx,
        req: http::Request<Body>,
    ) -> Result<Response, HandlerError> {
        let (caller_owner, qid) = parse_cancel_request(&ctx.caller, req).await?;
        let cancelled = if self.cancel_local_query(&caller_owner, &qid).await? {
            true
        } else {
            ctx.forward_cancel(&caller_owner, &qid).await?
        };
        if !cancelled {
            return Err(HandlerError::new(
                StatusCode::NOT_FOUND,
                "query_not_found",
                format!("no active query `{qid}`"),
            ));
        }

        Ok(axum::Json(serde_json::json!({
            "queryId": qid,
            "cancelled": true,
        }))
        .into_response())
    }
}

#[async_trait]
impl Handler for PostgresHandler {
    fn manifest(&self) -> HandlerManifest {
        HandlerManifest {
            kind: "postgres",
            request_kind: "query",
            enforces_method_scopes: false,
            capabilities: vec![SourceCapability::SqlQuery, SourceCapability::CsvExport],
            config_schema: serde_json::json!({
                "type": "object",
                "required": ["host", "database"],
                "properties": {
                    "host": { "type": "string" },
                    "port": { "type": "integer", "minimum": 1, "maximum": 65535 },
                    "database": { "type": "string" },
                    "username": { "type": "string" },
                    "ssl_mode": { "type": "string", "enum": ["disable", "prefer", "require", "verify-ca", "verify-full"] },
                    "read_only": { "type": "boolean" },
                    "default_schema": { "type": "string" },
                    "statement_timeout_ms": { "type": "integer", "minimum": 100, "maximum": 300000 }
                }
            }),
        }
    }

    fn capabilities_for_config(&self, config: &serde_json::Value) -> Vec<SourceCapability> {
        let mut caps = vec![SourceCapability::SqlQuery, SourceCapability::CsvExport];
        if config.get("read_only").and_then(|v| v.as_bool()) == Some(false) {
            caps.push(SourceCapability::SqlWrite);
        }
        caps
    }

    async fn handle(
        &self,
        ctx: RequestCtx,
        req: http::Request<Body>,
    ) -> Result<Response, HandlerError> {
        let method = req.method().clone();
        let path = req.uri().path().trim_end_matches('/');
        let normalized = if path.is_empty() { "/" } else { path };

        match (method, normalized) {
            (Method::POST, "/" | "/query") => self.handle_query(ctx, req).await,
            (Method::GET, "/structure") => self.handle_structure(ctx, req).await,
            (Method::POST, "/cancel") => self.handle_cancel(ctx, req).await,
            (Method::GET | Method::POST, _) => Err(HandlerError::unsupported(format!(
                "unknown postgres route `{normalized}`"
            ))),
            _ => Err(HandlerError::new(
                StatusCode::METHOD_NOT_ALLOWED,
                "method_not_allowed",
                "unsupported HTTP method for postgres route",
            )),
        }
    }

    async fn control_action(
        &self,
        _ctx: ControlCtx,
        action: &str,
        payload: serde_json::Value,
    ) -> Result<serde_json::Value, HandlerError> {
        if action == "cancel_local_query" {
            let (caller_owner, qid) = parse_local_cancel_payload(payload)?;
            let cancelled = self.cancel_local_query(&caller_owner, &qid).await?;
            return Ok(serde_json::json!({ "cancelled": cancelled }));
        }
        if action != "preflight" {
            return Err(HandlerError::unsupported(format!(
                "unknown postgres control action `{action}`"
            )));
        }

        let started = Instant::now();
        let timeout = Duration::from_millis(self.config.connect_timeout_ms);
        let pool = self.get_or_init_pool().await?;

        let probe = tokio::time::timeout(timeout, async {
            let client = pool.get().await.map_err(|e| self.map_pool_error(e))?;
            let row = client
                .query_one("SELECT version(), current_database(), current_user", &[])
                .await
                .map_err(map_pg_error)?;
            Ok::<_, HandlerError>((
                row.get::<_, String>(0),
                row.get::<_, String>(1),
                row.get::<_, String>(2),
            ))
        })
        .await;

        let latency_ms = started.elapsed().as_millis() as u64;
        match probe {
            Ok(Ok((server_version, database, user))) => Ok(serde_json::json!({
                "ok": true,
                "engine": "postgres",
                "latencyMs": latency_ms,
                "serverVersion": server_version,
                "database": database,
                "user": user,
            })),
            Ok(Err(err)) => Ok(serde_json::json!({
                "ok": false,
                "engine": "postgres",
                "latencyMs": latency_ms,
                "errorCode": err.code,
                "message": err.message,
            })),
            Err(_) => Ok(serde_json::json!({
                "ok": false,
                "engine": "postgres",
                "latencyMs": latency_ms,
                "errorCode": "connect_timeout",
                "message": "postgres preflight connection timed out",
            })),
        }
    }
}

#[derive(Debug)]
enum PgParam {
    Null,
    Bool(bool),
    I16(i16),
    I32(i32),
    I64(i64),
    F32(f32),
    F64(f64),
    Text(String),
    Uuid(Uuid),
    Json(serde_json::Value),
}

impl ToSql for PgParam {
    fn to_sql(
        &self,
        ty: &Type,
        out: &mut bytes::BytesMut,
    ) -> Result<IsNull, Box<dyn StdError + Sync + Send>> {
        match self {
            PgParam::Null => Ok(IsNull::Yes),
            PgParam::Bool(v) => v.to_sql(ty, out),
            PgParam::I16(v) => v.to_sql(ty, out),
            PgParam::I32(v) => v.to_sql(ty, out),
            PgParam::I64(v) => v.to_sql(ty, out),
            PgParam::F32(v) => v.to_sql(ty, out),
            PgParam::F64(v) => v.to_sql(ty, out),
            PgParam::Text(v) => {
                out.extend_from_slice(v.as_bytes());
                Ok(IsNull::No)
            }
            PgParam::Uuid(v) => v.to_sql(ty, out),
            PgParam::Json(v) => PgJson(v).to_sql(ty, out),
        }
    }

    fn accepts(_ty: &Type) -> bool {
        true
    }

    fn encode_format(&self, _ty: &Type) -> Format {
        match self {
            PgParam::Text(_) => Format::Text,
            _ => Format::Binary,
        }
    }

    tokio_postgres::types::to_sql_checked!();
}

fn coerce_json_param(val: &serde_json::Value, ty: &Type) -> Result<PgParam, String> {
    if val.is_null() {
        return Ok(PgParam::Null);
    }
    match *ty {
        Type::BOOL => val
            .as_bool()
            .map(PgParam::Bool)
            .ok_or_else(|| "expected boolean parameter".to_owned()),
        Type::INT2 => {
            let n = val
                .as_i64()
                .ok_or_else(|| "expected integer parameter for int2".to_owned())?;
            i16::try_from(n)
                .map(PgParam::I16)
                .map_err(|_| "integer out of range for int2".to_owned())
        }
        Type::INT4 => {
            let n = val
                .as_i64()
                .ok_or_else(|| "expected integer parameter for int4".to_owned())?;
            i32::try_from(n)
                .map(PgParam::I32)
                .map_err(|_| "integer out of range for int4".to_owned())
        }
        Type::INT8 => val
            .as_i64()
            .map(PgParam::I64)
            .ok_or_else(|| "expected integer parameter for int8".to_owned()),
        Type::FLOAT4 => {
            let f = val
                .as_f64()
                .ok_or_else(|| "expected float parameter for float4".to_owned())?;
            Ok(PgParam::F32(f as f32))
        }
        Type::FLOAT8 => val
            .as_f64()
            .map(PgParam::F64)
            .ok_or_else(|| "expected float parameter for float8".to_owned()),
        Type::UUID => {
            let s = val
                .as_str()
                .ok_or_else(|| "expected UUID string parameter".to_owned())?;
            Uuid::parse_str(s.trim())
                .map(PgParam::Uuid)
                .map_err(|_| "invalid UUID parameter".to_owned())
        }
        Type::JSON | Type::JSONB => Ok(PgParam::Json(val.clone())),
        _ => match val {
            serde_json::Value::String(s) => Ok(PgParam::Text(s.clone())),
            serde_json::Value::Bool(b) => Ok(PgParam::Text(b.to_string())),
            serde_json::Value::Number(n) => Ok(PgParam::Text(n.to_string())),
            other => Ok(PgParam::Text(other.to_string())),
        },
    }
}

fn encode_pg_row(row: &Row, columns: &[ColumnMeta], format: RowFormat) -> serde_json::Value {
    match format {
        RowFormat::Objects => {
            let mut obj = serde_json::Map::with_capacity(columns.len());
            for (idx, col) in columns.iter().enumerate() {
                obj.insert(col.name.clone(), decode_pg_value(row, idx));
            }
            serde_json::Value::Object(obj)
        }
        RowFormat::Arrays => {
            let arr = (0..columns.len())
                .map(|idx| decode_pg_value(row, idx))
                .collect();
            serde_json::Value::Array(arr)
        }
    }
}

struct PgJsonValue(serde_json::Value);

impl<'a> FromSql<'a> for PgJsonValue {
    fn from_sql(ty: &Type, raw: &'a [u8]) -> Result<Self, Box<dyn StdError + Sync + Send>> {
        Ok(Self(decode_pg_raw(ty, raw)))
    }

    fn from_sql_null(_ty: &Type) -> Result<Self, Box<dyn StdError + Sync + Send>> {
        Ok(Self(serde_json::Value::Null))
    }

    fn accepts(_ty: &Type) -> bool {
        true
    }
}

fn decode_pg_value(row: &Row, idx: usize) -> serde_json::Value {
    row.try_get::<_, PgJsonValue>(idx)
        .map(|v| v.0)
        .unwrap_or(serde_json::Value::Null)
}

fn fallback_pg_bytes(raw: &[u8]) -> serde_json::Value {
    match std::str::from_utf8(raw) {
        Ok(s) => serde_json::Value::String(s.to_owned()),
        Err(_) => serde_json::Value::String(BASE64_STD.encode(raw)),
    }
}

fn decode_pg_raw(ty: &Type, raw: &[u8]) -> serde_json::Value {
    match *ty {
        Type::BOOL => bool::from_sql(ty, raw)
            .map(serde_json::Value::Bool)
            .unwrap_or_else(|_| fallback_pg_bytes(raw)),
        Type::INT2 => i16::from_sql(ty, raw)
            .map(|v| serde_json::json!(v))
            .unwrap_or_else(|_| fallback_pg_bytes(raw)),
        Type::INT4 => i32::from_sql(ty, raw)
            .map(|v| serde_json::json!(v))
            .unwrap_or_else(|_| fallback_pg_bytes(raw)),
        Type::INT8 => i64::from_sql(ty, raw)
            .map(|v| serde_json::json!(v))
            .unwrap_or_else(|_| fallback_pg_bytes(raw)),
        Type::OID
        | Type::XID
        | Type::CID
        | Type::REGPROC
        | Type::REGTYPE
        | Type::REGPROCEDURE
        | Type::REGOPER
        | Type::REGOPERATOR
        | Type::REGCLASS
        | Type::REGCONFIG
        | Type::REGDICTIONARY
        | Type::REGNAMESPACE
        | Type::REGROLE
        | Type::REGCOLLATION => read_be_u32(raw)
            .map(|v| serde_json::json!(v))
            .unwrap_or_else(|| fallback_pg_bytes(raw)),
        Type::FLOAT4 => f32::from_sql(ty, raw)
            .map(encode_f32_json)
            .unwrap_or_else(|_| fallback_pg_bytes(raw)),
        Type::FLOAT8 => f64::from_sql(ty, raw)
            .map(encode_f64_json)
            .unwrap_or_else(|_| fallback_pg_bytes(raw)),
        Type::UUID => Uuid::from_sql(ty, raw)
            .map(|u| serde_json::Value::String(u.to_string()))
            .unwrap_or_else(|_| fallback_pg_bytes(raw)),
        Type::JSON | Type::JSONB => {
            serde_json::Value::from_sql(ty, raw).unwrap_or_else(|_| fallback_pg_bytes(raw))
        }
        Type::BYTEA => serde_json::Value::String(BASE64_STD.encode(raw)),
        Type::CHAR => {
            if raw.len() == 1 {
                if raw[0] == 0 {
                    serde_json::Value::String(String::new())
                } else {
                    serde_json::Value::String(String::from(raw[0] as char))
                }
            } else {
                fallback_pg_bytes(raw)
            }
        }
        Type::TIMESTAMPTZ => decode_pg_timestamp_str(raw, true)
            .map(serde_json::Value::String)
            .unwrap_or_else(|| fallback_pg_bytes(raw)),
        Type::TIMESTAMP => decode_pg_timestamp_str(raw, false)
            .map(serde_json::Value::String)
            .unwrap_or_else(|| fallback_pg_bytes(raw)),
        Type::DATE => decode_pg_date_str(raw)
            .map(serde_json::Value::String)
            .unwrap_or_else(|| fallback_pg_bytes(raw)),
        Type::TIME => decode_pg_time_str(raw)
            .map(serde_json::Value::String)
            .unwrap_or_else(|| fallback_pg_bytes(raw)),
        Type::TIMETZ => decode_pg_timetz_str(raw)
            .map(serde_json::Value::String)
            .unwrap_or_else(|| fallback_pg_bytes(raw)),
        Type::INTERVAL => decode_pg_interval_str(raw)
            .map(serde_json::Value::String)
            .unwrap_or_else(|| fallback_pg_bytes(raw)),
        Type::NUMERIC => decode_pg_numeric_str(raw)
            .map(serde_json::Value::String)
            .unwrap_or_else(|| fallback_pg_bytes(raw)),
        Type::MONEY => decode_pg_money_str(raw)
            .map(serde_json::Value::String)
            .unwrap_or_else(|| fallback_pg_bytes(raw)),
        Type::INET | Type::CIDR => decode_pg_inet_str(raw)
            .map(serde_json::Value::String)
            .unwrap_or_else(|| fallback_pg_bytes(raw)),
        Type::MACADDR => decode_pg_macaddr_str(raw, 6)
            .map(serde_json::Value::String)
            .unwrap_or_else(|| fallback_pg_bytes(raw)),
        Type::MACADDR8 => decode_pg_macaddr_str(raw, 8)
            .map(serde_json::Value::String)
            .unwrap_or_else(|| fallback_pg_bytes(raw)),
        Type::BIT | Type::VARBIT => decode_pg_bit_str(raw)
            .map(serde_json::Value::String)
            .unwrap_or_else(|| fallback_pg_bytes(raw)),
        _ => match ty.kind() {
            Kind::Domain(inner) => decode_pg_raw(inner, raw),
            Kind::Enum(_) => fallback_pg_bytes(raw),
            Kind::Array(elem_ty) => {
                decode_pg_array(elem_ty, raw).unwrap_or_else(|| fallback_pg_bytes(raw))
            }
            Kind::Range(elem_ty) => decode_pg_range_str(elem_ty, raw)
                .map(serde_json::Value::String)
                .unwrap_or_else(|| fallback_pg_bytes(raw)),
            _ => fallback_pg_bytes(raw),
        },
    }
}

fn read_be_u16(raw: &[u8]) -> Option<u16> {
    let arr: [u8; 2] = raw.try_into().ok()?;
    Some(u16::from_be_bytes(arr))
}

fn read_be_i16(raw: &[u8]) -> Option<i16> {
    let arr: [u8; 2] = raw.try_into().ok()?;
    Some(i16::from_be_bytes(arr))
}

fn read_be_u32(raw: &[u8]) -> Option<u32> {
    let arr: [u8; 4] = raw.try_into().ok()?;
    Some(u32::from_be_bytes(arr))
}

fn read_be_i32(raw: &[u8]) -> Option<i32> {
    let arr: [u8; 4] = raw.try_into().ok()?;
    Some(i32::from_be_bytes(arr))
}

fn read_be_i64(raw: &[u8]) -> Option<i64> {
    let arr: [u8; 8] = raw.try_into().ok()?;
    Some(i64::from_be_bytes(arr))
}

fn encode_f32_json(v: f32) -> serde_json::Value {
    if v.is_nan() {
        serde_json::Value::String("NaN".to_owned())
    } else if v.is_infinite() {
        serde_json::Value::String(if v.is_sign_negative() {
            "-Infinity".to_owned()
        } else {
            "Infinity".to_owned()
        })
    } else {
        serde_json::json!(v)
    }
}

fn encode_f64_json(v: f64) -> serde_json::Value {
    if v.is_nan() {
        serde_json::Value::String("NaN".to_owned())
    } else if v.is_infinite() {
        serde_json::Value::String(if v.is_sign_negative() {
            "-Infinity".to_owned()
        } else {
            "Infinity".to_owned()
        })
    } else {
        serde_json::json!(v)
    }
}

const PG_EPOCH_UNIX_DAYS: i64 = 10_957;
const US_PER_DAY: i64 = 86_400_000_000;

fn civil_from_unix_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = y + if m <= 2 { 1 } else { 0 };
    (year, m, d)
}

fn format_hms_us(time_us: i64) -> String {
    let total_secs = time_us / 1_000_000;
    let subsec_us = time_us % 1_000_000;
    let hour = total_secs / 3600;
    let minute = (total_secs % 3600) / 60;
    let second = total_secs % 60;
    if subsec_us == 0 {
        format!("{hour:02}:{minute:02}:{second:02}")
    } else {
        format!("{hour:02}:{minute:02}:{second:02}.{subsec_us:06}")
    }
}

fn decode_pg_timestamp_str(raw: &[u8], with_utc_z: bool) -> Option<String> {
    let us = read_be_i64(raw)?;
    if us == i64::MAX {
        return Some("infinity".to_owned());
    }
    if us == i64::MIN {
        return Some("-infinity".to_owned());
    }
    let days_since_2000 = us.div_euclid(US_PER_DAY);
    let time_us = us.rem_euclid(US_PER_DAY);
    let (year, month, day) = civil_from_unix_days(days_since_2000.checked_add(PG_EPOCH_UNIX_DAYS)?);
    let time_part = format_hms_us(time_us);
    let tz_suffix = if with_utc_z { "Z" } else { "" };
    if year <= 0 {
        let bc_year = 1 - year;
        Some(format!(
            "{bc_year:04}-{month:02}-{day:02}T{time_part}{tz_suffix} BC"
        ))
    } else {
        Some(format!(
            "{year:04}-{month:02}-{day:02}T{time_part}{tz_suffix}"
        ))
    }
}

fn decode_pg_date_str(raw: &[u8]) -> Option<String> {
    let days = read_be_i32(raw)?;
    if days == i32::MAX {
        return Some("infinity".to_owned());
    }
    if days == i32::MIN {
        return Some("-infinity".to_owned());
    }
    let (year, month, day) = civil_from_unix_days(i64::from(days) + PG_EPOCH_UNIX_DAYS);
    if year <= 0 {
        let bc_year = 1 - year;
        Some(format!("{bc_year:04}-{month:02}-{day:02} BC"))
    } else {
        Some(format!("{year:04}-{month:02}-{day:02}"))
    }
}

fn decode_pg_time_str(raw: &[u8]) -> Option<String> {
    let us = read_be_i64(raw)?;
    if !(0..=US_PER_DAY).contains(&us) {
        return None;
    }
    Some(format_hms_us(us))
}

fn decode_pg_timetz_str(raw: &[u8]) -> Option<String> {
    if raw.len() != 12 {
        return None;
    }
    let us = read_be_i64(&raw[0..8])?;
    let zone_west_secs = read_be_i32(&raw[8..12])?;
    if !(0..=US_PER_DAY).contains(&us) {
        return None;
    }
    let time_part = format_hms_us(us);
    let east_secs = -i64::from(zone_west_secs);
    if east_secs == 0 {
        return Some(format!("{time_part}Z"));
    }
    let sign = if east_secs >= 0 { '+' } else { '-' };
    let abs_secs = east_secs.unsigned_abs();
    let oh = abs_secs / 3600;
    let om = (abs_secs % 3600) / 60;
    let os = abs_secs % 60;
    if os == 0 {
        Some(format!("{time_part}{sign}{oh:02}:{om:02}"))
    } else {
        Some(format!("{time_part}{sign}{oh:02}:{om:02}:{os:02}"))
    }
}

fn decode_pg_interval_str(raw: &[u8]) -> Option<String> {
    if raw.len() != 16 {
        return None;
    }
    let us = read_be_i64(&raw[0..8])?;
    let days = read_be_i32(&raw[8..12])?;
    let months = read_be_i32(&raw[12..16])?;

    let mut parts = Vec::new();
    let years = months / 12;
    let rem_months = months % 12;
    if years != 0 {
        parts.push(format!(
            "{years} {}",
            if years.abs() == 1 { "year" } else { "years" }
        ));
    }
    if rem_months != 0 {
        parts.push(format!(
            "{rem_months} {}",
            if rem_months.abs() == 1 { "mon" } else { "mons" }
        ));
    }
    if days != 0 {
        parts.push(format!(
            "{days} {}",
            if days.abs() == 1 { "day" } else { "days" }
        ));
    }
    if us != 0 || parts.is_empty() {
        let sign = if us < 0 { "-" } else { "" };
        let abs_us = us.unsigned_abs();
        let total_secs = abs_us / 1_000_000;
        let subsec_us = abs_us % 1_000_000;
        let h = total_secs / 3600;
        let m = (total_secs % 3600) / 60;
        let s = total_secs % 60;
        if subsec_us == 0 {
            parts.push(format!("{sign}{h:02}:{m:02}:{s:02}"));
        } else {
            parts.push(format!("{sign}{h:02}:{m:02}:{s:02}.{subsec_us:06}"));
        }
    }
    Some(parts.join(" "))
}

fn decode_pg_numeric_str(raw: &[u8]) -> Option<String> {
    if raw.len() < 8 {
        return None;
    }
    let ndigits = read_be_u16(&raw[0..2])?;
    let weight = read_be_i16(&raw[2..4])?;
    let sign = read_be_u16(&raw[4..6])?;
    let dscale = read_be_u16(&raw[6..8])?;
    let expected_len = 8usize.checked_add(usize::from(ndigits).checked_mul(2)?)?;
    if raw.len() != expected_len || weight.unsigned_abs() > 4096 || dscale > 16_384 {
        return None;
    }

    match sign {
        0xC000 => return Some("NaN".to_owned()),
        0xD000 => return Some("Infinity".to_owned()),
        0xF000 => return Some("-Infinity".to_owned()),
        0x0000 | 0x4000 => {}
        _ => return None,
    }

    let mut digits = Vec::with_capacity(usize::from(ndigits));
    for idx in 0..usize::from(ndigits) {
        let d = read_be_u16(&raw[8 + idx * 2..10 + idx * 2])?;
        if d >= 10_000 {
            return None;
        }
        digits.push(d);
    }

    let mut int_str = String::new();
    if ndigits == 0 || weight < 0 {
        int_str.push('0');
    } else {
        let int_groups = (weight as usize) + 1;
        for g in 0..int_groups {
            let d = digits.get(g).copied().unwrap_or(0);
            if int_str.is_empty() {
                if d != 0 || g + 1 == int_groups {
                    let _ = write!(int_str, "{d}");
                }
            } else {
                let _ = write!(int_str, "{d:04}");
            }
        }
    }

    let mut frac_str = String::new();
    if dscale > 0 {
        let frac_groups = usize::from(dscale).div_ceil(4);
        for fg in 1..=frac_groups {
            let g = i32::from(weight) + (fg as i32);
            let d = if g < 0 {
                0
            } else {
                digits.get(g as usize).copied().unwrap_or(0)
            };
            let _ = write!(frac_str, "{d:04}");
        }
        frac_str.truncate(usize::from(dscale));
    }

    let is_non_zero = int_str != "0" || frac_str.bytes().any(|b| b != b'0');
    let mut out = String::new();
    if sign == 0x4000 && is_non_zero {
        out.push('-');
    }
    out.push_str(&int_str);
    if dscale > 0 {
        out.push('.');
        out.push_str(&frac_str);
    }
    Some(out)
}

fn decode_pg_money_str(raw: &[u8]) -> Option<String> {
    let v = read_be_i64(raw)?;
    let abs = i128::from(v).unsigned_abs();
    let whole = abs / 100;
    let cents = abs % 100;
    let sign = if v < 0 { "-" } else { "" };
    Some(format!("{sign}{whole}.{cents:02}"))
}

fn decode_pg_inet_str(raw: &[u8]) -> Option<String> {
    if raw.len() < 4 {
        return None;
    }
    let family = raw[0];
    let bits = raw[1];
    let is_cidr = raw[2];
    let nb = raw[3];
    if raw.len() != 4 + usize::from(nb) {
        return None;
    }
    let (ip_str, max_bits) = match (family, nb) {
        (2, 4) => (
            Ipv4Addr::new(raw[4], raw[5], raw[6], raw[7]).to_string(),
            32u8,
        ),
        (3, 16) => {
            let octets: [u8; 16] = raw[4..20].try_into().ok()?;
            (Ipv6Addr::from(octets).to_string(), 128u8)
        }
        _ => return None,
    };
    if bits > max_bits {
        return None;
    }
    if is_cidr != 0 || bits != max_bits {
        Some(format!("{ip_str}/{bits}"))
    } else {
        Some(ip_str)
    }
}

fn decode_pg_macaddr_str(raw: &[u8], expected_len: usize) -> Option<String> {
    if raw.len() != expected_len {
        return None;
    }
    let mut out = String::with_capacity(expected_len * 3);
    for (idx, b) in raw.iter().enumerate() {
        if idx > 0 {
            out.push(':');
        }
        let _ = write!(out, "{b:02x}");
    }
    Some(out)
}

fn decode_pg_bit_str(raw: &[u8]) -> Option<String> {
    if raw.len() < 4 {
        return None;
    }
    let bit_len = read_be_i32(&raw[0..4])?;
    if bit_len < 0 {
        return None;
    }
    let bit_len = bit_len as usize;
    let needed_bytes = bit_len.div_ceil(8);
    if raw.len() != 4 + needed_bytes {
        return None;
    }
    let mut out = String::with_capacity(bit_len);
    for i in 0..bit_len {
        let bit = (raw[4 + i / 8] >> (7 - (i % 8))) & 1;
        out.push(if bit == 1 { '1' } else { '0' });
    }
    Some(out)
}

fn decode_pg_array(elem_ty: &Type, raw: &[u8]) -> Option<serde_json::Value> {
    if raw.len() < 12 {
        return None;
    }
    let ndim = read_be_i32(&raw[0..4])?;
    let _has_null = read_be_i32(&raw[4..8])?;
    let _elem_oid = read_be_u32(&raw[8..12])?;
    if ndim == 0 {
        return (raw.len() == 12).then(|| serde_json::Value::Array(Vec::new()));
    }
    if !(1..=6).contains(&ndim) {
        return None;
    }
    let header_end = 12usize.checked_add((ndim as usize).checked_mul(8)?)?;
    if raw.len() < header_end {
        return None;
    }
    let mut dims = Vec::with_capacity(ndim as usize);
    let mut total_elems = 1usize;
    for d in 0..(ndim as usize) {
        let base = 12 + d * 8;
        let dim = read_be_i32(&raw[base..base + 4])?;
        let _lbound = read_be_i32(&raw[base + 4..base + 8])?;
        if dim < 0 {
            return None;
        }
        let dim_usize = dim as usize;
        total_elems = total_elems.checked_mul(dim_usize)?;
        if total_elems > 100_000 {
            return None;
        }
        dims.push(dim_usize);
    }

    let mut offset = header_end;
    let arr = decode_pg_array_dim(elem_ty, &dims, raw, &mut offset)?;
    if offset != raw.len() {
        return None;
    }
    Some(arr)
}

fn decode_pg_array_dim(
    elem_ty: &Type,
    dims: &[usize],
    raw: &[u8],
    offset: &mut usize,
) -> Option<serde_json::Value> {
    let count = dims[0];
    let mut out = Vec::with_capacity(count.min(1024));
    if dims.len() == 1 {
        for _ in 0..count {
            let len_end = offset.checked_add(4)?;
            if len_end > raw.len() {
                return None;
            }
            let len = read_be_i32(&raw[*offset..len_end])?;
            *offset = len_end;
            if len == -1 {
                out.push(serde_json::Value::Null);
            } else if len < -1 {
                return None;
            } else {
                let end = offset.checked_add(len as usize)?;
                if end > raw.len() {
                    return None;
                }
                let val = decode_pg_raw(elem_ty, &raw[*offset..end]);
                *offset = end;
                out.push(val);
            }
        }
    } else {
        for _ in 0..count {
            out.push(decode_pg_array_dim(elem_ty, &dims[1..], raw, offset)?);
        }
    }
    Some(serde_json::Value::Array(out))
}

fn decode_pg_range_str(elem_ty: &Type, raw: &[u8]) -> Option<String> {
    const RANGE_EMPTY: u8 = 0x01;
    const RANGE_LB_INC: u8 = 0x02;
    const RANGE_UB_INC: u8 = 0x04;
    const RANGE_LB_INF: u8 = 0x08;
    const RANGE_UB_INF: u8 = 0x10;

    let &flags = raw.first()?;
    if (flags & RANGE_EMPTY) != 0 {
        return (raw.len() == 1).then(|| "empty".to_owned());
    }

    let mut offset = 1usize;
    let mut read_bound = |is_inf: bool| -> Option<String> {
        if is_inf {
            return Some(String::new());
        }
        let len_end = offset.checked_add(4)?;
        if len_end > raw.len() {
            return None;
        }
        let len = read_be_i32(&raw[offset..len_end])?;
        if len < 0 {
            return None;
        }
        offset = len_end;
        let val_end = offset.checked_add(len as usize)?;
        if val_end > raw.len() {
            return None;
        }
        let val = decode_pg_raw(elem_ty, &raw[offset..val_end]);
        offset = val_end;
        Some(match val {
            serde_json::Value::String(s) => s,
            other => other.to_string(),
        })
    };

    let lb = read_bound((flags & RANGE_LB_INF) != 0)?;
    let ub = read_bound((flags & RANGE_UB_INF) != 0)?;
    if offset != raw.len() {
        return None;
    }
    let open = if (flags & RANGE_LB_INC) != 0 {
        '['
    } else {
        '('
    };
    let close = if (flags & RANGE_UB_INC) != 0 {
        ']'
    } else {
        ')'
    };
    Some(format!("{open}{lb},{ub}{close}"))
}

fn build_openssl_connector(
    ssl_mode: PgSslMode,
    ca_cert_pem: Option<&str>,
    host: &str,
) -> Result<MakeTlsConnector, String> {
    let mut builder = SslConnector::builder(SslMethod::tls())
        .map_err(|e| format!("failed to initialize OpenSSL builder: {e}"))?;

    match ssl_mode {
        PgSslMode::Disable | PgSslMode::Prefer | PgSslMode::Require => {
            builder.set_verify(SslVerifyMode::NONE);
        }
        PgSslMode::VerifyCa | PgSslMode::VerifyFull => {
            builder.set_verify(SslVerifyMode::PEER);
            if let Some(pem) = ca_cert_pem.map(str::trim).filter(|s| !s.is_empty()) {
                add_pem_certs_to_store(builder.cert_store_mut(), pem)?;
            } else {
                builder
                    .set_default_verify_paths()
                    .map_err(|e| format!("failed to load system CA bundle: {e}"))?;
                if is_aws_rds_host(host) {
                    add_pem_certs_to_store(builder.cert_store_mut(), AWS_RDS_GLOBAL_CA_BUNDLE_PEM)?;
                }
            }
        }
    }

    let mut connector = MakeTlsConnector::new(builder.build());
    if ssl_mode != PgSslMode::VerifyFull {
        connector.set_callback(|cfg, _| {
            cfg.set_verify_hostname(false);
            Ok(())
        });
    }
    Ok(connector)
}

async fn send_cancel_token(
    token: &tokio_postgres::CancelToken,
    ssl_mode: PgSslMode,
    ca_cert_pem: Option<&str>,
    host: &str,
) -> Result<(), String> {
    if ssl_mode == PgSslMode::Disable {
        token.cancel_query(NoTls).await.map_err(|e| e.to_string())
    } else {
        let connector = build_openssl_connector(ssl_mode, ca_cert_pem, host)?;
        token
            .cancel_query(connector)
            .await
            .map_err(|e| e.to_string())
    }
}

fn map_pool_error(err: deadpool_postgres::PoolError) -> HandlerError {
    match err {
        deadpool_postgres::PoolError::Backend(pg_err) => map_pg_error(pg_err),
        deadpool_postgres::PoolError::Timeout(_) => HandlerError::new(
            StatusCode::GATEWAY_TIMEOUT,
            "pg_pool_timeout",
            "timed out acquiring pooled postgres connection",
        ),
        other => HandlerError::new(
            StatusCode::BAD_GATEWAY,
            "pg_connect_failed",
            format!("postgres connection failed: {other}"),
        ),
    }
}

fn map_pg_error(err: tokio_postgres::Error) -> HandlerError {
    if let Some(db) = err.as_db_error() {
        let sqlstate = db.code().code();
        let status = match sqlstate {
            "42501" | "25006" => StatusCode::FORBIDDEN,
            "57014" => StatusCode::GATEWAY_TIMEOUT,
            c if c.starts_with("42") || c.starts_with("22") || c.starts_with("23") => {
                StatusCode::BAD_REQUEST
            }
            _ => StatusCode::BAD_GATEWAY,
        };
        let code = match sqlstate {
            "25006" => "read_only_violation",
            "57014" => "query_cancelled",
            _ => "pg_query_error",
        };
        let mut msg = format!("[{sqlstate}] {}", db.message());
        if let Some(detail) = db.detail() {
            msg.push_str(&format!(" ({detail})"));
        }
        return HandlerError::new(status, code, msg);
    }
    HandlerError::new(
        StatusCode::BAD_GATEWAY,
        "pg_upstream_error",
        format!("postgres error: {}", format_error_chain(&err)),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_cfg() -> PostgresSourceConfig {
        PostgresSourceConfig {
            host: "127.0.0.1".to_owned(),
            port: 5432,
            database: "app".to_owned(),
            username: Some("reader".to_owned()),
            ssl_mode: PgSslMode::Require,
            ca_cert_pem: None,
            read_only: false,
            default_schema: "public".to_owned(),
            statement_timeout_ms: 5_000,
            connect_timeout_ms: 5_000,
            max_rows: 100,
            max_response_bytes: 1024 * 1024,
            application_name: None,
        }
    }

    #[test]
    fn validates_postgres_config_and_pem_certificates() {
        assert!(valid_cfg().validate().is_ok());

        let mut bad_host = valid_cfg();
        bad_host.host = "   ".to_owned();
        assert!(bad_host.validate().is_err());

        let mut bad_pem = valid_cfg();
        bad_pem.ca_cert_pem = Some("NOT A PEM CERTIFICATE".to_owned());
        assert!(bad_pem.validate().is_err());

        // H6: IMDS host rejected; ca_cert_pem invalid under Require/Disable; VerifyCa needs ca_cert_pem.
        let mut imds_host = valid_cfg();
        imds_host.host = "169.254.169.254".to_owned();
        assert!(imds_host.validate().is_err());

        let mut internal_host = valid_cfg();
        internal_host.host = "db.internal".to_owned();
        assert!(internal_host.validate().is_ok());
        assert!(internal_host.validate_with_policy(true).is_err());

        let mut loopback_host = valid_cfg();
        loopback_host.host = "127.0.0.1".to_owned();
        assert!(loopback_host.validate_with_policy(true).is_err());

        let mut ca_on_require = valid_cfg();
        ca_on_require.ssl_mode = PgSslMode::Require;
        ca_on_require.ca_cert_pem =
            Some("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n".to_owned());
        assert!(ca_on_require.validate().is_err());

        let mut verify_ca_missing = valid_cfg();
        verify_ca_missing.ssl_mode = PgSslMode::VerifyCa;
        verify_ca_missing.ca_cert_pem = None;
        assert!(verify_ca_missing.validate().is_err());

        assert!(build_openssl_connector(PgSslMode::VerifyCa, None, "127.0.0.1").is_ok());
        assert!(build_openssl_connector(PgSslMode::VerifyFull, None, "127.0.0.1").is_ok());
        assert!(
            build_openssl_connector(
                PgSslMode::VerifyFull,
                None,
                "my-dw.abc123.us-east-1.rds.amazonaws.com"
            )
            .is_ok()
        );
    }

    #[test]
    fn coerces_json_parameters_for_prepared_types() {
        assert!(matches!(
            coerce_json_param(&serde_json::Value::Null, &Type::INT4).unwrap(),
            PgParam::Null
        ));
        assert!(matches!(
            coerce_json_param(&serde_json::json!(42), &Type::INT4).unwrap(),
            PgParam::I32(42)
        ));
        assert!(matches!(
            coerce_json_param(&serde_json::json!(true), &Type::BOOL).unwrap(),
            PgParam::Bool(true)
        ));
        assert!(coerce_json_param(&serde_json::json!("not-an-int"), &Type::INT4).is_err());

        let uid = "550e8400-e29b-41d4-a716-446655440000";
        assert!(matches!(
            coerce_json_param(&serde_json::json!(uid), &Type::UUID).unwrap(),
            PgParam::Uuid(_)
        ));
    }

    #[test]
    fn encodes_text_params_as_text_format_and_typed_params_as_binary() {
        assert!(matches!(
            PgParam::Text("2026-12-14T12:00:00Z".to_owned()).encode_format(&Type::TIMESTAMPTZ),
            Format::Text
        ));
        assert!(matches!(
            PgParam::I32(42).encode_format(&Type::INT4),
            Format::Binary
        ));
        assert!(matches!(
            PgParam::Bool(true).encode_format(&Type::BOOL),
            Format::Binary
        ));
        assert!(matches!(
            PgParam::Null.encode_format(&Type::TEXT),
            Format::Binary
        ));

        let mut buf = bytes::BytesMut::new();
        PgParam::Text("2026-12-14".to_owned())
            .to_sql(&Type::DATE, &mut buf)
            .unwrap();
        assert_eq!(&buf[..], b"2026-12-14");
    }

    fn encode_pg_numeric(
        ndigits: u16,
        weight: i16,
        sign: u16,
        dscale: u16,
        digits: &[u16],
    ) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&ndigits.to_be_bytes());
        out.extend_from_slice(&weight.to_be_bytes());
        out.extend_from_slice(&sign.to_be_bytes());
        out.extend_from_slice(&dscale.to_be_bytes());
        for d in digits {
            out.extend_from_slice(&d.to_be_bytes());
        }
        out
    }

    #[test]
    fn decodes_postgres_binary_values_across_types() {
        // TIMESTAMPTZ: 2026-12-14T22:24:57.123456Z
        // Days from 2000-01-01 to 2026-12-14:
        // 2000..2025 = 26 years with 7 leap years (2000,04,08,12,16,20,24) = 26*365 + 7 = 9497
        // + Jan(31)+Feb(28)+Mar(31)+Apr(30)+May(31)+Jun(30)+Jul(31)+Aug(31)+Sep(30)+Oct(31)+Nov(30)+13 = 347
        // Total = 9844 days.
        let ts_2026 = 9844i64 * US_PER_DAY + (22 * 3600 + 24 * 60 + 57) * 1_000_000 + 123_456;
        assert_eq!(
            decode_pg_raw(&Type::TIMESTAMPTZ, &ts_2026.to_be_bytes()),
            serde_json::json!("2026-12-14T22:24:57.123456Z")
        );
        assert_eq!(
            decode_pg_raw(&Type::TIMESTAMP, &ts_2026.to_be_bytes()),
            serde_json::json!("2026-12-14T22:24:57.123456")
        );
        // Unix epoch 1970-01-01T00:00:00Z = -10957 days
        let unix_epoch = (-PG_EPOCH_UNIX_DAYS) * US_PER_DAY;
        assert_eq!(
            decode_pg_raw(&Type::TIMESTAMPTZ, &unix_epoch.to_be_bytes()),
            serde_json::json!("1970-01-01T00:00:00Z")
        );
        // Pre-2000 negative microseconds: 1999-12-31T23:59:59.500000Z = -500_000 us
        assert_eq!(
            decode_pg_raw(&Type::TIMESTAMPTZ, &(-500_000i64).to_be_bytes()),
            serde_json::json!("1999-12-31T23:59:59.500000Z")
        );
        assert_eq!(
            decode_pg_raw(&Type::TIMESTAMPTZ, &i64::MAX.to_be_bytes()),
            serde_json::json!("infinity")
        );
        assert_eq!(
            decode_pg_raw(&Type::TIMESTAMPTZ, &i64::MIN.to_be_bytes()),
            serde_json::json!("-infinity")
        );

        // DATE: 2000-01-01, leap day 2000-02-29, 1970-01-01, infinity
        assert_eq!(
            decode_pg_raw(&Type::DATE, &0i32.to_be_bytes()),
            serde_json::json!("2000-01-01")
        );
        assert_eq!(
            decode_pg_raw(&Type::DATE, &59i32.to_be_bytes()),
            serde_json::json!("2000-02-29")
        );
        assert_eq!(
            decode_pg_raw(&Type::DATE, &(-10_957i32).to_be_bytes()),
            serde_json::json!("1970-01-01")
        );
        assert_eq!(
            decode_pg_raw(&Type::DATE, &i32::MAX.to_be_bytes()),
            serde_json::json!("infinity")
        );

        // TIME & TIMETZ
        let time_us = (14 * 3600 + 5 * 60 + 9) * 1_000_000i64;
        assert_eq!(
            decode_pg_raw(&Type::TIME, &time_us.to_be_bytes()),
            serde_json::json!("14:05:09")
        );
        let mut timetz_p2 = Vec::new();
        timetz_p2.extend_from_slice(&time_us.to_be_bytes());
        timetz_p2.extend_from_slice(&(-7_200i32).to_be_bytes()); // west = -7200 => +02:00
        assert_eq!(
            decode_pg_raw(&Type::TIMETZ, &timetz_p2),
            serde_json::json!("14:05:09+02:00")
        );
        let mut timetz_m5 = Vec::new();
        timetz_m5.extend_from_slice(&time_us.to_be_bytes());
        timetz_m5.extend_from_slice(&(18_000i32).to_be_bytes()); // west = +18000 => -05:00
        assert_eq!(
            decode_pg_raw(&Type::TIMETZ, &timetz_m5),
            serde_json::json!("14:05:09-05:00")
        );
        let mut timetz_z = Vec::new();
        timetz_z.extend_from_slice(&time_us.to_be_bytes());
        timetz_z.extend_from_slice(&0i32.to_be_bytes());
        assert_eq!(
            decode_pg_raw(&Type::TIMETZ, &timetz_z),
            serde_json::json!("14:05:09Z")
        );

        // INTERVAL: 1 year 2 mons 3 days 04:05:06.000007
        let mut interval = Vec::new();
        interval.extend_from_slice(&((4 * 3600 + 5 * 60 + 6) * 1_000_000i64 + 7).to_be_bytes());
        interval.extend_from_slice(&3i32.to_be_bytes());
        interval.extend_from_slice(&14i32.to_be_bytes());
        assert_eq!(
            decode_pg_raw(&Type::INTERVAL, &interval),
            serde_json::json!("1 year 2 mons 3 days 04:05:06.000007")
        );

        // NUMERIC
        assert_eq!(
            decode_pg_raw(&Type::NUMERIC, &encode_pg_numeric(0, 0, 0x0000, 0, &[])),
            serde_json::json!("0")
        );
        assert_eq!(
            decode_pg_raw(&Type::NUMERIC, &encode_pg_numeric(0, 0, 0x0000, 2, &[])),
            serde_json::json!("0.00")
        );
        assert_eq!(
            decode_pg_raw(
                &Type::NUMERIC,
                &encode_pg_numeric(4, 1, 0x0000, 5, &[1, 2345, 6789, 0])
            ),
            serde_json::json!("12345.67890")
        );
        assert_eq!(
            decode_pg_raw(
                &Type::NUMERIC,
                &encode_pg_numeric(1, -2, 0x4000, 5, &[5000])
            ),
            serde_json::json!("-0.00005")
        );
        assert_eq!(
            decode_pg_raw(&Type::NUMERIC, &encode_pg_numeric(1, 1, 0x0000, 0, &[100])),
            serde_json::json!("1000000")
        );
        assert_eq!(
            decode_pg_raw(&Type::NUMERIC, &encode_pg_numeric(0, 0, 0xC000, 0, &[])),
            serde_json::json!("NaN")
        );
        assert_eq!(
            decode_pg_raw(&Type::NUMERIC, &encode_pg_numeric(0, 0, 0xD000, 0, &[])),
            serde_json::json!("Infinity")
        );
        assert_eq!(
            decode_pg_raw(&Type::NUMERIC, &encode_pg_numeric(0, 0, 0xF000, 0, &[])),
            serde_json::json!("-Infinity")
        );

        // OID, MONEY, FLOAT4/FLOAT8, CHAR
        assert_eq!(
            decode_pg_raw(&Type::OID, &16384u32.to_be_bytes()),
            serde_json::json!(16384)
        );
        assert_eq!(
            decode_pg_raw(&Type::MONEY, &(-12345i64).to_be_bytes()),
            serde_json::json!("-123.45")
        );
        assert_eq!(
            decode_pg_raw(&Type::FLOAT4, &f32::NAN.to_be_bytes()),
            serde_json::json!("NaN")
        );
        assert_eq!(
            decode_pg_raw(&Type::FLOAT8, &f64::INFINITY.to_be_bytes()),
            serde_json::json!("Infinity")
        );
        assert_eq!(
            decode_pg_raw(&Type::FLOAT8, &f64::NEG_INFINITY.to_be_bytes()),
            serde_json::json!("-Infinity")
        );
        assert_eq!(
            decode_pg_raw(&Type::FLOAT8, &3.5f64.to_be_bytes()),
            serde_json::json!(3.5)
        );
        assert_eq!(decode_pg_raw(&Type::CHAR, b"r"), serde_json::json!("r"));

        // INET / CIDR / MACADDR / MACADDR8 / BIT
        assert_eq!(
            decode_pg_raw(&Type::INET, &[2, 32, 0, 4, 192, 168, 1, 10]),
            serde_json::json!("192.168.1.10")
        );
        assert_eq!(
            decode_pg_raw(&Type::CIDR, &[2, 24, 1, 4, 10, 0, 0, 0]),
            serde_json::json!("10.0.0.0/24")
        );
        assert_eq!(
            decode_pg_raw(
                &Type::INET,
                &[
                    3, 64, 0, 16, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1
                ]
            ),
            serde_json::json!("2001:db8::1/64")
        );
        assert_eq!(
            decode_pg_raw(&Type::MACADDR, &[0x08, 0x00, 0x2b, 0x01, 0x02, 0x03]),
            serde_json::json!("08:00:2b:01:02:03")
        );
        assert_eq!(
            decode_pg_raw(
                &Type::MACADDR8,
                &[0x08, 0x00, 0x2b, 0x01, 0x02, 0x03, 0x04, 0x05]
            ),
            serde_json::json!("08:00:2b:01:02:03:04:05")
        );
        assert_eq!(
            decode_pg_raw(&Type::VARBIT, &[0, 0, 0, 5, 0b1011_0000]),
            serde_json::json!("10110")
        );

        // INT4_ARRAY (with NULLs), empty array, 2D array
        let mut int4_arr = Vec::new();
        int4_arr.extend_from_slice(&1i32.to_be_bytes()); // ndim
        int4_arr.extend_from_slice(&1i32.to_be_bytes()); // has_null
        int4_arr.extend_from_slice(&23u32.to_be_bytes()); // int4 oid
        int4_arr.extend_from_slice(&3i32.to_be_bytes()); // dim=3
        int4_arr.extend_from_slice(&1i32.to_be_bytes()); // lbound=1
        int4_arr.extend_from_slice(&4i32.to_be_bytes());
        int4_arr.extend_from_slice(&10i32.to_be_bytes());
        int4_arr.extend_from_slice(&(-1i32).to_be_bytes()); // NULL
        int4_arr.extend_from_slice(&4i32.to_be_bytes());
        int4_arr.extend_from_slice(&20i32.to_be_bytes());
        assert_eq!(
            decode_pg_raw(&Type::INT4_ARRAY, &int4_arr),
            serde_json::json!([10, null, 20])
        );

        let mut empty_arr = Vec::new();
        empty_arr.extend_from_slice(&0i32.to_be_bytes());
        empty_arr.extend_from_slice(&0i32.to_be_bytes());
        empty_arr.extend_from_slice(&25u32.to_be_bytes());
        assert_eq!(
            decode_pg_raw(&Type::TEXT_ARRAY, &empty_arr),
            serde_json::json!([])
        );

        let mut arr_2d = Vec::new();
        arr_2d.extend_from_slice(&2i32.to_be_bytes());
        arr_2d.extend_from_slice(&0i32.to_be_bytes());
        arr_2d.extend_from_slice(&23u32.to_be_bytes());
        arr_2d.extend_from_slice(&2i32.to_be_bytes());
        arr_2d.extend_from_slice(&1i32.to_be_bytes());
        arr_2d.extend_from_slice(&2i32.to_be_bytes());
        arr_2d.extend_from_slice(&1i32.to_be_bytes());
        for n in [1i32, 2, 3, 4] {
            arr_2d.extend_from_slice(&4i32.to_be_bytes());
            arr_2d.extend_from_slice(&n.to_be_bytes());
        }
        assert_eq!(
            decode_pg_raw(&Type::INT4_ARRAY, &arr_2d),
            serde_json::json!([[1, 2], [3, 4]])
        );

        // Domain, Enum, Range, and fallback text/binary bytes
        let domain_ty = Type::new(
            "posint".to_owned(),
            99901,
            Kind::Domain(Type::INT4),
            "public".to_owned(),
        );
        assert_eq!(
            decode_pg_raw(&domain_ty, &7i32.to_be_bytes()),
            serde_json::json!(7)
        );
        let enum_ty = Type::new(
            "mood".to_owned(),
            99902,
            Kind::Enum(vec!["happy".to_owned()]),
            "public".to_owned(),
        );
        assert_eq!(
            decode_pg_raw(&enum_ty, b"happy"),
            serde_json::json!("happy")
        );
        assert_eq!(
            decode_pg_raw(&Type::INT4_RANGE, &[0x01]),
            serde_json::json!("empty")
        );
        let mut range = vec![0x02]; // [lb, ub)
        range.extend_from_slice(&4i32.to_be_bytes());
        range.extend_from_slice(&1i32.to_be_bytes());
        range.extend_from_slice(&4i32.to_be_bytes());
        range.extend_from_slice(&10i32.to_be_bytes());
        assert_eq!(
            decode_pg_raw(&Type::INT4_RANGE, &range),
            serde_json::json!("[1,10)")
        );
        assert_eq!(
            decode_pg_raw(&Type::TEXT, b"hello"),
            serde_json::json!("hello")
        );
        assert_eq!(
            decode_pg_raw(&Type::UNKNOWN, &[0xff, 0x00]),
            serde_json::json!("/wA=")
        );
    }

    #[test]
    fn build_pinned_pg_config_pairs_host_and_hostaddr_counts() {
        let mut base = tokio_postgres::Config::new();
        base.dbname("app").port(5432);
        let ips: Vec<IpAddr> = vec![
            "203.0.113.10".parse().unwrap(),
            "203.0.113.11".parse().unwrap(),
        ];
        let cfg = build_pinned_pg_config(&base, "db.example.com", &ips);
        assert_eq!(cfg.get_hosts().len(), 2);
        assert_eq!(cfg.get_hostaddrs().len(), 2);
        assert_eq!(cfg.get_hostaddrs(), ips.as_slice());
    }

    #[tokio::test]
    async fn pinned_pg_connect_fails_closed_on_loopback_without_connecting() {
        use deadpool_postgres::Connect as _;

        let pinned = Arc::new(PinnedHost::new("127.0.0.1", 5432));
        let connector = PinnedPgConnect {
            pinned: Arc::clone(&pinned),
            tls: NoTls,
        };
        let mut base = tokio_postgres::Config::new();
        base.dbname("app").port(5432);
        assert!(connector.connect(&base).await.is_err());
        let reason = pinned.blocked_reason().expect("blocked reason recorded");
        assert!(reason.contains("127.0.0.1"), "unexpected reason: {reason}");
    }
}
