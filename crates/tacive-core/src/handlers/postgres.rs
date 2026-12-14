//! Native pooled PostgreSQL handler using `tokio-postgres`, `deadpool-postgres`, and `postgres-openssl`.

use std::collections::{BTreeMap, HashMap};
use std::error::Error as StdError;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use axum::body::{Body, to_bytes};
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use futures_util::TryStreamExt;
use http::{Method, StatusCode};
use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};
use openssl::x509::X509;
use postgres_openssl::MakeTlsConnector;
use serde::{Deserialize, Serialize};
use tacive_sdk::{
    ControlCtx, Handler, HandlerError, HandlerManifest, PolicyInput, ReleaseOutcome, RequestCtx,
};
use tokio::sync::OnceCell;
use tokio_postgres::types::{IsNull, Json as PgJson, ToSql, Type};
use tokio_postgres::{NoTls, Row};
use uuid::Uuid;

use crate::handlers::db::{
    ActiveCancelEntry, CancelRegistrationGuard, ColumnMeta, DbSecret, DbSslMode, MAX_DB_BODY_BYTES,
    QueryRequestBody, QueryResultPayload, RowFormat, STRUCTURE_MAX_BYTES, STRUCTURE_MAX_ROWS,
    add_governor_headers, caller_owner_key, parse_cancel_request, parse_local_cancel_payload,
    register_cancel, scoped_cancel_key, structure_table_allowed, validate_pem_certs,
    validate_query_id,
};
use crate::handlers::http::acquire_options_from_headers;
use crate::handlers::sql_policy::{SqlDialectKind, analyze_sql, build_sql_policy_input};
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
    #[serde(default)]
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

/// Built-in Postgres handler supporting `/query`, `/`, `/structure`, `/cancel`, and `preflight`.
pub struct PostgresHandler {
    source_id: String,
    config: PostgresSourceConfig,
    vault: Arc<Vault>,
    max_pool_size: usize,
    block_private: bool,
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
        Ok(Self {
            source_id,
            config,
            vault,
            max_pool_size: max_concurrent.max(1) as usize,
            block_private,
            pool: OnceCell::new(),
            cancels: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    async fn get_or_init_pool(&self) -> Result<&PgPoolKind, HandlerError> {
        if self.block_private {
            crate::net_guard::resolve_and_validate_host(&self.config.host, self.config.port, true)
                .await
                .map_err(|msg| HandlerError::new(StatusCode::FORBIDDEN, "blocked_upstream", msg))?;
        }
        self.pool
            .get_or_try_init(|| async {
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

                let mut cfg = deadpool_postgres::Config::new();
                cfg.host = Some(self.config.host.trim().to_owned());
                cfg.port = Some(self.config.port);
                cfg.dbname = Some(self.config.database.trim().to_owned());
                cfg.user = username;
                cfg.password = password;
                cfg.application_name = Some(
                    self.config
                        .application_name
                        .clone()
                        .unwrap_or_else(|| "tacive".to_owned()),
                );
                cfg.connect_timeout = Some(Duration::from_millis(self.config.connect_timeout_ms));
                cfg.ssl_mode = Some(match self.config.ssl_mode {
                    PgSslMode::Disable => deadpool_postgres::SslMode::Disable,
                    PgSslMode::Prefer => deadpool_postgres::SslMode::Prefer,
                    PgSslMode::Require | PgSslMode::VerifyCa | PgSslMode::VerifyFull => {
                        deadpool_postgres::SslMode::Require
                    }
                });
                cfg.manager = Some(deadpool_postgres::ManagerConfig {
                    recycling_method: deadpool_postgres::RecyclingMethod::Clean,
                });
                cfg.pool = Some(deadpool_postgres::PoolConfig {
                    max_size: self.max_pool_size,
                    timeouts: deadpool_postgres::Timeouts {
                        wait: Some(Duration::from_millis(self.config.connect_timeout_ms)),
                        create: Some(Duration::from_millis(self.config.connect_timeout_ms)),
                        recycle: Some(Duration::from_secs(5)),
                    },
                    ..Default::default()
                });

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
            .map_err(map_pool_error)?;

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
            tx.batch_execute(&format!(
                "SET LOCAL statement_timeout = '{stmt_timeout_ms}'"
            ))
            .await
            .map_err(map_pg_error)?;

            let mut results = Vec::with_capacity(items.len());
            let mut batch_total_bytes = 0usize;
            for item in &items {
                let prepared = tx.prepare(&item.sql).await.map_err(map_pg_error)?;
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
                    let row_bytes = serde_json::to_vec(&encoded).map_or(64, |b| b.len());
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
                tokio::spawn(async move {
                    let _ = send_cancel_token(&cancel_token, ssl_mode, ca_pem.as_deref()).await;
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
            .map_err(map_pool_error)?;

        let stmt_timeout_ms = self.config.statement_timeout_ms;
        let default_schema = self.config.default_schema.clone();
        let catalog = tokio::time::timeout_at(deadline, async {
            let tx = client
                .build_transaction()
                .read_only(true)
                .start()
                .await
                .map_err(map_pg_error)?;
            tx.batch_execute(&format!("SET LOCAL statement_timeout = '{stmt_timeout_ms}'"))
                .await
                .map_err(map_pg_error)?;

            let tables_sql = "SELECT table_schema, table_name, table_type \
                              FROM information_schema.tables \
                              WHERE table_schema NOT IN ('pg_catalog', 'information_schema') \
                                AND ($1::text IS NULL OR table_schema = $1) \
                                AND ($2::text IS NULL OR table_name = $2) \
                              ORDER BY table_schema, table_name \
                              LIMIT $3";
            let limit_i64 = (STRUCTURE_MAX_ROWS + 1) as i64;
            let t_rows = tx
                .query(
                    tables_sql,
                    &[&schema_filter, &table_filter, &limit_i64],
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
            let client = pool.get().await.map_err(map_pool_error)?;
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
            PgParam::Text(v) => v.to_sql(ty, out),
            PgParam::Uuid(v) => v.to_sql(ty, out),
            PgParam::Json(v) => PgJson(v).to_sql(ty, out),
        }
    }

    fn accepts(_ty: &Type) -> bool {
        true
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

fn decode_pg_value(row: &Row, idx: usize) -> serde_json::Value {
    let ty = row.columns()[idx].type_();
    match *ty {
        Type::BOOL => row
            .try_get::<_, Option<bool>>(idx)
            .ok()
            .flatten()
            .map_or(serde_json::Value::Null, serde_json::Value::Bool),
        Type::INT2 => row
            .try_get::<_, Option<i16>>(idx)
            .ok()
            .flatten()
            .map_or(serde_json::Value::Null, |v| serde_json::json!(v)),
        Type::INT4 => row
            .try_get::<_, Option<i32>>(idx)
            .ok()
            .flatten()
            .map_or(serde_json::Value::Null, |v| serde_json::json!(v)),
        Type::INT8 => row
            .try_get::<_, Option<i64>>(idx)
            .ok()
            .flatten()
            .map_or(serde_json::Value::Null, |v| serde_json::json!(v)),
        Type::FLOAT4 => row
            .try_get::<_, Option<f32>>(idx)
            .ok()
            .flatten()
            .map_or(serde_json::Value::Null, |v| serde_json::json!(v)),
        Type::FLOAT8 => row
            .try_get::<_, Option<f64>>(idx)
            .ok()
            .flatten()
            .map_or(serde_json::Value::Null, |v| serde_json::json!(v)),
        Type::UUID => row
            .try_get::<_, Option<Uuid>>(idx)
            .ok()
            .flatten()
            .map_or(serde_json::Value::Null, |u| {
                serde_json::Value::String(u.to_string())
            }),
        Type::JSON | Type::JSONB => row
            .try_get::<_, Option<serde_json::Value>>(idx)
            .ok()
            .flatten()
            .unwrap_or(serde_json::Value::Null),
        Type::BYTEA => row
            .try_get::<_, Option<Vec<u8>>>(idx)
            .ok()
            .flatten()
            .map_or(serde_json::Value::Null, |b| {
                serde_json::Value::String(BASE64_STD.encode(b))
            }),
        _ => row
            .try_get::<_, Option<String>>(idx)
            .ok()
            .flatten()
            .map_or(serde_json::Value::Null, serde_json::Value::String),
    }
}

fn build_openssl_connector(
    ssl_mode: PgSslMode,
    ca_cert_pem: Option<&str>,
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
                let certs = X509::stack_from_pem(pem.as_bytes())
                    .map_err(|e| format!("invalid CA certificate PEM: {e}"))?;
                let store = builder.cert_store_mut();
                for cert in certs {
                    store
                        .add_cert(cert)
                        .map_err(|e| format!("failed to add CA cert: {e}"))?;
                }
            } else {
                builder
                    .set_default_verify_paths()
                    .map_err(|e| format!("failed to load system CA bundle: {e}"))?;
            }
        }
    }

    let mut connector = MakeTlsConnector::new(builder.build());
    if ssl_mode == PgSslMode::VerifyCa {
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
) -> Result<(), String> {
    if ssl_mode == PgSslMode::Disable {
        token.cancel_query(NoTls).await.map_err(|e| e.to_string())
    } else {
        let connector = build_openssl_connector(ssl_mode, ca_cert_pem)?;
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
        format!("postgres error: {err}"),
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

        assert!(build_openssl_connector(PgSslMode::VerifyCa, None).is_ok());
        assert!(build_openssl_connector(PgSslMode::VerifyFull, None).is_ok());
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
}
