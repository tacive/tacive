//! Native pooled MySQL/MariaDB handler using `mysql_async` + OpenSSL (`native-tls`).

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use axum::body::{Body, to_bytes};
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use futures_util::TryStreamExt;
use http::{Method, StatusCode};
use mysql_async::consts::{ColumnFlags, ColumnType};
use mysql_async::prelude::Queryable;
use mysql_async::{OptsBuilder, Params, PoolConstraints, PoolOpts, Row, SslOpts, TxOpts, Value};
use serde::{Deserialize, Serialize};
use tacive_sdk::{
    ControlCtx, Handler, HandlerError, HandlerManifest, PolicyInput, ReleaseOutcome, RequestCtx,
    SourceCapability,
};
use tokio::sync::OnceCell;
use uuid::Uuid;

use crate::handlers::db::{
    AWS_RDS_GLOBAL_CA_BUNDLE_PEM, ActiveCancelEntry, CancelRegistrationGuard, ColumnMeta, DbSecret,
    DbSslMode, MAX_DB_BODY_BYTES, QueryRequestBody, QueryResultPayload, RowFormat,
    STRUCTURE_MAX_BYTES, STRUCTURE_MAX_ROWS, add_governor_headers, caller_owner_key,
    format_error_chain, is_aws_rds_host, json_encoded_len, parse_cancel_request,
    parse_local_cancel_payload, register_cancel, scoped_cancel_key, structure_table_allowed,
    validate_pem_certs, validate_query_id,
};
use crate::handlers::http::acquire_options_from_headers;
use crate::handlers::sql_policy::{SqlDialectKind, analyze_sql, build_sql_policy_input};
use crate::net_guard::PinnedHost;
use crate::vault::Vault;

/// Source `settings` configuration for [`MysqlHandler`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MysqlSourceConfig {
    pub host: String,
    #[serde(default = "default_mysql_port")]
    pub port: u16,
    pub database: String,
    #[serde(default, alias = "user")]
    pub username: Option<String>,
    #[serde(default)]
    pub ssl_mode: DbSslMode,
    #[serde(default)]
    pub ca_cert_pem: Option<String>,
    #[serde(default)]
    pub read_only: bool,
    #[serde(default = "default_statement_timeout_ms")]
    pub statement_timeout_ms: u64,
    #[serde(default = "default_connect_timeout_ms")]
    pub connect_timeout_ms: u64,
    #[serde(default = "default_max_rows")]
    pub max_rows: usize,
    #[serde(default = "default_max_response_bytes")]
    pub max_response_bytes: usize,
}

fn default_mysql_port() -> u16 {
    3306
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

impl MysqlSourceConfig {
    /// Validate connection, timeout, row/byte limits, and optional CA certificate PEM.
    pub fn validate(&self) -> Result<(), String> {
        self.validate_with_policy(false)
    }

    /// Validate connection, timeout, row/byte limits, CA certificate PEM, and private-network policy.
    pub fn validate_with_policy(&self, block_private: bool) -> Result<(), String> {
        if self.host.trim().is_empty() {
            return Err("mysql.host cannot be empty".to_owned());
        }
        crate::net_guard::validate_host_str(&self.host, block_private)
            .map_err(|e| format!("invalid mysql.host: {e}"))?;
        if self.database.trim().is_empty() {
            return Err("mysql.database cannot be empty".to_owned());
        }
        if self.port == 0 {
            return Err("mysql.port must be between 1 and 65535".to_owned());
        }
        if !(100..=300_000).contains(&self.statement_timeout_ms) {
            return Err("mysql.statement_timeout_ms must be between 100 and 300000".to_owned());
        }
        if !(500..=60_000).contains(&self.connect_timeout_ms) {
            return Err("mysql.connect_timeout_ms must be between 500 and 60000".to_owned());
        }
        if !(1..=10_000).contains(&self.max_rows) {
            return Err("mysql.max_rows must be between 1 and 10000".to_owned());
        }
        if !(1_024..=16 * 1024 * 1024).contains(&self.max_response_bytes) {
            return Err("mysql.max_response_bytes must be between 1024 and 16777216".to_owned());
        }
        let has_ca_pem = self
            .ca_cert_pem
            .as_deref()
            .is_some_and(|p| !p.trim().is_empty());
        if let Some(pem) = &self.ca_cert_pem {
            validate_pem_certs(pem, "mysql.ca_cert_pem")?;
        }
        if has_ca_pem
            && matches!(
                self.ssl_mode,
                DbSslMode::Disable | DbSslMode::Prefer | DbSslMode::Require
            )
        {
            return Err(
                "mysql.ca_cert_pem requires ssl_mode `verify-ca` or `verify-full`".to_owned(),
            );
        }
        if self.ssl_mode == DbSslMode::VerifyCa && !has_ca_pem {
            return Err(
                "mysql ssl_mode `verify-ca` requires `ca_cert_pem` (use `verify-full` for system CA roots)"
                    .to_owned(),
            );
        }
        Ok(())
    }
}

/// Built-in MySQL handler supporting `/query`, `/`, `/structure`, `/cancel`, and `preflight`.
pub struct MysqlHandler {
    source_id: String,
    config: MysqlSourceConfig,
    vault: Arc<Vault>,
    max_pool_size: usize,
    pinned: Option<PinnedHost>,
    pool: OnceCell<mysql_async::Pool>,
    cancels: Arc<Mutex<HashMap<String, ActiveCancelEntry<u32>>>>,
}

impl Drop for MysqlHandler {
    fn drop(&mut self) {
        if let Some(pool) = self.pool.take()
            && let Ok(handle) = tokio::runtime::Handle::try_current()
        {
            handle.spawn(async move {
                let _ = pool.disconnect().await;
            });
        }
    }
}

impl MysqlHandler {
    pub fn new(
        source_id: String,
        config: MysqlSourceConfig,
        vault: Arc<Vault>,
        max_concurrent: u32,
    ) -> Result<Self, String> {
        Self::new_with_policy(source_id, config, vault, max_concurrent, false)
    }

    pub fn new_with_policy(
        source_id: String,
        config: MysqlSourceConfig,
        vault: Arc<Vault>,
        max_concurrent: u32,
        block_private: bool,
    ) -> Result<Self, String> {
        config.validate_with_policy(block_private)?;
        let pinned = block_private.then(|| PinnedHost::new(&config.host, config.port));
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

    /// Enforce [`TunnelGuardrails`](crate::tunnel::TunnelGuardrails) before initializing
    /// or reusing MySQL connections.
    pub fn with_guardrails(mut self, guardrails: Arc<crate::tunnel::TunnelGuardrails>) -> Self {
        self.pinned = Some(PinnedHost::with_guardrails(
            &self.config.host,
            self.config.port,
            guardrails,
        ));
        self
    }

    async fn get_or_init_pool(&self) -> Result<&mysql_async::Pool, HandlerError> {
        if let Some(pinned) = &self.pinned {
            pinned
                .validated_ips()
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
                            format!("failed to decode mysql credential: {err}"),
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

                let constraints = PoolConstraints::new(0, self.max_pool_size).ok_or_else(|| {
                    HandlerError::new(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "mysql_pool_init_failed",
                        "invalid pool max_size",
                    )
                })?;
                let pool_opts = PoolOpts::default()
                    .with_constraints(constraints)
                    .with_inactive_connection_ttl(Duration::from_secs(60));
                let ssl_opts = build_mysql_ssl_opts(
                    self.config.ssl_mode,
                    self.config.ca_cert_pem.as_deref(),
                    &self.config.host,
                );

                let opts = OptsBuilder::default()
                    .ip_or_hostname(self.config.host.trim())
                    .tcp_port(self.config.port)
                    .db_name(Some(self.config.database.trim()))
                    .user(username)
                    .pass(password)
                    .prefer_socket(false)
                    .pool_opts(pool_opts)
                    .ssl_opts(ssl_opts);

                Ok(mysql_async::Pool::new(opts))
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
            let analysis = analyze_sql(SqlDialectKind::Mysql, &item.sql, &self.config.database)?;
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
            let policy_input = build_sql_policy_input("mysql", &analysis);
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
            ctx.log_attr("dbEngine", "mysql");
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
        let mut conn = tokio::time::timeout_at(deadline, pool.get_conn())
            .await
            .map_err(|_| {
                HandlerError::new(
                    StatusCode::GATEWAY_TIMEOUT,
                    "request_timeout",
                    "timed out waiting for mysql connection",
                )
            })?
            .map_err(map_mysql_error)?;

        let conn_id = conn.id();
        let owner = caller_owner_key(&ctx.caller);
        let cancel_key = scoped_cancel_key(&owner, &query_id);
        let _cancel_guard: CancelRegistrationGuard<u32> = register_cancel(
            Arc::clone(&self.cancels),
            cancel_key,
            ActiveCancelEntry {
                handle: conn_id,
                owner,
            },
        )?;

        let stmt_timeout_ms = self.config.statement_timeout_ms;
        let max_bytes = self.config.max_response_bytes;
        let tx_read_only = enforce_read_only || all_queries_read_only;
        let exec_fut = async {
            // MySQL 5.7.8+ supports MAX_EXECUTION_TIME in ms; ignore error on MariaDB variants.
            let _ = conn
                .query_drop(format!(
                    "SET SESSION MAX_EXECUTION_TIME = {stmt_timeout_ms}"
                ))
                .await;

            let mut tx_opts = TxOpts::new();
            tx_opts.with_readonly(Some(tx_read_only));
            let mut tx = conn
                .start_transaction(tx_opts)
                .await
                .map_err(map_mysql_error)?;

            let mut results = Vec::with_capacity(items.len());
            let mut batch_total_bytes = 0usize;
            for item in &items {
                let stmt = tx.prep(&item.sql).await.map_err(map_mysql_error)?;
                let expected = usize::from(stmt.num_params());
                if item.params.len() != expected {
                    return Err(HandlerError::new(
                        StatusCode::BAD_REQUEST,
                        "invalid_params",
                        format!(
                            "query expects {expected} parameters, got {}",
                            item.params.len()
                        ),
                    ));
                }
                let converted: Vec<Value> = item.params.iter().map(json_to_mysql_value).collect();
                let params = Params::Positional(converted);

                let mut columns: Vec<ColumnMeta> = Vec::new();
                let mut rows = Vec::new();
                let mut truncated = false;

                {
                    let res = tx.exec_iter(&stmt, params).await.map_err(map_mysql_error)?;
                    if let Some(mut stream) = res
                        .stream_and_drop::<Row>()
                        .await
                        .map_err(map_mysql_error)?
                    {
                        let raw_cols = stream.columns();
                        columns = raw_cols
                            .iter()
                            .map(|c| ColumnMeta {
                                name: c.name_str().into_owned(),
                                type_name: format!("{:?}", c.column_type()),
                            })
                            .collect();

                        while let Some(row) = stream.try_next().await.map_err(map_mysql_error)? {
                            if rows.len() >= max_rows || batch_total_bytes >= max_bytes {
                                truncated = true;
                                break;
                            }
                            let encoded = encode_mysql_row(row, &raw_cols, row_format);
                            let row_bytes = json_encoded_len(&encoded);
                            if batch_total_bytes.saturating_add(row_bytes) > max_bytes {
                                if rows.is_empty() && results.is_empty() {
                                    return Err(HandlerError::new(
                                        StatusCode::PAYLOAD_TOO_LARGE,
                                        "response_too_large",
                                        format!(
                                            "mysql row exceeds max_response_bytes ({max_bytes})"
                                        ),
                                    ));
                                }
                                truncated = true;
                                break;
                            }
                            batch_total_bytes = batch_total_bytes.saturating_add(row_bytes);
                            rows.push(encoded);
                        }
                    }
                }

                results.push(QueryResultPayload {
                    columns,
                    row_count: rows.len(),
                    rows,
                    truncated,
                });
            }

            tx.commit().await.map_err(map_mysql_error)?;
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
                let pool_clone = pool.clone();
                tokio::spawn(async move {
                    if let Ok(Ok(mut kill_conn)) =
                        tokio::time::timeout(Duration::from_secs(2), pool_clone.get_conn()).await
                    {
                        let _ = tokio::time::timeout(
                            Duration::from_secs(2),
                            kill_conn.query_drop(format!("KILL QUERY {conn_id}")),
                        )
                        .await;
                    }
                });
                guard.set_outcome(ReleaseOutcome {
                    status: Some(504),
                    throttled: 0,
                    rate_hint: None,
                });
                return Err(HandlerError::new(
                    StatusCode::GATEWAY_TIMEOUT,
                    "request_timeout",
                    "mysql query timed out and cancellation was requested",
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
                self.config.database.to_ascii_lowercase(),
                t.to_ascii_lowercase()
            ),
            (None, None) => "*".to_owned(),
        };
        let mut attrs = BTreeMap::new();
        attrs.insert("sql.dialect".to_owned(), serde_json::json!("mysql"));
        attrs.insert("sql.operation".to_owned(), serde_json::json!("structure"));
        ctx.check_policy(&PolicyInput {
            action: "sql:structure".to_owned(),
            resources: vec![target_resource],
            attrs,
        })?;
        ctx.log_attr("dbEngine", "mysql");
        ctx.log_attr("dbOperation", "structure");

        let opts = acquire_options_from_headers(&parts.headers);
        let guard = ctx.admit(opts).await?;
        let queued_ms = guard.queued_ms;
        let remaining_slots = guard.stats.remaining_slots;
        let deadline = guard.request_deadline;

        let pool = self.get_or_init_pool().await?;
        let mut conn = tokio::time::timeout_at(deadline, pool.get_conn())
            .await
            .map_err(|_| {
                HandlerError::new(
                    StatusCode::GATEWAY_TIMEOUT,
                    "request_timeout",
                    "timed out waiting for mysql connection",
                )
            })?
            .map_err(map_mysql_error)?;

        let stmt_timeout_ms = self.config.statement_timeout_ms;
        let default_db = self.config.database.clone();
        let catalog = tokio::time::timeout_at(deadline, async {
            let _ = conn
                .query_drop(format!("SET SESSION MAX_EXECUTION_TIME = {stmt_timeout_ms}"))
                .await;
            let mut tx_opts = TxOpts::new();
            tx_opts.with_readonly(Some(true));
            let mut tx = conn.start_transaction(tx_opts).await.map_err(map_mysql_error)?;

            let tables_sql = "SELECT TABLE_SCHEMA, TABLE_NAME, TABLE_TYPE \
                              FROM information_schema.tables \
                              WHERE TABLE_SCHEMA NOT IN ('information_schema', 'mysql', 'performance_schema', 'sys') \
                                AND (? IS NULL OR TABLE_SCHEMA = ?) \
                                AND (? IS NULL OR TABLE_NAME = ?) \
                              ORDER BY TABLE_SCHEMA, TABLE_NAME \
                              LIMIT ?";
            let schema_val = schema_filter
                .as_ref()
                .map_or(Value::NULL, |s| Value::Bytes(s.as_bytes().to_vec()));
            let table_val = table_filter
                .as_ref()
                .map_or(Value::NULL, |t| Value::Bytes(t.as_bytes().to_vec()));
            let limit_val = Value::UInt((STRUCTURE_MAX_ROWS + 1) as u64);

            let t_rows: Vec<(String, String, String)> = tx
                .exec(
                    tables_sql,
                    (
                        schema_val.clone(),
                        schema_val,
                        table_val.clone(),
                        table_val,
                        limit_val.clone(),
                    ),
                )
                .await
                .map_err(map_mysql_error)?;

            let mut truncated = t_rows.len() > STRUCTURE_MAX_ROWS;
            let mut tables = Vec::new();
            let mut schemas = std::collections::BTreeSet::new();
            let mut approx_bytes = 0usize;

            for (schema, name, table_type) in t_rows.into_iter().take(STRUCTURE_MAX_ROWS) {
                if !structure_table_allowed(&ctx, "mysql", &schema, &name) {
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
                let schema_for_cols = schema_filter.as_deref().unwrap_or(&default_db);
                if !structure_table_allowed(&ctx, "mysql", schema_for_cols, table_name) {
                    return Err(HandlerError::new(
                        StatusCode::FORBIDDEN,
                        "policy_denied",
                        format!(
                            "policy denied structure introspection on `{schema_for_cols}.{table_name}`"
                        ),
                    ));
                }
                let col_sql = "SELECT COLUMN_NAME, DATA_TYPE, COLUMN_TYPE, IS_NULLABLE, COLUMN_DEFAULT \
                               FROM information_schema.columns \
                               WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ? \
                               ORDER BY ORDINAL_POSITION \
                               LIMIT ?";
                let c_rows: Vec<(String, String, String, String, Option<String>)> = tx
                    .exec(
                        col_sql,
                        (
                            Value::Bytes(schema_for_cols.as_bytes().to_vec()),
                            Value::Bytes(table_name.as_bytes().to_vec()),
                            limit_val,
                        ),
                    )
                    .await
                    .map_err(map_mysql_error)?;
                let cols: Vec<serde_json::Value> = c_rows
                    .into_iter()
                    .take(STRUCTURE_MAX_ROWS)
                    .map(|(name, data_type, col_type, is_null, default_val)| {
                        serde_json::json!({
                            "name": name,
                            "dataType": data_type,
                            "columnType": col_type,
                            "nullable": is_null == "YES",
                            "default": default_val,
                        })
                    })
                    .collect();
                Some(cols)
            } else {
                None
            };

            tx.commit().await.map_err(map_mysql_error)?;
            Ok::<_, HandlerError>(serde_json::json!({
                "engine": "mysql",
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
                "mysql structure introspection timed out",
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
        let conn_id = {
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
            active.handle
        };

        let pool = self.get_or_init_pool().await?;
        let mut conn = tokio::time::timeout(Duration::from_secs(2), pool.get_conn())
            .await
            .map_err(|_| {
                HandlerError::new(
                    StatusCode::GATEWAY_TIMEOUT,
                    "mysql_cancel_timeout",
                    "timed out waiting for mysql connection to send KILL QUERY",
                )
            })?
            .map_err(map_mysql_error)?;
        tokio::time::timeout(
            Duration::from_secs(2),
            conn.query_drop(format!("KILL QUERY {conn_id}")),
        )
        .await
        .map_err(|_| {
            HandlerError::new(
                StatusCode::GATEWAY_TIMEOUT,
                "mysql_cancel_timeout",
                "mysql KILL QUERY timed out",
            )
        })?
        .map_err(map_mysql_error)?;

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
impl Handler for MysqlHandler {
    fn manifest(&self) -> HandlerManifest {
        HandlerManifest {
            kind: "mysql",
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
                "unknown mysql route `{normalized}`"
            ))),
            _ => Err(HandlerError::new(
                StatusCode::METHOD_NOT_ALLOWED,
                "method_not_allowed",
                "unsupported HTTP method for mysql route",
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
                "unknown mysql control action `{action}`"
            )));
        }

        let started = Instant::now();
        let timeout = Duration::from_millis(self.config.connect_timeout_ms);
        let pool = self.get_or_init_pool().await?;

        let probe = tokio::time::timeout(timeout, async {
            let mut conn = pool.get_conn().await.map_err(map_mysql_error)?;
            let row: Option<(String, Option<String>, String)> = conn
                .query_first("SELECT VERSION(), DATABASE(), CURRENT_USER()")
                .await
                .map_err(map_mysql_error)?;
            let (server_version, database, user) = row.unwrap_or_default();
            Ok::<_, HandlerError>((server_version, database, user))
        })
        .await;

        let latency_ms = started.elapsed().as_millis() as u64;
        match probe {
            Ok(Ok((server_version, database, user))) => Ok(serde_json::json!({
                "ok": true,
                "engine": "mysql",
                "latencyMs": latency_ms,
                "serverVersion": server_version,
                "database": database,
                "user": user,
            })),
            Ok(Err(err)) => Ok(serde_json::json!({
                "ok": false,
                "engine": "mysql",
                "latencyMs": latency_ms,
                "errorCode": err.code,
                "message": err.message,
            })),
            Err(_) => Ok(serde_json::json!({
                "ok": false,
                "engine": "mysql",
                "latencyMs": latency_ms,
                "errorCode": "connect_timeout",
                "message": "mysql preflight connection timed out",
            })),
        }
    }
}

fn build_mysql_ssl_opts(
    ssl_mode: DbSslMode,
    ca_cert_pem: Option<&str>,
    host: &str,
) -> Option<SslOpts> {
    let apply_custom_certs = |opts: SslOpts| -> SslOpts {
        match ca_cert_pem.map(str::trim).filter(|s| !s.is_empty()) {
            Some(pem) => opts
                .with_disable_built_in_roots(true)
                .with_root_certs(vec![pem.as_bytes().to_vec().into()]),
            None => opts,
        }
    };

    match ssl_mode {
        DbSslMode::Disable => None,
        DbSslMode::Prefer | DbSslMode::Require => Some(
            SslOpts::default()
                .with_danger_accept_invalid_certs(true)
                .with_danger_skip_domain_validation(true),
        ),
        DbSslMode::VerifyCa => Some(apply_custom_certs(
            SslOpts::default().with_danger_skip_domain_validation(true),
        )),
        DbSslMode::VerifyFull => {
            let has_custom = ca_cert_pem.map(str::trim).is_some_and(|s| !s.is_empty());
            if !has_custom && is_aws_rds_host(host) {
                Some(SslOpts::default().with_root_certs(vec![
                    AWS_RDS_GLOBAL_CA_BUNDLE_PEM.as_bytes().to_vec().into(),
                ]))
            } else {
                Some(apply_custom_certs(SslOpts::default()))
            }
        }
    }
}

fn json_to_mysql_value(val: &serde_json::Value) -> Value {
    match val {
        serde_json::Value::Null => Value::NULL,
        serde_json::Value::Bool(b) => Value::Int(i64::from(*b)),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Value::Int(i)
            } else if let Some(u) = n.as_u64() {
                Value::UInt(u)
            } else if let Some(f) = n.as_f64() {
                Value::Double(f)
            } else {
                Value::Bytes(n.to_string().into_bytes())
            }
        }
        serde_json::Value::String(s) => Value::Bytes(s.as_bytes().to_vec()),
        other => Value::Bytes(other.to_string().into_bytes()),
    }
}

fn encode_mysql_row(
    row: Row,
    columns: &[mysql_async::Column],
    format: RowFormat,
) -> serde_json::Value {
    let values = row.unwrap();
    match format {
        RowFormat::Objects => {
            let mut obj = serde_json::Map::with_capacity(columns.len());
            for (idx, val) in values.into_iter().enumerate() {
                let col = &columns[idx];
                obj.insert(
                    col.name_str().into_owned(),
                    mysql_value_to_json(val, col.column_type(), col.flags()),
                );
            }
            serde_json::Value::Object(obj)
        }
        RowFormat::Arrays => {
            let arr = values
                .into_iter()
                .enumerate()
                .map(|(idx, val)| {
                    let col = &columns[idx];
                    mysql_value_to_json(val, col.column_type(), col.flags())
                })
                .collect();
            serde_json::Value::Array(arr)
        }
    }
}

fn mysql_value_to_json(val: Value, col_type: ColumnType, flags: ColumnFlags) -> serde_json::Value {
    match val {
        Value::NULL => serde_json::Value::Null,
        Value::Int(i) => serde_json::json!(i),
        Value::UInt(u) => serde_json::json!(u),
        Value::Float(f) => serde_json::json!(f),
        Value::Double(d) => serde_json::json!(d),
        Value::Bytes(bytes) => {
            if col_type == ColumnType::MYSQL_TYPE_JSON
                && let Ok(parsed) = serde_json::from_slice(&bytes)
            {
                return parsed;
            }
            if flags.contains(ColumnFlags::BINARY_FLAG) && !is_textual_mysql_type(col_type) {
                return serde_json::Value::String(BASE64_STD.encode(bytes));
            }
            match String::from_utf8(bytes) {
                Ok(s) => serde_json::Value::String(s),
                Err(err) => serde_json::Value::String(BASE64_STD.encode(err.into_bytes())),
            }
        }
        Value::Date(y, m, d, hh, mm, ss, us) => {
            let formatted = if (hh, mm, ss, us) == (0, 0, 0, 0) {
                format!("{y:04}-{m:02}-{d:02}")
            } else if us == 0 {
                format!("{y:04}-{m:02}-{d:02} {hh:02}:{mm:02}:{ss:02}")
            } else {
                format!("{y:04}-{m:02}-{d:02} {hh:02}:{mm:02}:{ss:02}.{us:06}")
            };
            serde_json::Value::String(formatted)
        }
        Value::Time(neg, days, hh, mm, ss, us) => {
            let sign = if neg { "-" } else { "" };
            let total_hours = days.saturating_mul(24).saturating_add(u32::from(hh));
            let formatted = if us == 0 {
                format!("{sign}{total_hours:02}:{mm:02}:{ss:02}")
            } else {
                format!("{sign}{total_hours:02}:{mm:02}:{ss:02}.{us:06}")
            };
            serde_json::Value::String(formatted)
        }
    }
}

fn is_textual_mysql_type(col_type: ColumnType) -> bool {
    matches!(
        col_type,
        ColumnType::MYSQL_TYPE_DECIMAL
            | ColumnType::MYSQL_TYPE_NEWDECIMAL
            | ColumnType::MYSQL_TYPE_VARCHAR
            | ColumnType::MYSQL_TYPE_VAR_STRING
            | ColumnType::MYSQL_TYPE_STRING
            | ColumnType::MYSQL_TYPE_ENUM
            | ColumnType::MYSQL_TYPE_SET
    )
}

fn map_mysql_error(err: mysql_async::Error) -> HandlerError {
    match err {
        mysql_async::Error::Server(srv) => {
            let status = match srv.code {
                1142 | 1143 | 1227 | 1792 => StatusCode::FORBIDDEN,
                1317 | 3024 | 1969 => StatusCode::GATEWAY_TIMEOUT,
                1054 | 1062 | 1064 | 1146 | 1216 | 1451 | 1452 => StatusCode::BAD_REQUEST,
                _ => StatusCode::BAD_GATEWAY,
            };
            let code = match srv.code {
                1792 => "read_only_violation",
                1317 | 3024 | 1969 => "query_cancelled",
                _ => "mysql_query_error",
            };
            HandlerError::new(
                status,
                code,
                format!("[{} / {}] {}", srv.code, srv.state, srv.message),
            )
        }
        other => HandlerError::new(
            StatusCode::BAD_GATEWAY,
            "mysql_upstream_error",
            format!("mysql error: {}", format_error_chain(&other)),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_cfg() -> MysqlSourceConfig {
        MysqlSourceConfig {
            host: "127.0.0.1".to_owned(),
            port: 3306,
            database: "app".to_owned(),
            username: Some("reader".to_owned()),
            ssl_mode: DbSslMode::Require,
            ca_cert_pem: None,
            read_only: false,
            statement_timeout_ms: 5_000,
            connect_timeout_ms: 5_000,
            max_rows: 100,
            max_response_bytes: 1024 * 1024,
        }
    }

    #[test]
    fn validates_mysql_config_and_ssl_modes() {
        assert!(valid_cfg().validate().is_ok());

        let mut bad_host = valid_cfg();
        bad_host.host = "  ".to_owned();
        assert!(bad_host.validate().is_err());

        let mut bad_pem = valid_cfg();
        bad_pem.ca_cert_pem = Some("NOT A PEM".to_owned());
        assert!(bad_pem.validate().is_err());

        // H6: IMDS host rejected; ca_cert_pem invalid under Disable/Require; VerifyCa needs ca_cert_pem.
        let mut imds_host = valid_cfg();
        imds_host.host = "169.254.169.254".to_owned();
        assert!(imds_host.validate().is_err());

        let mut private_host = valid_cfg();
        private_host.host = "10.0.0.1".to_owned();
        assert!(private_host.validate().is_ok());
        assert!(private_host.validate_with_policy(true).is_err());

        let mut ca_on_require = valid_cfg();
        ca_on_require.ssl_mode = DbSslMode::Require;
        ca_on_require.ca_cert_pem =
            Some("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n".to_owned());
        assert!(ca_on_require.validate().is_err());

        let mut verify_ca_missing = valid_cfg();
        verify_ca_missing.ssl_mode = DbSslMode::VerifyCa;
        verify_ca_missing.ca_cert_pem = None;
        assert!(verify_ca_missing.validate().is_err());

        assert!(build_mysql_ssl_opts(DbSslMode::Disable, None, "127.0.0.1").is_none());
        assert!(build_mysql_ssl_opts(DbSslMode::Require, None, "127.0.0.1").is_some());
        assert!(build_mysql_ssl_opts(DbSslMode::VerifyCa, None, "127.0.0.1").is_some());
        assert!(build_mysql_ssl_opts(DbSslMode::VerifyFull, None, "127.0.0.1").is_some());
        assert!(
            build_mysql_ssl_opts(
                DbSslMode::VerifyFull,
                None,
                "my-dw.abc123.us-east-1.rds.amazonaws.com"
            )
            .is_some()
        );
    }

    #[test]
    fn converts_json_and_mysql_values_round_trip() {
        assert_eq!(json_to_mysql_value(&serde_json::Value::Null), Value::NULL);
        assert_eq!(json_to_mysql_value(&serde_json::json!(true)), Value::Int(1));
        assert_eq!(
            json_to_mysql_value(&serde_json::json!(-42)),
            Value::Int(-42)
        );
        assert_eq!(
            json_to_mysql_value(&serde_json::json!("abc")),
            Value::Bytes(b"abc".to_vec())
        );

        let dt = Value::Date(2026, 12, 7, 17, 30, 5, 0);
        assert_eq!(
            mysql_value_to_json(dt, ColumnType::MYSQL_TYPE_DATETIME, ColumnFlags::empty()),
            serde_json::json!("2026-12-07 17:30:05")
        );
        let tm = Value::Time(true, 1, 2, 3, 4, 0);
        assert_eq!(
            mysql_value_to_json(tm, ColumnType::MYSQL_TYPE_TIME, ColumnFlags::empty()),
            serde_json::json!("-26:03:04")
        );
        let blob = Value::Bytes(vec![0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(
            mysql_value_to_json(blob, ColumnType::MYSQL_TYPE_BLOB, ColumnFlags::BINARY_FLAG),
            serde_json::json!("3q2+7w==")
        );
    }
}
