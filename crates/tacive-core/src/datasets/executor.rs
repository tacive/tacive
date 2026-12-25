//! Feature-gated Apache DataFusion query executor behind a clean [`DatasetQueryExecutor`] trait.
//!
//! Runs queries inside sandboxed ephemeral `SessionContext` instances on a dedicated compute
//! Tokio runtime, guarded by a node-global concurrency semaphore, [`BoundedSpillMemoryPool`],
//! `sql_policy.rs` read-only validation, bound parameters (`$1` / `?`), timeouts, row/byte
//! caps, abortable cancellation, and JSON or streaming RFC 4180 CSV output.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use axum::body::Body;
use bytes::Bytes;
use datafusion::arrow::csv::WriterBuilder as CsvWriterBuilder;
use datafusion::arrow::datatypes::SchemaRef;
use datafusion::arrow::record_batch::RecordBatch;
use datafusion::catalog::MemTable;
use datafusion::common::{DataFusionError, ParamValues, ScalarValue};
use datafusion::execution::disk_manager::{DiskManagerBuilder, DiskManagerMode};
use datafusion::execution::runtime_env::RuntimeEnvBuilder;
use datafusion::prelude::{ParquetReadOptions, SQLOptions, SessionConfig, SessionContext};
use futures_util::{Stream, StreamExt};
use http::{HeaderMap, HeaderValue, StatusCode, header};
use serde::{Deserialize, Serialize};
use tacive_sdk::HandlerError;
use thiserror::Error;
use tokio::runtime::{Builder as RuntimeBuilder, Runtime};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio::task::AbortHandle;
use uuid::Uuid;

use crate::datasets::ingest::{
    DEFAULT_MAX_INGEST_ROWS, DEFAULT_MAX_PARQUET_UNCOMPRESSED_BYTES, DatasetColumnMeta,
    DatasetColumnType, DatasetIngestError, arrow_cell_to_json, load_union_parquet_files,
    schema_to_column_meta, validate_parquet_file_uncompressed_safety,
};
use crate::datasets::memory::{
    BoundedSpillMemoryPool, DEFAULT_NODE_MEMORY_CEILING_BYTES, DEFAULT_PER_QUERY_MEMORY_BYTES,
    NodeMemoryLedger, is_memory_limit_error,
};
use crate::handlers::db::{RowFormat, json_encoded_len};
use crate::handlers::sql_policy::{SqlAnalysis, SqlDialectKind, analyze_sql};

/// Default node-global concurrent DataFusion query limit.
pub const DEFAULT_DATAFUSION_MAX_CONCURRENT: usize = 4;
/// Default query execution timeout (15 seconds).
pub const DEFAULT_DATASET_QUERY_TIMEOUT_MS: u64 = 15_000;
/// Default row limit when caller does not specify `max_rows`.
pub const DEFAULT_DATASET_MAX_ROWS: usize = 1_000;
/// Hard upper row limit per single analytical query.
pub const HARD_MAX_DATASET_ROWS: usize = 10_000;
/// Default JSON payload byte cap per query response (4 MiB).
pub const DEFAULT_DATASET_MAX_RESULT_BYTES: usize = 4 * 1024 * 1024;
/// Bounded backpressure channel capacity for streaming CSV chunks.
const CSV_STREAM_CHANNEL_CAPACITY: usize = 8;

/// Runtime resource caps for [`InProcessDatasetExecutor`].
#[derive(Debug, Clone)]
pub struct DatasetEngineConfig {
    pub max_concurrent_queries: usize,
    pub per_query_memory_bytes: usize,
    pub node_memory_ceiling_bytes: usize,
    pub spill_dir: PathBuf,
    pub default_timeout_ms: u64,
    pub default_max_rows: usize,
    pub hard_max_rows: usize,
    pub max_result_bytes: usize,
    pub max_parquet_uncompressed_bytes: u64,
    pub compute_threads: usize,
}

impl Default for DatasetEngineConfig {
    fn default() -> Self {
        let compute_threads = std::thread::available_parallelism()
            .map(|n| n.get().clamp(2, 4))
            .unwrap_or(2);
        Self {
            max_concurrent_queries: DEFAULT_DATAFUSION_MAX_CONCURRENT,
            per_query_memory_bytes: DEFAULT_PER_QUERY_MEMORY_BYTES,
            node_memory_ceiling_bytes: DEFAULT_NODE_MEMORY_CEILING_BYTES,
            spill_dir: std::env::temp_dir().join("tacive-datafusion-spill"),
            default_timeout_ms: DEFAULT_DATASET_QUERY_TIMEOUT_MS,
            default_max_rows: DEFAULT_DATASET_MAX_ROWS,
            hard_max_rows: HARD_MAX_DATASET_ROWS,
            max_result_bytes: DEFAULT_DATASET_MAX_RESULT_BYTES,
            max_parquet_uncompressed_bytes: DEFAULT_MAX_PARQUET_UNCOMPRESSED_BYTES,
            compute_threads,
        }
    }
}

impl DatasetEngineConfig {
    /// Builds a config reading optional `DATAFUSION_*` environment overrides.
    pub fn from_env() -> Self {
        let mut cfg = Self::default();
        if let Some(v) = parse_env_usize("DATAFUSION_MAX_CONCURRENT") {
            cfg.max_concurrent_queries = v.clamp(1, 32);
        }
        if let Some(v) = parse_env_usize("DATAFUSION_PER_QUERY_MEMORY_BYTES") {
            cfg.per_query_memory_bytes = v.max(1024 * 1024);
        }
        if let Some(v) = parse_env_usize("DATAFUSION_NODE_MEMORY_CEILING_BYTES") {
            cfg.node_memory_ceiling_bytes = v.max(cfg.per_query_memory_bytes);
        }
        if let Ok(dir) = std::env::var("DATAFUSION_SPILL_DIR")
            && !dir.trim().is_empty()
        {
            cfg.spill_dir = PathBuf::from(dir.trim());
        }
        if let Some(v) = parse_env_usize("DATAFUSION_COMPUTE_THREADS") {
            cfg.compute_threads = v.clamp(1, 16);
        }
        cfg
    }
}

/// Backing data for a single registered table in an ephemeral DataFusion session.
#[derive(Debug, Clone)]
pub enum DatasetTableSource {
    /// Single Parquet file on local disk (e.g., from [`crate::datasets::DatasetDiskCache`]).
    ParquetFile(PathBuf),
    /// One or more Parquet files unioned with schema-drift alignment (missing columns → `NULL`).
    ParquetFiles {
        paths: Vec<PathBuf>,
        column_type_overrides: BTreeMap<String, DatasetColumnType>,
    },
    /// Pre-materialized Arrow batches (e.g., in-memory views or tests).
    InMemory {
        schema: SchemaRef,
        batches: Vec<RecordBatch>,
    },
}

/// Named table registered into an ephemeral query session.
#[derive(Debug, Clone)]
pub struct DatasetTableSpec {
    pub name: String,
    pub source: DatasetTableSource,
}

impl DatasetTableSpec {
    pub fn parquet_file(name: impl Into<String>, path: impl Into<PathBuf>) -> Self {
        Self {
            name: name.into(),
            source: DatasetTableSource::ParquetFile(path.into()),
        }
    }

    pub fn parquet_files(
        name: impl Into<String>,
        paths: Vec<PathBuf>,
        column_type_overrides: BTreeMap<String, DatasetColumnType>,
    ) -> Self {
        Self {
            name: name.into(),
            source: DatasetTableSource::ParquetFiles {
                paths,
                column_type_overrides,
            },
        }
    }

    pub fn in_memory(
        name: impl Into<String>,
        schema: SchemaRef,
        batches: Vec<RecordBatch>,
    ) -> Self {
        Self {
            name: name.into(),
            source: DatasetTableSource::InMemory { schema, batches },
        }
    }
}

/// Input parameters for a single analytical SQL execution.
#[derive(Debug, Clone)]
pub struct DatasetQueryRequest {
    pub sql: String,
    pub params: Vec<serde_json::Value>,
    pub tables: Vec<DatasetTableSpec>,
    pub max_rows: Option<usize>,
    pub timeout_ms: Option<u64>,
    pub row_format: RowFormat,
    pub query_id: Option<String>,
}

/// Uniform JSON response envelope matching Postgres and MySQL handlers.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DatasetQueryResult {
    pub columns: Vec<DatasetColumnMeta>,
    pub rows: Vec<serde_json::Value>,
    pub row_count: usize,
    pub truncated: bool,
    pub elapsed_ms: u64,
}

/// Streaming RFC 4180 CSV byte stream yielded by [`DatasetQueryExecutor::execute_csv_stream`].
pub type DatasetCsvStream =
    Pin<Box<dyn Stream<Item = Result<Bytes, DatasetQueryError>> + Send + 'static>>;

/// Structured error returned by [`DatasetQueryExecutor`].
#[derive(Debug, Error)]
pub enum DatasetQueryError {
    #[error("invalid query request: {0}")]
    InvalidRequest(String),
    #[error("query blocked: {0}")]
    ReadOnlyViolation(String),
    #[error("query `{query_id}` is already active")]
    DuplicateQueryId { query_id: String },
    #[error("query timed out after {timeout_ms}ms")]
    Timeout { timeout_ms: u64 },
    #[error("query was cancelled")]
    Cancelled,
    #[error("query memory limit exceeded: {0}")]
    MemoryLimitExceeded(String),
    #[error("dataset ingest/table preparation failed: {0}")]
    TableLoad(#[from] DatasetIngestError),
    #[error("query execution failed: {0}")]
    Execution(String),
}

impl DatasetQueryError {
    /// Converts a dataset engine error into a safe HTTP [`HandlerError`] without leaking
    /// internal paths or runtime details.
    pub fn into_handler_error(self) -> HandlerError {
        match self {
            Self::InvalidRequest(msg) => {
                HandlerError::new(StatusCode::BAD_REQUEST, "invalid_request", msg)
            }
            Self::ReadOnlyViolation(msg) => {
                HandlerError::new(StatusCode::FORBIDDEN, "read_only_violation", msg)
            }
            Self::DuplicateQueryId { query_id } => HandlerError::new(
                StatusCode::CONFLICT,
                "duplicate_query_id",
                format!("query `{query_id}` is already active"),
            ),
            Self::Timeout { timeout_ms } => HandlerError::new(
                StatusCode::GATEWAY_TIMEOUT,
                "query_timeout",
                format!("analytical SQL query timed out after {timeout_ms}ms"),
            ),
            Self::Cancelled => HandlerError::new(
                StatusCode::from_u16(499).unwrap_or(StatusCode::BAD_REQUEST),
                "query_cancelled",
                "analytical SQL query was cancelled",
            ),
            Self::MemoryLimitExceeded(_) => HandlerError::new(
                StatusCode::INSUFFICIENT_STORAGE,
                "query_memory_limit",
                "query exceeded memory budget; add a filter or tighter LIMIT",
            ),
            Self::TableLoad(err) => {
                let status = match &err {
                    DatasetIngestError::InputTooLarge { .. }
                    | DatasetIngestError::XlsxSafetyViolation { .. }
                    | DatasetIngestError::ParquetTooLargeUncompressed { .. }
                    | DatasetIngestError::RowLimitExceeded { .. } => StatusCode::PAYLOAD_TOO_LARGE,
                    _ => StatusCode::BAD_REQUEST,
                };
                HandlerError::new(
                    status,
                    "dataset_load_error",
                    sanitize_query_error_message(&err.to_string()),
                )
            }
            Self::Execution(msg) => HandlerError::new(
                StatusCode::BAD_REQUEST,
                "query_execution_error",
                sanitize_query_error_message(&msg),
            ),
        }
    }
}

fn sanitize_query_error_message(raw: &str) -> String {
    let mut cleaned = String::with_capacity(raw.len());
    for token in raw.split_inclusive(char::is_whitespace) {
        let trimmed = token.trim_end();
        let ws = &token[trimmed.len()..];
        let looks_like_internal_path = trimmed.contains("/tmp/")
            || trimmed.contains("/var/")
            || trimmed.contains("tacive-dataset-cache")
            || trimmed.contains("tacive-datafusion-spill")
            || (trimmed.starts_with('/') && trimmed.ends_with(".parquet"));
        if looks_like_internal_path {
            cleaned.push_str("<dataset>");
            cleaned.push_str(ws);
        } else {
            cleaned.push_str(token);
        }
    }
    cleaned
}

/// Abstraction over dataset SQL execution (in-process now, sidecar-extractable later).
#[async_trait]
pub trait DatasetQueryExecutor: Send + Sync {
    async fn execute_json(
        &self,
        request: DatasetQueryRequest,
    ) -> Result<DatasetQueryResult, DatasetQueryError>;

    async fn execute_csv_stream(
        &self,
        request: DatasetQueryRequest,
    ) -> Result<DatasetCsvStream, DatasetQueryError>;

    async fn cancel(&self, query_id: &str) -> bool;
}

/// Validates and analyzes a dataset SQL statement using `sql_policy.rs`, normalizing `?`
/// placeholders into `$1, $2, ...` and rejecting any non-read-only SQL.
pub fn analyze_dataset_sql(raw_sql: &str) -> Result<(String, SqlAnalysis), DatasetQueryError> {
    let normalized_sql = normalize_positional_placeholders(raw_sql);
    let analysis = analyze_sql(SqlDialectKind::Postgres, &normalized_sql, "default")
        .map_err(|e| DatasetQueryError::InvalidRequest(e.message))?;

    if !analysis.parsed {
        return Err(DatasetQueryError::InvalidRequest(
            "SQL query could not be parsed as valid read-only SQL".to_owned(),
        ));
    }

    if !analysis.is_read_only
        || !matches!(analysis.operation.as_str(), "select" | "values" | "explain")
    {
        return Err(DatasetQueryError::ReadOnlyViolation(format!(
            "operation `{}` is not permitted on analytical dataset sources; only SELECT, CTE, VALUES, and EXPLAIN queries are allowed",
            analysis.operation
        )));
    }

    Ok((normalized_sql, analysis))
}

/// Returns `true` when the caller's HTTP `Accept` header requests `text/csv`.
pub fn wants_csv_response(headers: &HeaderMap) -> bool {
    headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .map(|accept| {
            accept.split(',').any(|part| {
                part.split(';')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .eq_ignore_ascii_case("text/csv")
            })
        })
        .unwrap_or(false)
}

/// Builds a streaming HTTP `200 OK` `text/csv` response from a [`DatasetCsvStream`].
pub fn csv_stream_http_response(
    stream: DatasetCsvStream,
    filename: Option<&str>,
) -> http::Response<Body> {
    let body = Body::from_stream(
        stream.map(|item| item.map_err(|e| std::io::Error::other(e.to_string()))),
    );
    let mut builder = http::Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/csv; charset=utf-8")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(header::CACHE_CONTROL, "no-store");
    if let Some(name) = filename {
        let safe: String = name
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
            .collect();
        if !safe.is_empty()
            && let Ok(val) = HeaderValue::from_str(&format!("attachment; filename=\"{safe}\""))
        {
            builder = builder.header(header::CONTENT_DISPOSITION, val);
        }
    }
    builder
        .body(body)
        .unwrap_or_else(|_| http::Response::new(Body::empty()))
}

/// In-process DataFusion executor with dedicated compute runtime, node semaphore,
/// on-demand bounded spillable memory, and abortable cancellation.
pub struct InProcessDatasetExecutor {
    config: DatasetEngineConfig,
    semaphore: Arc<Semaphore>,
    memory_ledger: Arc<NodeMemoryLedger>,
    compute_runtime: Option<Runtime>,
    active_queries: Arc<Mutex<HashMap<String, (u64, AbortHandle)>>>,
    next_run_id: AtomicU64,
}

impl Drop for InProcessDatasetExecutor {
    fn drop(&mut self) {
        if let Some(rt) = self.compute_runtime.take() {
            rt.shutdown_background();
        }
    }
}

impl InProcessDatasetExecutor {
    pub fn new(config: DatasetEngineConfig) -> Result<Self, DatasetQueryError> {
        let max_concurrent = config.max_concurrent_queries.clamp(1, 32);
        std::fs::create_dir_all(&config.spill_dir).map_err(|e| {
            DatasetQueryError::Execution(format!("failed creating DataFusion spill dir: {e}"))
        })?;

        let compute_runtime = RuntimeBuilder::new_multi_thread()
            .worker_threads(config.compute_threads.clamp(1, 16))
            .thread_name("tacive-df-compute")
            .enable_all()
            .build()
            .map_err(|e| {
                DatasetQueryError::Execution(format!(
                    "failed initializing DataFusion compute runtime: {e}"
                ))
            })?;

        Ok(Self {
            semaphore: Arc::new(Semaphore::new(max_concurrent)),
            memory_ledger: Arc::new(NodeMemoryLedger::new(config.node_memory_ceiling_bytes)),
            compute_runtime: Some(compute_runtime),
            active_queries: Arc::new(Mutex::new(HashMap::new())),
            next_run_id: AtomicU64::new(1),
            config,
        })
    }

    fn runtime(&self) -> &Runtime {
        self.compute_runtime
            .as_ref()
            .expect("compute runtime is alive until Drop")
    }

    pub fn config(&self) -> &DatasetEngineConfig {
        &self.config
    }

    /// Live memory bytes currently reserved across all active DataFusion queries (`0` when idle).
    pub fn active_reserved_memory_bytes(&self) -> usize {
        self.memory_ledger.reserved_bytes()
    }

    /// Peak observed memory bytes reserved across concurrent queries since executor creation.
    pub fn peak_reserved_memory_bytes(&self) -> usize {
        self.memory_ledger.peak_reserved_bytes()
    }

    /// Number of currently available concurrency slots in the node-global semaphore.
    pub fn available_concurrency_permits(&self) -> usize {
        self.semaphore.available_permits()
    }

    /// Number of currently active cancellable queries tracked by `query_id`.
    pub fn active_query_count(&self) -> usize {
        self.active_queries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }
}

#[async_trait]
impl DatasetQueryExecutor for InProcessDatasetExecutor {
    async fn execute_json(
        &self,
        request: DatasetQueryRequest,
    ) -> Result<DatasetQueryResult, DatasetQueryError> {
        let (normalized_sql, _) = analyze_dataset_sql(&request.sql)?;
        let timeout_ms = request
            .timeout_ms
            .unwrap_or(self.config.default_timeout_ms)
            .max(100);
        let max_rows = request
            .max_rows
            .unwrap_or(self.config.default_max_rows)
            .clamp(1, self.config.hard_max_rows);
        let max_result_bytes = self.config.max_result_bytes;
        let row_format = request.row_format;
        let query_id = request.query_id.clone();

        let started = Instant::now();
        let permit = tokio::time::timeout(
            Duration::from_millis(timeout_ms),
            Arc::clone(&self.semaphore).acquire_owned(),
        )
        .await
        .map_err(|_| DatasetQueryError::Timeout { timeout_ms })?
        .map_err(|_| DatasetQueryError::Cancelled)?;

        let config = self.config.clone();
        let ledger = Arc::clone(&self.memory_ledger);
        let tables = request.tables;
        let params = request.params;
        let run_id = self.next_run_id.fetch_add(1, Ordering::Relaxed);

        let handle = self.runtime().spawn(async move {
            let _permit = permit;
            run_json_query_on_compute(
                config,
                ledger,
                normalized_sql,
                params,
                tables,
                max_rows,
                max_result_bytes,
                row_format,
                started,
            )
            .await
        });

        let abort_handle = handle.abort_handle();
        let _cancel_guard = register_active_query(
            Arc::clone(&self.active_queries),
            query_id,
            run_id,
            abort_handle.clone(),
        )?;
        let abort_on_drop = AbortOnDrop(Some(abort_handle));

        let remaining = Duration::from_millis(timeout_ms).saturating_sub(started.elapsed());
        let joined = tokio::time::timeout(remaining, handle).await;
        match joined {
            Err(_) => {
                // Dropping `abort_on_drop` immediately aborts the compute task.
                drop(abort_on_drop);
                Err(DatasetQueryError::Timeout { timeout_ms })
            }
            Ok(Err(join_err)) => {
                drop(abort_on_drop);
                if join_err.is_cancelled() {
                    Err(DatasetQueryError::Cancelled)
                } else {
                    Err(DatasetQueryError::Execution(format!(
                        "query task failed: {join_err}"
                    )))
                }
            }
            Ok(Ok(res)) => {
                abort_on_drop.disarm();
                res
            }
        }
    }

    async fn execute_csv_stream(
        &self,
        request: DatasetQueryRequest,
    ) -> Result<DatasetCsvStream, DatasetQueryError> {
        let (normalized_sql, _) = analyze_dataset_sql(&request.sql)?;
        let timeout_ms = request
            .timeout_ms
            .unwrap_or(self.config.default_timeout_ms)
            .max(100);
        let max_rows = request
            .max_rows
            .unwrap_or(self.config.hard_max_rows)
            .clamp(1, self.config.hard_max_rows);
        let query_id = request.query_id.clone();

        let started = Instant::now();
        let permit = tokio::time::timeout(
            Duration::from_millis(timeout_ms),
            Arc::clone(&self.semaphore).acquire_owned(),
        )
        .await
        .map_err(|_| DatasetQueryError::Timeout { timeout_ms })?
        .map_err(|_| DatasetQueryError::Cancelled)?;

        let (tx, rx) =
            mpsc::channel::<Result<Bytes, DatasetQueryError>>(CSV_STREAM_CHANNEL_CAPACITY);
        let config = self.config.clone();
        let ledger = Arc::clone(&self.memory_ledger);
        let tables = request.tables;
        let params = request.params;
        let active_queries = Arc::clone(&self.active_queries);
        let query_id_clone = query_id.clone();
        let run_id = self.next_run_id.fetch_add(1, Ordering::Relaxed);

        let handle = self.runtime().spawn(async move {
            let _permit = permit;
            let deadline = started + Duration::from_millis(timeout_ms);
            let run_res = tokio::time::timeout_at(
                tokio::time::Instant::from_std(deadline),
                stream_csv_query_on_compute(
                    config,
                    ledger,
                    normalized_sql,
                    params,
                    tables,
                    max_rows,
                    tx.clone(),
                ),
            )
            .await;

            match run_res {
                Err(_) => {
                    let _ = tx
                        .send(Err(DatasetQueryError::Timeout { timeout_ms }))
                        .await;
                }
                Ok(Err(err)) => {
                    let _ = tx.send(Err(err)).await;
                }
                Ok(Ok(())) => {}
            }

            if let Some(qid) = query_id_clone {
                remove_active_query_if_matching(&active_queries, &qid, run_id);
            }
        });

        let abort_handle = handle.abort_handle();
        let cancel_guard = register_active_query(
            Arc::clone(&self.active_queries),
            query_id,
            run_id,
            abort_handle.clone(),
        )?;

        Ok(Box::pin(CsvChannelStream {
            rx,
            _abort: AbortOnDrop(Some(abort_handle)),
            _cancel_guard: cancel_guard,
        }))
    }

    async fn cancel(&self, query_id: &str) -> bool {
        let handle = {
            let mut map = self
                .active_queries
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            map.remove(query_id).map(|(_, abort)| abort)
        };
        if let Some(abort) = handle {
            abort.abort();
            true
        } else {
            false
        }
    }
}

struct CsvChannelStream {
    rx: mpsc::Receiver<Result<Bytes, DatasetQueryError>>,
    _abort: AbortOnDrop,
    _cancel_guard: Option<ActiveQueryGuard>,
}

impl Stream for CsvChannelStream {
    type Item = Result<Bytes, DatasetQueryError>;

    fn poll_next(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        self.rx.poll_recv(cx)
    }
}

struct AbortOnDrop(Option<AbortHandle>);

impl AbortOnDrop {
    fn disarm(mut self) {
        self.0 = None;
    }
}

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
        }
    }
}

struct ActiveQueryGuard {
    active: Arc<Mutex<HashMap<String, (u64, AbortHandle)>>>,
    query_id: String,
    run_id: u64,
}

impl Drop for ActiveQueryGuard {
    fn drop(&mut self) {
        remove_active_query_if_matching(&self.active, &self.query_id, self.run_id);
    }
}

fn remove_active_query_if_matching(
    active: &Mutex<HashMap<String, (u64, AbortHandle)>>,
    query_id: &str,
    run_id: u64,
) {
    if let Ok(mut map) = active.lock()
        && map.get(query_id).is_some_and(|(id, _)| *id == run_id)
    {
        map.remove(query_id);
    }
}

fn register_active_query(
    active: Arc<Mutex<HashMap<String, (u64, AbortHandle)>>>,
    query_id: Option<String>,
    run_id: u64,
    abort_handle: AbortHandle,
) -> Result<Option<ActiveQueryGuard>, DatasetQueryError> {
    let Some(qid) = query_id else {
        return Ok(None);
    };
    let mut map = active.lock().unwrap_or_else(|e| e.into_inner());
    if map.contains_key(&qid) {
        abort_handle.abort();
        return Err(DatasetQueryError::DuplicateQueryId { query_id: qid });
    }
    map.insert(qid.clone(), (run_id, abort_handle));
    Ok(Some(ActiveQueryGuard {
        active: Arc::clone(&active),
        query_id: qid,
        run_id,
    }))
}

struct TempSpillDirGuard(PathBuf);

impl Drop for TempSpillDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Returns `(TempSpillDirGuard, SessionContext)` in that exact order so callers destructuring
/// `let (_spill_guard, ctx) = ...` drop `ctx` (closing all spill files) BEFORE `_spill_guard`
/// removes the temporary spill directory.
async fn build_ephemeral_session(
    config: &DatasetEngineConfig,
    ledger: Arc<NodeMemoryLedger>,
    tables: Vec<DatasetTableSpec>,
) -> Result<(TempSpillDirGuard, SessionContext), DatasetQueryError> {
    let query_spill_dir = config.spill_dir.join(format!("q-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&query_spill_dir).map_err(|e| {
        DatasetQueryError::Execution(format!("failed creating ephemeral spill dir: {e}"))
    })?;
    let spill_guard = TempSpillDirGuard(query_spill_dir.clone());

    let memory_pool = Arc::new(BoundedSpillMemoryPool::new(
        config.per_query_memory_bytes,
        ledger,
    ));
    let disk_manager = DiskManagerBuilder::default()
        .with_mode(DiskManagerMode::Directories(vec![query_spill_dir]));
    let runtime_env = RuntimeEnvBuilder::new()
        .with_memory_pool(memory_pool)
        .with_disk_manager_builder(disk_manager)
        .build_arc()
        .map_err(map_datafusion_error)?;

    // Disable information_schema and URL table auto-registration so queries can ONLY
    // inspect tables explicitly registered below. Scale external-sort spill reservation
    // proportionally so queries spill cleanly inside tight per-query budgets.
    let sort_spill_reservation =
        (config.per_query_memory_bytes / 8).clamp(256 * 1024, 4 * 1024 * 1024);
    let mut session_cfg = SessionConfig::new()
        .with_target_partitions(config.compute_threads.min(2))
        .with_information_schema(false);
    session_cfg
        .options_mut()
        .execution
        .sort_spill_reservation_bytes = sort_spill_reservation;
    let ctx = SessionContext::new_with_config_rt(session_cfg, runtime_env);

    for spec in tables {
        register_table_spec(&ctx, spec, config.max_parquet_uncompressed_bytes).await?;
    }

    Ok((spill_guard, ctx))
}

async fn register_table_spec(
    ctx: &SessionContext,
    spec: DatasetTableSpec,
    max_uncompressed_bytes: u64,
) -> Result<(), DatasetQueryError> {
    let table_name = spec.name.trim().to_owned();
    if table_name.is_empty() {
        return Err(DatasetQueryError::InvalidRequest(
            "dataset table name cannot be empty".to_owned(),
        ));
    }

    match spec.source {
        DatasetTableSource::ParquetFile(path) => {
            validate_parquet_file_uncompressed_safety(
                &path,
                max_uncompressed_bytes,
                DEFAULT_MAX_INGEST_ROWS,
            )?;
            let path_str = path.to_str().ok_or_else(|| {
                DatasetQueryError::InvalidRequest(
                    "dataset file path must be valid UTF-8".to_owned(),
                )
            })?;
            ctx.register_parquet(&table_name, path_str, ParquetReadOptions::default())
                .await
                .map_err(map_datafusion_error)?;
        }
        DatasetTableSource::ParquetFiles {
            paths,
            column_type_overrides,
        } => {
            if paths.is_empty() {
                return Err(DatasetQueryError::InvalidRequest(format!(
                    "table `{table_name}` has no backing Parquet files"
                )));
            }
            if paths.len() == 1 && column_type_overrides.is_empty() {
                let path = &paths[0];
                validate_parquet_file_uncompressed_safety(
                    path,
                    max_uncompressed_bytes,
                    DEFAULT_MAX_INGEST_ROWS,
                )?;
                let path_str = path.to_str().ok_or_else(|| {
                    DatasetQueryError::InvalidRequest(
                        "dataset file path must be valid UTF-8".to_owned(),
                    )
                })?;
                ctx.register_parquet(&table_name, path_str, ParquetReadOptions::default())
                    .await
                    .map_err(map_datafusion_error)?;
            } else {
                let (schema, batches) = load_union_parquet_files(
                    &paths,
                    &column_type_overrides,
                    max_uncompressed_bytes,
                    DEFAULT_MAX_INGEST_ROWS,
                )?;
                let table =
                    MemTable::try_new(schema, vec![batches]).map_err(map_datafusion_error)?;
                ctx.register_table(table_name.as_str(), Arc::new(table))
                    .map_err(map_datafusion_error)?;
            }
        }
        DatasetTableSource::InMemory { schema, batches } => {
            let table = MemTable::try_new(schema, vec![batches]).map_err(map_datafusion_error)?;
            ctx.register_table(table_name.as_str(), Arc::new(table))
                .map_err(map_datafusion_error)?;
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_json_query_on_compute(
    config: DatasetEngineConfig,
    ledger: Arc<NodeMemoryLedger>,
    sql: String,
    params: Vec<serde_json::Value>,
    tables: Vec<DatasetTableSpec>,
    max_rows: usize,
    max_result_bytes: usize,
    row_format: RowFormat,
    started: Instant,
) -> Result<DatasetQueryResult, DatasetQueryError> {
    let (_spill_guard, ctx) = build_ephemeral_session(&config, ledger, tables).await?;

    let sql_options = SQLOptions::new()
        .with_allow_ddl(false)
        .with_allow_dml(false)
        .with_allow_statements(false);
    let mut df = ctx
        .sql_with_options(&sql, sql_options)
        .await
        .map_err(map_datafusion_error)?;

    if !params.is_empty() {
        let param_values = json_params_to_datafusion(params);
        df = df
            .with_param_values(param_values)
            .map_err(map_datafusion_error)?;
    }

    let mut stream = df.execute_stream().await.map_err(map_datafusion_error)?;
    let schema = stream.schema();
    let columns = schema_to_column_meta(schema.as_ref());

    let mut rows = Vec::new();
    let mut truncated = false;
    let mut approx_bytes = 0_usize;

    'batches: while let Some(batch_res) = stream.next().await {
        let batch = batch_res.map_err(map_datafusion_error)?;
        for row_idx in 0..batch.num_rows() {
            if rows.len() >= max_rows {
                truncated = true;
                break 'batches;
            }
            let row_val = match row_format {
                RowFormat::Objects => {
                    let mut obj = serde_json::Map::with_capacity(batch.num_columns());
                    for (col_idx, field) in schema.fields().iter().enumerate() {
                        obj.insert(
                            field.name().clone(),
                            arrow_cell_to_json(batch.column(col_idx).as_ref(), row_idx),
                        );
                    }
                    serde_json::Value::Object(obj)
                }
                RowFormat::Arrays => {
                    let mut arr = Vec::with_capacity(batch.num_columns());
                    for col_idx in 0..batch.num_columns() {
                        arr.push(arrow_cell_to_json(batch.column(col_idx).as_ref(), row_idx));
                    }
                    serde_json::Value::Array(arr)
                }
            };
            let row_bytes = json_encoded_len(&row_val).saturating_add(1);
            if !rows.is_empty() && approx_bytes.saturating_add(row_bytes) > max_result_bytes {
                truncated = true;
                break 'batches;
            }
            approx_bytes = approx_bytes.saturating_add(row_bytes);
            rows.push(row_val);
        }
    }

    let row_count = rows.len();
    let elapsed_ms = started.elapsed().as_millis() as u64;
    Ok(DatasetQueryResult {
        columns,
        rows,
        row_count,
        truncated,
        elapsed_ms,
    })
}

async fn stream_csv_query_on_compute(
    config: DatasetEngineConfig,
    ledger: Arc<NodeMemoryLedger>,
    sql: String,
    params: Vec<serde_json::Value>,
    tables: Vec<DatasetTableSpec>,
    max_rows: usize,
    tx: mpsc::Sender<Result<Bytes, DatasetQueryError>>,
) -> Result<(), DatasetQueryError> {
    let (_spill_guard, ctx) = build_ephemeral_session(&config, ledger, tables).await?;

    let sql_options = SQLOptions::new()
        .with_allow_ddl(false)
        .with_allow_dml(false)
        .with_allow_statements(false);
    let mut df = ctx
        .sql_with_options(&sql, sql_options)
        .await
        .map_err(map_datafusion_error)?;

    if !params.is_empty() {
        let param_values = json_params_to_datafusion(params);
        df = df
            .with_param_values(param_values)
            .map_err(map_datafusion_error)?;
    }

    let mut stream = df.execute_stream().await.map_err(map_datafusion_error)?;
    let schema = stream.schema();

    let mut emitted_header = false;
    let mut rows_emitted = 0_usize;

    while let Some(batch_res) = stream.next().await {
        let batch = batch_res.map_err(map_datafusion_error)?;
        if batch.num_rows() == 0 {
            continue;
        }
        let remaining = max_rows.saturating_sub(rows_emitted);
        if remaining == 0 {
            break;
        }
        let slice = if batch.num_rows() > remaining {
            batch.slice(0, remaining)
        } else {
            batch
        };
        rows_emitted = rows_emitted.saturating_add(slice.num_rows());

        let chunk = encode_batch_csv(&slice, !emitted_header)?;
        emitted_header = true;
        if !chunk.is_empty() && tx.send(Ok(chunk)).await.is_err() {
            return Ok(());
        }
        if rows_emitted >= max_rows {
            break;
        }
    }

    // Emit valid header-only RFC 4180 CSV even when the query returned zero rows.
    if !emitted_header {
        let empty_batch = RecordBatch::new_empty(schema);
        let chunk = encode_batch_csv(&empty_batch, true)?;
        if !chunk.is_empty() {
            let _ = tx.send(Ok(chunk)).await;
        }
    }

    Ok(())
}

fn encode_batch_csv(batch: &RecordBatch, write_header: bool) -> Result<Bytes, DatasetQueryError> {
    let mut buf = Vec::new();
    {
        let mut writer = CsvWriterBuilder::new()
            .with_header(write_header)
            .build(&mut buf);
        writer.write(batch).map_err(|e| {
            DatasetQueryError::Execution(format!("failed encoding CSV output batch: {e}"))
        })?;
    }
    Ok(Bytes::from(buf))
}

fn json_params_to_datafusion(params: Vec<serde_json::Value>) -> ParamValues {
    let scalars: Vec<ScalarValue> = params
        .into_iter()
        .map(|val| match val {
            serde_json::Value::Null => ScalarValue::Null,
            serde_json::Value::Bool(b) => ScalarValue::Boolean(Some(b)),
            serde_json::Value::Number(n) => {
                if let Some(i) = n.as_i64() {
                    ScalarValue::Int64(Some(i))
                } else if let Some(u) = n.as_u64() {
                    if let Ok(i) = i64::try_from(u) {
                        ScalarValue::Int64(Some(i))
                    } else {
                        ScalarValue::Float64(Some(u as f64))
                    }
                } else if let Some(f) = n.as_f64() {
                    ScalarValue::Float64(Some(f))
                } else {
                    ScalarValue::Utf8(Some(n.to_string()))
                }
            }
            serde_json::Value::String(s) => ScalarValue::Utf8(Some(s)),
            other => ScalarValue::Utf8(Some(other.to_string())),
        })
        .collect();
    ParamValues::from(scalars)
}

/// Converts unquoted `?` positional placeholders to Postgres/DataFusion `$1, $2, ...`
/// while leaving string literals, quoted identifiers, and comments untouched.
pub fn normalize_positional_placeholders(sql: &str) -> String {
    let bytes = sql.as_bytes();
    let mut out = String::with_capacity(sql.len() + 16);
    let mut idx = 0_usize;
    let mut param_num = 0_usize;

    while idx < bytes.len() {
        let b = bytes[idx];
        // Single-quoted string literal (`''` escapes)
        if b == b'\'' {
            out.push('\'');
            idx += 1;
            while idx < bytes.len() {
                let ch = sql[idx..].chars().next().unwrap();
                out.push(ch);
                idx += ch.len_utf8();
                if ch == '\'' {
                    if idx < bytes.len() && bytes[idx] == b'\'' {
                        out.push('\'');
                        idx += 1;
                    } else {
                        break;
                    }
                }
            }
            continue;
        }
        // Double-quoted identifier (`""` escapes)
        if b == b'"' {
            out.push('"');
            idx += 1;
            while idx < bytes.len() {
                let ch = sql[idx..].chars().next().unwrap();
                out.push(ch);
                idx += ch.len_utf8();
                if ch == '"' {
                    if idx < bytes.len() && bytes[idx] == b'"' {
                        out.push('"');
                        idx += 1;
                    } else {
                        break;
                    }
                }
            }
            continue;
        }
        // Line comment (`-- ... \n`)
        if b == b'-' && idx + 1 < bytes.len() && bytes[idx + 1] == b'-' {
            while idx < bytes.len() {
                let ch = sql[idx..].chars().next().unwrap();
                out.push(ch);
                idx += ch.len_utf8();
                if ch == '\n' {
                    break;
                }
            }
            continue;
        }
        // Block comment (`/* ... */`)
        if b == b'/' && idx + 1 < bytes.len() && bytes[idx + 1] == b'*' {
            out.push_str("/*");
            idx += 2;
            while idx < bytes.len() {
                if bytes[idx] == b'*' && idx + 1 < bytes.len() && bytes[idx + 1] == b'/' {
                    out.push_str("*/");
                    idx += 2;
                    break;
                }
                let ch = sql[idx..].chars().next().unwrap();
                out.push(ch);
                idx += ch.len_utf8();
            }
            continue;
        }
        if b == b'?' {
            param_num += 1;
            out.push('$');
            out.push_str(&param_num.to_string());
            idx += 1;
            continue;
        }

        let ch = sql[idx..].chars().next().unwrap();
        out.push(ch);
        idx += ch.len_utf8();
    }

    out
}

fn map_datafusion_error(err: DataFusionError) -> DatasetQueryError {
    if is_memory_limit_error(&err) {
        DatasetQueryError::MemoryLimitExceeded(err.to_string())
    } else {
        DatasetQueryError::Execution(err.to_string())
    }
}

fn parse_env_usize(name: &str) -> Option<usize> {
    std::env::var(name)
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|&v| v > 0)
}

#[allow(dead_code)]
fn _assert_permit_send(_p: OwnedSemaphorePermit) {}
