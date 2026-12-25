//! Feature-gated DataFusion + Parquet analytical query engine, pure-Rust file ingestion,
//! on-demand bounded spillable memory pool, and ephemeral local disk LRU Parquet cache.

pub mod cache;
pub mod executor;
pub mod ingest;
pub mod memory;

pub use cache::{
    DEFAULT_DATASET_CACHE_MAX_BYTES, DatasetCacheError, DatasetDiskCache, DiskCacheStats,
};
pub use executor::{
    DEFAULT_DATAFUSION_MAX_CONCURRENT, DEFAULT_DATASET_MAX_RESULT_BYTES, DEFAULT_DATASET_MAX_ROWS,
    DEFAULT_DATASET_QUERY_TIMEOUT_MS, DatasetCsvStream, DatasetEngineConfig, DatasetQueryError,
    DatasetQueryExecutor, DatasetQueryRequest, DatasetQueryResult, DatasetTableSource,
    DatasetTableSpec, HARD_MAX_DATASET_ROWS, InProcessDatasetExecutor, analyze_dataset_sql,
    csv_stream_http_response, normalize_positional_placeholders, wants_csv_response,
};
pub use ingest::{
    DEFAULT_MAX_INGEST_ROWS, DEFAULT_MAX_INPUT_BYTES, DEFAULT_MAX_PARQUET_UNCOMPRESSED_BYTES,
    DEFAULT_MAX_XLSX_ENTRIES, DEFAULT_MAX_XLSX_UNZIPPED_BYTES, DEFAULT_PREVIEW_ROWS,
    DatasetColumnMeta, DatasetColumnType, DatasetFormat, DatasetIngestError, IngestOptions,
    IngestSummary, IngestedParquet, align_batch_to_schema, arrow_cell_to_json, arrow_type_label,
    ingest_bytes_to_parquet, load_union_parquet_files, merge_arrow_schemas, schema_to_column_meta,
    validate_parquet_file_uncompressed_safety, validate_parquet_uncompressed_safety,
    validate_xlsx_zip_safety, write_batches_to_zstd_parquet_bytes,
};
pub use memory::{
    BoundedSpillMemoryPool, DEFAULT_NODE_MEMORY_CEILING_BYTES, DEFAULT_PER_QUERY_MEMORY_BYTES,
    NodeMemoryLedger,
};
