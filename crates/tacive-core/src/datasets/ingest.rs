//! Pure-Rust dataset ingestion, safety guards, schema inspection, and schema-drift merging.
//!
//! Converts CSV, TSV, NDJSON, XLSX, and Parquet inputs into Zstd-compressed Parquet while
//! enforcing incoming raw size caps, streaming `.xlsx` zip-bomb limits (default 50 MB unzipped),
//! and Parquet footer uncompressed-size guards (default 128 MiB) before materializing data.

use std::collections::{BTreeMap, HashMap};
use std::io::{Cursor, Read};
use std::path::Path;
use std::sync::Arc;

use base64::Engine as _;
use bytes::Bytes;
use calamine::{Data, Reader, Xlsx};
use datafusion::arrow::array::{
    Array, ArrayRef, BooleanArray, BooleanBuilder, Date32Array, Date64Array, Decimal128Array,
    Decimal256Array, FixedSizeBinaryArray, Float32Array, Float64Array, Float64Builder, Int8Array,
    Int16Array, Int32Array, Int64Array, Int64Builder, LargeBinaryArray, LargeListArray,
    LargeStringArray, ListArray, StringArray, StringBuilder, StringViewArray, StructArray,
    Time32MillisecondArray, Time32SecondArray, Time64MicrosecondArray, Time64NanosecondArray,
    TimestampMicrosecondArray, TimestampMillisecondArray, TimestampNanosecondArray,
    TimestampSecondArray, UInt8Array, UInt16Array, UInt32Array, UInt64Array, new_null_array,
};
use datafusion::arrow::compute::cast;
use datafusion::arrow::csv::reader::Format as CsvFormat;
use datafusion::arrow::datatypes::{DataType, Field, Schema, SchemaRef, TimeUnit};
use datafusion::arrow::json::ReaderBuilder as JsonReaderBuilder;
use datafusion::arrow::json::reader::infer_json_schema_from_seekable;
use datafusion::arrow::record_batch::RecordBatch;
use datafusion::arrow::util::display::{ArrayFormatter, FormatOptions};
use datafusion::parquet::arrow::ArrowWriter;
use datafusion::parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
use datafusion::parquet::basic::{Compression, ZstdLevel};
use datafusion::parquet::file::metadata::ParquetMetaDataReader;
use datafusion::parquet::file::properties::WriterProperties;
use ring::digest::{SHA256, digest};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zip::ZipArchive;

/// Default incoming raw file size cap (25 MiB).
pub const DEFAULT_MAX_INPUT_BYTES: u64 = 25 * 1024 * 1024;
/// Default streaming unzipped XML limit for `.xlsx` workbooks (50 MiB).
pub const DEFAULT_MAX_XLSX_UNZIPPED_BYTES: u64 = 50 * 1024 * 1024;
/// Default maximum ZIP entries permitted inside an `.xlsx` archive.
pub const DEFAULT_MAX_XLSX_ENTRIES: usize = 1_024;
/// Default Parquet footer total uncompressed row-group byte cap (128 MiB).
pub const DEFAULT_MAX_PARQUET_UNCOMPRESSED_BYTES: u64 = 128 * 1024 * 1024;
/// Default upper bound on ingested rows per single file.
pub const DEFAULT_MAX_INGEST_ROWS: usize = 5_000_000;
/// Default number of preview rows returned during upload inspection.
pub const DEFAULT_PREVIEW_ROWS: usize = 20;

const PARQUET_ROW_GROUP_SIZE: usize = 65_536;
const CSV_BATCH_SIZE: usize = 8_192;
const XLSX_ZIP_CHUNK_SIZE: usize = 32 * 1024;

/// Supported input formats for dataset ingestion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DatasetFormat {
    Csv,
    Tsv,
    Ndjson,
    Parquet,
    Xlsx,
}

impl DatasetFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Csv => "csv",
            Self::Tsv => "tsv",
            Self::Ndjson => "ndjson",
            Self::Parquet => "parquet",
            Self::Xlsx => "xlsx",
        }
    }

    /// Infers a [`DatasetFormat`] from filename extension and/or HTTP Content-Type.
    pub fn detect(filename: Option<&str>, content_type: Option<&str>) -> Option<Self> {
        if let Some(name) = filename {
            let lower = name.trim().to_ascii_lowercase();
            if lower.ends_with(".csv") {
                return Some(Self::Csv);
            }
            if lower.ends_with(".tsv") {
                return Some(Self::Tsv);
            }
            if lower.ends_with(".ndjson") || lower.ends_with(".jsonl") || lower.ends_with(".json") {
                return Some(Self::Ndjson);
            }
            if lower.ends_with(".parquet") || lower.ends_with(".pq") {
                return Some(Self::Parquet);
            }
            if lower.ends_with(".xlsx") {
                return Some(Self::Xlsx);
            }
        }
        if let Some(ct) = content_type {
            let mime = ct
                .split(';')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            match mime.as_str() {
                "text/csv" | "application/csv" => return Some(Self::Csv),
                "text/tab-separated-values" => return Some(Self::Tsv),
                "application/x-ndjson" | "application/ndjson" | "application/jsonl" => {
                    return Some(Self::Ndjson);
                }
                "application/vnd.apache.parquet" | "application/parquet" => {
                    return Some(Self::Parquet);
                }
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet" => {
                    return Some(Self::Xlsx);
                }
                _ => {}
            }
        }
        None
    }
}

/// User-selectable column type overrides for preserving leading-zero IDs, dates, etc.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DatasetColumnType {
    String,
    Int64,
    Float64,
    Boolean,
    Date,
    Timestamp,
}

impl DatasetColumnType {
    pub fn to_arrow(self) -> DataType {
        match self {
            Self::String => DataType::Utf8,
            Self::Int64 => DataType::Int64,
            Self::Float64 => DataType::Float64,
            Self::Boolean => DataType::Boolean,
            Self::Date => DataType::Date32,
            Self::Timestamp => DataType::Timestamp(TimeUnit::Microsecond, None),
        }
    }
}

/// Column schema metadata shared across ingestion previews and SQL query responses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DatasetColumnMeta {
    pub name: String,
    pub type_name: String,
    pub nullable: bool,
}

/// Controls safety ceilings and parsing options for dataset ingestion.
#[derive(Debug, Clone)]
pub struct IngestOptions {
    pub max_input_bytes: u64,
    pub max_xlsx_unzipped_bytes: u64,
    pub max_xlsx_entries: usize,
    pub max_parquet_uncompressed_bytes: u64,
    pub max_rows: usize,
    pub preview_rows: usize,
    pub delimiter: Option<u8>,
    pub has_header: bool,
    pub sheet_name: Option<String>,
    pub column_type_overrides: BTreeMap<String, DatasetColumnType>,
}

impl Default for IngestOptions {
    fn default() -> Self {
        Self {
            max_input_bytes: DEFAULT_MAX_INPUT_BYTES,
            max_xlsx_unzipped_bytes: DEFAULT_MAX_XLSX_UNZIPPED_BYTES,
            max_xlsx_entries: DEFAULT_MAX_XLSX_ENTRIES,
            max_parquet_uncompressed_bytes: DEFAULT_MAX_PARQUET_UNCOMPRESSED_BYTES,
            max_rows: DEFAULT_MAX_INGEST_ROWS,
            preview_rows: DEFAULT_PREVIEW_ROWS,
            delimiter: None,
            has_header: true,
            sheet_name: None,
            column_type_overrides: BTreeMap::new(),
        }
    }
}

/// Summary returned after validating, inspecting, and converting an uploaded file to Zstd Parquet.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IngestSummary {
    pub format: DatasetFormat,
    pub parquet_bytes: u64,
    pub sha256: String,
    pub row_count: u64,
    pub columns: Vec<DatasetColumnMeta>,
    pub preview_rows: Vec<serde_json::Value>,
    pub available_sheets: Vec<String>,
    pub selected_sheet: Option<String>,
    pub detected_delimiter: Option<String>,
}

/// Result containing both the Zstd-compressed Parquet bytes and its inspection summary.
#[derive(Debug, Clone)]
pub struct IngestedParquet {
    pub parquet: Bytes,
    pub summary: IngestSummary,
}

/// Errors produced during dataset validation, parsing, or Parquet conversion.
#[derive(Debug, Error)]
pub enum DatasetIngestError {
    #[error("file is empty")]
    EmptyInput,
    #[error("file size ({actual_bytes} bytes) exceeds limit ({max_bytes} bytes)")]
    InputTooLarge { actual_bytes: u64, max_bytes: u64 },
    #[error("spreadsheet archive exceeds safety limit: {reason}")]
    XlsxSafetyViolation { reason: String },
    #[error(
        "parquet uncompressed size ({uncompressed_bytes} bytes) exceeds safety limit ({max_bytes} bytes)"
    )]
    ParquetTooLargeUncompressed {
        uncompressed_bytes: u64,
        max_bytes: u64,
    },
    #[error("dataset exceeds row limit ({max_rows} rows)")]
    RowLimitExceeded { max_rows: usize },
    #[error("worksheet `{sheet}` not found in workbook")]
    SheetNotFound { sheet: String },
    #[error("invalid {format} input: {message}")]
    InvalidFormat {
        format: &'static str,
        message: String,
    },
    #[error("parquet encoding error: {0}")]
    ParquetEncode(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Validates, parses, and converts raw file bytes into Zstd-compressed Parquet plus a
/// schema + preview-row summary.
pub fn ingest_bytes_to_parquet(
    format: DatasetFormat,
    raw: &[u8],
    options: &IngestOptions,
) -> Result<IngestedParquet, DatasetIngestError> {
    if raw.is_empty() {
        return Err(DatasetIngestError::EmptyInput);
    }
    let actual_bytes = raw.len() as u64;
    if actual_bytes > options.max_input_bytes {
        return Err(DatasetIngestError::InputTooLarge {
            actual_bytes,
            max_bytes: options.max_input_bytes,
        });
    }

    let parsed = match format {
        DatasetFormat::Csv => parse_delimited(raw, options, None, "csv")?,
        DatasetFormat::Tsv => parse_delimited(raw, options, Some(b'\t'), "tsv")?,
        DatasetFormat::Ndjson => parse_ndjson(raw, options)?,
        DatasetFormat::Parquet => parse_parquet(raw, options)?,
        DatasetFormat::Xlsx => parse_xlsx(raw, options)?,
    };

    let (parquet, row_count, preview_rows) = encode_zstd_parquet(
        &parsed.schema,
        &parsed.batches,
        options.max_rows,
        options.preview_rows,
    )?;

    let columns = schema_to_column_meta(&parsed.schema);
    let sha256 = sha256_hex(&parquet);
    let parquet_bytes = parquet.len() as u64;

    Ok(IngestedParquet {
        parquet,
        summary: IngestSummary {
            format,
            parquet_bytes,
            sha256,
            row_count,
            columns,
            preview_rows,
            available_sheets: parsed.available_sheets,
            selected_sheet: parsed.selected_sheet,
            detected_delimiter: parsed.detected_delimiter.map(|b| (b as char).to_string()),
        },
    })
}

/// Streams every ZIP entry in an `.xlsx` payload to verify total unzipped bytes and entry
/// count before `calamine` ever parses XML or materializes cells.
pub fn validate_xlsx_zip_safety(
    raw: &[u8],
    max_unzipped_bytes: u64,
    max_entries: usize,
) -> Result<u64, DatasetIngestError> {
    let cursor = Cursor::new(raw);
    let mut archive = ZipArchive::new(cursor).map_err(|e| DatasetIngestError::InvalidFormat {
        format: "xlsx",
        message: format!("invalid XLSX zip archive: {e}"),
    })?;

    if archive.len() > max_entries {
        return Err(DatasetIngestError::XlsxSafetyViolation {
            reason: format!(
                "archive contains {} entries (max {max_entries})",
                archive.len()
            ),
        });
    }

    let mut declared_total: u64 = 0;
    let mut actual_total: u64 = 0;
    let mut buf = [0u8; XLSX_ZIP_CHUNK_SIZE];

    for idx in 0..archive.len() {
        let mut entry = archive
            .by_index(idx)
            .map_err(|e| DatasetIngestError::InvalidFormat {
                format: "xlsx",
                message: format!("corrupt XLSX entry #{idx}: {e}"),
            })?;

        declared_total = declared_total.saturating_add(entry.size());
        if declared_total > max_unzipped_bytes {
            return Err(DatasetIngestError::XlsxSafetyViolation {
                reason: format!(
                    "declared unzipped size ({declared_total} bytes) exceeds limit ({max_unzipped_bytes} bytes)"
                ),
            });
        }

        // Stream actual decompressed bytes to defeat spoofed ZIP headers.
        loop {
            let n = entry
                .read(&mut buf)
                .map_err(|e| DatasetIngestError::InvalidFormat {
                    format: "xlsx",
                    message: format!(
                        "failed decompressing XLSX entry `{}`: {e}",
                        entry.name().unwrap_or_default()
                    ),
                })?;
            if n == 0 {
                break;
            }
            actual_total = actual_total.saturating_add(n as u64);
            if actual_total > max_unzipped_bytes {
                return Err(DatasetIngestError::XlsxSafetyViolation {
                    reason: format!(
                        "actual decompressed XML exceeds limit ({max_unzipped_bytes} bytes)"
                    ),
                });
            }
        }
    }

    Ok(actual_total)
}

fn check_parquet_metadata_safety(
    metadata: &datafusion::parquet::file::metadata::ParquetMetaData,
    max_uncompressed_bytes: u64,
    max_rows: usize,
) -> Result<(u64, u64), DatasetIngestError> {
    let mut total_uncompressed: u64 = 0;
    let mut total_rows: u64 = 0;
    for rg in metadata.row_groups() {
        let rg_uncompressed = u64::try_from(rg.total_byte_size()).unwrap_or(u64::MAX);
        total_uncompressed = total_uncompressed.saturating_add(rg_uncompressed);
        if total_uncompressed > max_uncompressed_bytes {
            return Err(DatasetIngestError::ParquetTooLargeUncompressed {
                uncompressed_bytes: total_uncompressed,
                max_bytes: max_uncompressed_bytes,
            });
        }
        let rg_rows = u64::try_from(rg.num_rows()).unwrap_or(u64::MAX);
        total_rows = total_rows.saturating_add(rg_rows);
        if total_rows > max_rows as u64 {
            return Err(DatasetIngestError::RowLimitExceeded { max_rows });
        }
    }
    Ok((total_uncompressed, total_rows))
}

/// Inspects ONLY a Parquet buffer's footer metadata to reject decompression bombs before
/// decoding any row group.
pub fn validate_parquet_uncompressed_safety(
    raw: &[u8],
    max_uncompressed_bytes: u64,
    max_rows: usize,
) -> Result<(u64, u64), DatasetIngestError> {
    let bytes = Bytes::copy_from_slice(raw);
    let metadata = ParquetMetaDataReader::new()
        .parse_and_finish(&bytes)
        .map_err(|e| DatasetIngestError::InvalidFormat {
            format: "parquet",
            message: format!("invalid Parquet footer: {e}"),
        })?;
    check_parquet_metadata_safety(&metadata, max_uncompressed_bytes, max_rows)
}

/// Inspects ONLY a local Parquet file's footer metadata via seekable I/O without loading
/// the full file into memory.
pub fn validate_parquet_file_uncompressed_safety(
    path: &Path,
    max_uncompressed_bytes: u64,
    max_rows: usize,
) -> Result<(u64, u64), DatasetIngestError> {
    let file = std::fs::File::open(path)?;
    let metadata = ParquetMetaDataReader::new()
        .parse_and_finish(&file)
        .map_err(|e| DatasetIngestError::InvalidFormat {
            format: "parquet",
            message: format!("invalid Parquet footer: {e}"),
        })?;
    check_parquet_metadata_safety(&metadata, max_uncompressed_bytes, max_rows)
}

/// Merges multiple Arrow schemas across a multi-file prefix with safe type widening
/// (missing columns become nullable; numeric/string conflicts widen cleanly).
pub fn merge_arrow_schemas(
    schemas: &[SchemaRef],
    overrides: &BTreeMap<String, DatasetColumnType>,
) -> SchemaRef {
    let mut order: Vec<String> = Vec::new();
    let mut types: HashMap<String, DataType> = HashMap::new();
    let mut nullable_map: HashMap<String, bool> = HashMap::new();
    let multi_file = schemas.len() > 1;

    for schema in schemas {
        let present_names: HashMap<&str, &Field> = schema
            .fields()
            .iter()
            .map(|f| (f.name().as_str(), f.as_ref()))
            .collect();

        for name in &order {
            if !present_names.contains_key(name.as_str()) {
                nullable_map.insert(name.clone(), true);
            }
        }

        for field in schema.fields() {
            let name = field.name();
            if let Some(existing) = types.get(name) {
                let widened = widen_data_type(existing, field.data_type());
                types.insert(name.clone(), widened);
                if field.is_nullable() {
                    nullable_map.insert(name.clone(), true);
                }
            } else {
                order.push(name.clone());
                types.insert(name.clone(), field.data_type().clone());
                // If this column wasn't present in an earlier schema, earlier rows become NULL.
                nullable_map.insert(name.clone(), field.is_nullable() || multi_file);
            }
        }
    }

    let fields: Vec<Field> = order
        .into_iter()
        .map(|name| {
            let dt = overrides
                .get(&name)
                .map(|ov| ov.to_arrow())
                .unwrap_or_else(|| types.remove(&name).unwrap_or(DataType::Utf8));
            let nullable = nullable_map.get(&name).copied().unwrap_or(true);
            Field::new(name, dt, nullable)
        })
        .collect();

    Arc::new(Schema::new(fields))
}

/// Aligns a [`RecordBatch`] to a wider target schema by casting widened columns and
/// materializing typed `NULL` arrays for missing columns.
pub fn align_batch_to_schema(
    batch: &RecordBatch,
    target_schema: &SchemaRef,
) -> Result<RecordBatch, DatasetIngestError> {
    let num_rows = batch.num_rows();
    let mut arrays: Vec<ArrayRef> = Vec::with_capacity(target_schema.fields().len());

    for target_field in target_schema.fields() {
        match batch.schema().index_of(target_field.name()) {
            Ok(idx) => {
                let col = batch.column(idx);
                if col.data_type() == target_field.data_type() {
                    arrays.push(Arc::clone(col));
                } else {
                    let casted = cast(col.as_ref(), target_field.data_type()).map_err(|e| {
                        DatasetIngestError::InvalidFormat {
                            format: "parquet",
                            message: format!(
                                "failed casting column `{}` from {:?} to {:?}: {e}",
                                target_field.name(),
                                col.data_type(),
                                target_field.data_type()
                            ),
                        }
                    })?;
                    arrays.push(casted);
                }
            }
            Err(_) => {
                arrays.push(new_null_array(target_field.data_type(), num_rows));
            }
        }
    }

    RecordBatch::try_new(Arc::clone(target_schema), arrays).map_err(|e| {
        DatasetIngestError::InvalidFormat {
            format: "parquet",
            message: format!("failed aligning batch to merged schema: {e}"),
        }
    })
}

/// Reads and unions multiple local Parquet files into aligned [`RecordBatch`]es under a
/// single merged schema (handling schema drift cleanly).
pub fn load_union_parquet_files(
    paths: &[impl AsRef<Path>],
    overrides: &BTreeMap<String, DatasetColumnType>,
    max_uncompressed_bytes: u64,
    max_rows: usize,
) -> Result<(SchemaRef, Vec<RecordBatch>), DatasetIngestError> {
    let mut file_bytes: Vec<Bytes> = Vec::with_capacity(paths.len());
    let mut schemas: Vec<SchemaRef> = Vec::with_capacity(paths.len());
    let mut cumulative_uncompressed: u64 = 0;
    let mut cumulative_rows: u64 = 0;

    for path in paths {
        let raw = std::fs::read(path.as_ref())?;
        let (uncompressed, rows) = validate_parquet_uncompressed_safety(
            &raw,
            max_uncompressed_bytes.saturating_sub(cumulative_uncompressed),
            max_rows.saturating_sub(cumulative_rows as usize),
        )?;
        cumulative_uncompressed = cumulative_uncompressed.saturating_add(uncompressed);
        cumulative_rows = cumulative_rows.saturating_add(rows);

        let bytes = Bytes::from(raw);
        let builder = ParquetRecordBatchReaderBuilder::try_new(bytes.clone()).map_err(|e| {
            DatasetIngestError::InvalidFormat {
                format: "parquet",
                message: format!("failed opening parquet file: {e}"),
            }
        })?;
        schemas.push(Arc::clone(builder.schema()));
        file_bytes.push(bytes);
    }

    let merged = merge_arrow_schemas(&schemas, overrides);
    let mut out_batches = Vec::new();
    let mut decoded_bytes = 0_u64;
    for bytes in file_bytes {
        let reader = ParquetRecordBatchReaderBuilder::try_new(bytes)
            .map_err(|e| DatasetIngestError::InvalidFormat {
                format: "parquet",
                message: format!("failed reading parquet file: {e}"),
            })?
            .build()
            .map_err(|e| DatasetIngestError::InvalidFormat {
                format: "parquet",
                message: format!("failed building parquet reader: {e}"),
            })?;

        for batch_res in reader {
            let batch = batch_res.map_err(|e| DatasetIngestError::InvalidFormat {
                format: "parquet",
                message: format!("failed decoding parquet batch: {e}"),
            })?;
            decoded_bytes = decoded_bytes.saturating_add(batch.get_array_memory_size() as u64);
            if decoded_bytes > max_uncompressed_bytes {
                return Err(DatasetIngestError::ParquetTooLargeUncompressed {
                    uncompressed_bytes: decoded_bytes,
                    max_bytes: max_uncompressed_bytes,
                });
            }
            out_batches.push(align_batch_to_schema(&batch, &merged)?);
        }
    }

    Ok((merged, out_batches))
}

/// Encodes aligned Arrow [`RecordBatch`]es into Zstd-compressed Parquet bytes.
pub fn write_batches_to_zstd_parquet_bytes(
    schema: &SchemaRef,
    batches: &[RecordBatch],
    max_rows: usize,
) -> Result<Bytes, DatasetIngestError> {
    let (bytes, _, _) = encode_zstd_parquet(schema, batches, max_rows, 0)?;
    Ok(bytes)
}

/// Converts an Arrow schema into uniform [`DatasetColumnMeta`] entries.
pub fn schema_to_column_meta(schema: &Schema) -> Vec<DatasetColumnMeta> {
    schema
        .fields()
        .iter()
        .map(|f| DatasetColumnMeta {
            name: f.name().clone(),
            type_name: arrow_type_label(f.data_type()),
            nullable: f.is_nullable(),
        })
        .collect()
}

/// Human-friendly SQL type label for Arrow [`DataType`]s.
pub fn arrow_type_label(dt: &DataType) -> String {
    match dt {
        DataType::Null => "null".to_owned(),
        DataType::Boolean => "boolean".to_owned(),
        DataType::Int8 | DataType::Int16 | DataType::Int32 => "integer".to_owned(),
        DataType::Int64 => "bigint".to_owned(),
        DataType::UInt8 | DataType::UInt16 | DataType::UInt32 => "integer".to_owned(),
        DataType::UInt64 => "bigint".to_owned(),
        DataType::Float16 | DataType::Float32 => "real".to_owned(),
        DataType::Float64 => "double".to_owned(),
        DataType::Decimal128(p, s) | DataType::Decimal256(p, s) => format!("decimal({p},{s})"),
        DataType::Utf8 | DataType::LargeUtf8 | DataType::Utf8View => "text".to_owned(),
        DataType::Binary
        | DataType::LargeBinary
        | DataType::BinaryView
        | DataType::FixedSizeBinary(_) => "binary".to_owned(),
        DataType::Date32 | DataType::Date64 => "date".to_owned(),
        DataType::Time32(_) | DataType::Time64(_) => "time".to_owned(),
        DataType::Timestamp(_, Some(_)) => "timestamptz".to_owned(),
        DataType::Timestamp(_, None) => "timestamp".to_owned(),
        DataType::List(_) | DataType::LargeList(_) | DataType::FixedSizeList(_, _) => {
            "array".to_owned()
        }
        DataType::Struct(_) => "struct".to_owned(),
        DataType::Map(_, _) => "map".to_owned(),
        other => other.to_string().to_ascii_lowercase(),
    }
}

/// Converts a single cell `(array, row_idx)` from an Arrow [`Array`] to a JSON value.
pub fn arrow_cell_to_json(array: &dyn Array, row: usize) -> serde_json::Value {
    if array.is_null(row) {
        return serde_json::Value::Null;
    }
    match array.data_type() {
        DataType::Null => serde_json::Value::Null,
        DataType::Boolean => array
            .as_any()
            .downcast_ref::<BooleanArray>()
            .map(|a| serde_json::Value::Bool(a.value(row)))
            .unwrap_or(serde_json::Value::Null),
        DataType::Int8 => array
            .as_any()
            .downcast_ref::<Int8Array>()
            .map(|a| serde_json::json!(a.value(row)))
            .unwrap_or(serde_json::Value::Null),
        DataType::Int16 => array
            .as_any()
            .downcast_ref::<Int16Array>()
            .map(|a| serde_json::json!(a.value(row)))
            .unwrap_or(serde_json::Value::Null),
        DataType::Int32 => array
            .as_any()
            .downcast_ref::<Int32Array>()
            .map(|a| serde_json::json!(a.value(row)))
            .unwrap_or(serde_json::Value::Null),
        DataType::Int64 => array
            .as_any()
            .downcast_ref::<Int64Array>()
            .map(|a| serde_json::json!(a.value(row)))
            .unwrap_or(serde_json::Value::Null),
        DataType::UInt8 => array
            .as_any()
            .downcast_ref::<UInt8Array>()
            .map(|a| serde_json::json!(a.value(row)))
            .unwrap_or(serde_json::Value::Null),
        DataType::UInt16 => array
            .as_any()
            .downcast_ref::<UInt16Array>()
            .map(|a| serde_json::json!(a.value(row)))
            .unwrap_or(serde_json::Value::Null),
        DataType::UInt32 => array
            .as_any()
            .downcast_ref::<UInt32Array>()
            .map(|a| serde_json::json!(a.value(row)))
            .unwrap_or(serde_json::Value::Null),
        DataType::UInt64 => array
            .as_any()
            .downcast_ref::<UInt64Array>()
            .map(|a| serde_json::json!(a.value(row)))
            .unwrap_or(serde_json::Value::Null),
        DataType::Float32 => array
            .as_any()
            .downcast_ref::<Float32Array>()
            .and_then(|a| serde_json::Number::from_f64(f64::from(a.value(row))))
            .map(serde_json::Value::Number)
            .unwrap_or(serde_json::Value::Null),
        DataType::Float64 => array
            .as_any()
            .downcast_ref::<Float64Array>()
            .and_then(|a| serde_json::Number::from_f64(a.value(row)))
            .map(serde_json::Value::Number)
            .unwrap_or(serde_json::Value::Null),
        DataType::Utf8 => array
            .as_any()
            .downcast_ref::<StringArray>()
            .map(|a| serde_json::Value::String(a.value(row).to_owned()))
            .unwrap_or(serde_json::Value::Null),
        DataType::LargeUtf8 => array
            .as_any()
            .downcast_ref::<LargeStringArray>()
            .map(|a| serde_json::Value::String(a.value(row).to_owned()))
            .unwrap_or(serde_json::Value::Null),
        DataType::Utf8View => array
            .as_any()
            .downcast_ref::<StringViewArray>()
            .map(|a| serde_json::Value::String(a.value(row).to_owned()))
            .unwrap_or(serde_json::Value::Null),
        DataType::Binary => array
            .as_any()
            .downcast_ref::<datafusion::arrow::array::BinaryArray>()
            .map(|a| {
                serde_json::Value::String(
                    base64::engine::general_purpose::STANDARD.encode(a.value(row)),
                )
            })
            .unwrap_or(serde_json::Value::Null),
        DataType::LargeBinary => array
            .as_any()
            .downcast_ref::<LargeBinaryArray>()
            .map(|a| {
                serde_json::Value::String(
                    base64::engine::general_purpose::STANDARD.encode(a.value(row)),
                )
            })
            .unwrap_or(serde_json::Value::Null),
        DataType::FixedSizeBinary(_) => array
            .as_any()
            .downcast_ref::<FixedSizeBinaryArray>()
            .map(|a| {
                serde_json::Value::String(
                    base64::engine::general_purpose::STANDARD.encode(a.value(row)),
                )
            })
            .unwrap_or(serde_json::Value::Null),
        DataType::List(_) => array
            .as_any()
            .downcast_ref::<ListArray>()
            .map(|a| {
                let inner = a.value(row);
                serde_json::Value::Array(
                    (0..inner.len())
                        .map(|i| arrow_cell_to_json(inner.as_ref(), i))
                        .collect(),
                )
            })
            .unwrap_or(serde_json::Value::Null),
        DataType::LargeList(_) => array
            .as_any()
            .downcast_ref::<LargeListArray>()
            .map(|a| {
                let inner = a.value(row);
                serde_json::Value::Array(
                    (0..inner.len())
                        .map(|i| arrow_cell_to_json(inner.as_ref(), i))
                        .collect(),
                )
            })
            .unwrap_or(serde_json::Value::Null),
        DataType::Struct(_) => array
            .as_any()
            .downcast_ref::<StructArray>()
            .map(|a| {
                let mut obj = serde_json::Map::with_capacity(a.num_columns());
                for (field, col) in a.fields().iter().zip(a.columns()) {
                    obj.insert(field.name().clone(), arrow_cell_to_json(col.as_ref(), row));
                }
                serde_json::Value::Object(obj)
            })
            .unwrap_or(serde_json::Value::Null),
        DataType::Date32
        | DataType::Date64
        | DataType::Time32(_)
        | DataType::Time64(_)
        | DataType::Timestamp(_, _)
        | DataType::Decimal128(_, _)
        | DataType::Decimal256(_, _) => {
            // Keep unused imports referenced for explicit type coverage when formatting falls back.
            let _ = (
                array.as_any().downcast_ref::<Date32Array>().is_some(),
                array.as_any().downcast_ref::<Date64Array>().is_some(),
                array.as_any().downcast_ref::<Time32SecondArray>().is_some(),
                array
                    .as_any()
                    .downcast_ref::<Time32MillisecondArray>()
                    .is_some(),
                array
                    .as_any()
                    .downcast_ref::<Time64MicrosecondArray>()
                    .is_some(),
                array
                    .as_any()
                    .downcast_ref::<Time64NanosecondArray>()
                    .is_some(),
                array
                    .as_any()
                    .downcast_ref::<TimestampSecondArray>()
                    .is_some(),
                array
                    .as_any()
                    .downcast_ref::<TimestampMillisecondArray>()
                    .is_some(),
                array
                    .as_any()
                    .downcast_ref::<TimestampMicrosecondArray>()
                    .is_some(),
                array
                    .as_any()
                    .downcast_ref::<TimestampNanosecondArray>()
                    .is_some(),
                array.as_any().downcast_ref::<Decimal128Array>().is_some(),
                array.as_any().downcast_ref::<Decimal256Array>().is_some(),
            );
            format_arrow_cell_string(array, row)
        }
        _ => format_arrow_cell_string(array, row),
    }
}

fn format_arrow_cell_string(array: &dyn Array, row: usize) -> serde_json::Value {
    match ArrayFormatter::try_new(array, &FormatOptions::default()) {
        Ok(formatter) => serde_json::Value::String(formatter.value(row).to_string()),
        Err(_) => serde_json::Value::Null,
    }
}

struct ParsedInput {
    schema: SchemaRef,
    batches: Vec<RecordBatch>,
    available_sheets: Vec<String>,
    selected_sheet: Option<String>,
    detected_delimiter: Option<u8>,
}

fn strip_utf8_bom(raw: &[u8]) -> &[u8] {
    raw.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(raw)
}

fn sniff_csv_delimiter(data: &[u8]) -> u8 {
    let sample = &data[..data.len().min(64 * 1024)];
    let text = String::from_utf8_lossy(sample);
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .take(10)
        .collect();
    if lines.is_empty() {
        return b',';
    }

    let candidates = *b",\t;|";
    let mut best = b',';
    let mut best_score = 0_i64;

    for delim in candidates {
        let counts: Vec<usize> = lines
            .iter()
            .map(|line| count_unquoted_delimiter(line, delim as char))
            .collect();
        let first = counts[0];
        if first == 0 {
            continue;
        }
        let consistent = counts.iter().filter(|&&c| c == first).count();
        let score = (consistent as i64 * 100) + (first as i64);
        if score > best_score {
            best_score = score;
            best = delim;
        }
    }

    best
}

fn count_unquoted_delimiter(line: &str, delim: char) -> usize {
    let mut in_quotes = false;
    let mut count = 0;
    for ch in line.chars() {
        if ch == '"' {
            in_quotes = !in_quotes;
        } else if ch == delim && !in_quotes {
            count += 1;
        }
    }
    count
}

fn normalize_header_names(schema: &Schema) -> SchemaRef {
    let mut seen: HashMap<String, usize> = HashMap::new();
    let fields: Vec<Field> = schema
        .fields()
        .iter()
        .enumerate()
        .map(|(idx, field)| {
            let trimmed = field.name().trim();
            let base = if trimmed.is_empty() {
                format!("column_{}", idx + 1)
            } else {
                trimmed.to_owned()
            };
            let count = seen.entry(base.clone()).or_insert(0);
            *count += 1;
            let unique = if *count == 1 {
                base
            } else {
                format!("{base}_{}", *count)
            };
            Field::new(unique, field.data_type().clone(), field.is_nullable())
        })
        .collect();
    Arc::new(Schema::new(fields))
}

fn apply_schema_overrides(
    schema: &Schema,
    overrides: &BTreeMap<String, DatasetColumnType>,
) -> SchemaRef {
    let fields: Vec<Field> = schema
        .fields()
        .iter()
        .map(|f| {
            if let Some(ov) = overrides.get(f.name()) {
                Field::new(f.name(), ov.to_arrow(), true)
            } else {
                f.as_ref().clone()
            }
        })
        .collect();
    Arc::new(Schema::new(fields))
}

fn parse_delimited(
    raw: &[u8],
    options: &IngestOptions,
    forced_delimiter: Option<u8>,
    format_name: &'static str,
) -> Result<ParsedInput, DatasetIngestError> {
    let data = strip_utf8_bom(raw);
    if data.iter().all(|b| b.is_ascii_whitespace()) {
        return Err(DatasetIngestError::EmptyInput);
    }

    let delimiter = forced_delimiter
        .or(options.delimiter)
        .unwrap_or_else(|| sniff_csv_delimiter(data));

    let format = CsvFormat::default()
        .with_header(options.has_header)
        .with_delimiter(delimiter);

    let (inferred_schema, _) = format.infer_schema(Cursor::new(data), None).map_err(|e| {
        DatasetIngestError::InvalidFormat {
            format: format_name,
            message: format!("failed inferring schema: {e}"),
        }
    })?;

    let normalized = normalize_header_names(&inferred_schema);
    let schema = apply_schema_overrides(&normalized, &options.column_type_overrides);

    let reader = datafusion::arrow::csv::ReaderBuilder::new(Arc::clone(&schema))
        .with_header(options.has_header)
        .with_delimiter(delimiter)
        .with_batch_size(CSV_BATCH_SIZE)
        .build(Cursor::new(data))
        .map_err(|e| DatasetIngestError::InvalidFormat {
            format: format_name,
            message: format!("failed building CSV reader: {e}"),
        })?;

    let mut batches = Vec::new();
    let mut total_rows = 0_usize;
    for batch_res in reader {
        let batch = batch_res.map_err(|e| DatasetIngestError::InvalidFormat {
            format: format_name,
            message: format!("failed parsing row batch: {e}"),
        })?;
        total_rows = total_rows.saturating_add(batch.num_rows());
        if total_rows > options.max_rows {
            return Err(DatasetIngestError::RowLimitExceeded {
                max_rows: options.max_rows,
            });
        }
        batches.push(batch);
    }

    Ok(ParsedInput {
        schema,
        batches,
        available_sheets: Vec::new(),
        selected_sheet: None,
        detected_delimiter: Some(delimiter),
    })
}

fn parse_ndjson(raw: &[u8], options: &IngestOptions) -> Result<ParsedInput, DatasetIngestError> {
    let data = strip_utf8_bom(raw);
    if data.iter().all(|b| b.is_ascii_whitespace()) {
        return Err(DatasetIngestError::EmptyInput);
    }

    let mut cursor = Cursor::new(data);
    let (inferred_schema, _) = infer_json_schema_from_seekable(&mut cursor, None).map_err(|e| {
        DatasetIngestError::InvalidFormat {
            format: "ndjson",
            message: format!("failed inferring NDJSON schema: {e}"),
        }
    })?;

    let normalized = normalize_header_names(&inferred_schema);
    let schema = apply_schema_overrides(&normalized, &options.column_type_overrides);

    let reader = JsonReaderBuilder::new(Arc::clone(&schema))
        .with_batch_size(CSV_BATCH_SIZE)
        .build(Cursor::new(data))
        .map_err(|e| DatasetIngestError::InvalidFormat {
            format: "ndjson",
            message: format!("failed building NDJSON reader: {e}"),
        })?;

    let mut batches = Vec::new();
    let mut total_rows = 0_usize;
    for batch_res in reader {
        let batch = batch_res.map_err(|e| DatasetIngestError::InvalidFormat {
            format: "ndjson",
            message: format!("failed parsing NDJSON batch: {e}"),
        })?;
        total_rows = total_rows.saturating_add(batch.num_rows());
        if total_rows > options.max_rows {
            return Err(DatasetIngestError::RowLimitExceeded {
                max_rows: options.max_rows,
            });
        }
        batches.push(batch);
    }

    Ok(ParsedInput {
        schema,
        batches,
        available_sheets: Vec::new(),
        selected_sheet: None,
        detected_delimiter: None,
    })
}

fn parse_parquet(raw: &[u8], options: &IngestOptions) -> Result<ParsedInput, DatasetIngestError> {
    validate_parquet_uncompressed_safety(
        raw,
        options.max_parquet_uncompressed_bytes,
        options.max_rows,
    )?;

    let bytes = Bytes::copy_from_slice(raw);
    let builder = ParquetRecordBatchReaderBuilder::try_new(bytes).map_err(|e| {
        DatasetIngestError::InvalidFormat {
            format: "parquet",
            message: format!("failed opening Parquet file: {e}"),
        }
    })?;
    let source_schema = Arc::clone(builder.schema());
    let target_schema = if options.column_type_overrides.is_empty() {
        source_schema
    } else {
        apply_schema_overrides(&source_schema, &options.column_type_overrides)
    };

    let reader = builder
        .build()
        .map_err(|e| DatasetIngestError::InvalidFormat {
            format: "parquet",
            message: format!("failed reading Parquet batches: {e}"),
        })?;

    let mut batches = Vec::new();
    let mut total_rows = 0_usize;
    let mut decoded_bytes = 0_u64;
    for batch_res in reader {
        let batch = batch_res.map_err(|e| DatasetIngestError::InvalidFormat {
            format: "parquet",
            message: format!("failed decoding Parquet batch: {e}"),
        })?;
        total_rows = total_rows.saturating_add(batch.num_rows());
        if total_rows > options.max_rows {
            return Err(DatasetIngestError::RowLimitExceeded {
                max_rows: options.max_rows,
            });
        }
        decoded_bytes = decoded_bytes.saturating_add(batch.get_array_memory_size() as u64);
        if decoded_bytes > options.max_parquet_uncompressed_bytes {
            return Err(DatasetIngestError::ParquetTooLargeUncompressed {
                uncompressed_bytes: decoded_bytes,
                max_bytes: options.max_parquet_uncompressed_bytes,
            });
        }
        let aligned = if options.column_type_overrides.is_empty() {
            batch
        } else {
            align_batch_to_schema(&batch, &target_schema)?
        };
        batches.push(aligned);
    }

    Ok(ParsedInput {
        schema: target_schema,
        batches,
        available_sheets: Vec::new(),
        selected_sheet: None,
        detected_delimiter: None,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum XlsxInferredKind {
    Empty,
    Bool,
    Int,
    Float,
    String,
}

impl XlsxInferredKind {
    fn merge(self, next: Self) -> Self {
        match (self, next) {
            (Self::Empty, other) | (other, Self::Empty) => other,
            (a, b) if a == b => a,
            (Self::Int, Self::Float) | (Self::Float, Self::Int) => Self::Float,
            _ => Self::String,
        }
    }

    fn to_arrow(self) -> DataType {
        match self {
            Self::Bool => DataType::Boolean,
            Self::Int => DataType::Int64,
            Self::Float => DataType::Float64,
            Self::Empty | Self::String => DataType::Utf8,
        }
    }
}

fn parse_xlsx(raw: &[u8], options: &IngestOptions) -> Result<ParsedInput, DatasetIngestError> {
    // Enforce streaming 50 MB unzipped-XML zip-bomb limit BEFORE calamine touches the archive.
    validate_xlsx_zip_safety(
        raw,
        options.max_xlsx_unzipped_bytes,
        options.max_xlsx_entries,
    )?;

    let mut workbook: Xlsx<Cursor<&[u8]>> =
        Xlsx::new(Cursor::new(raw)).map_err(|e| DatasetIngestError::InvalidFormat {
            format: "xlsx",
            message: format!("failed opening XLSX workbook: {e}"),
        })?;

    let available_sheets = workbook.sheet_names().to_vec();
    if available_sheets.is_empty() {
        return Err(DatasetIngestError::EmptyInput);
    }

    let selected_sheet = if let Some(requested) = &options.sheet_name {
        if available_sheets.iter().any(|s| s == requested) {
            requested.clone()
        } else {
            return Err(DatasetIngestError::SheetNotFound {
                sheet: requested.clone(),
            });
        }
    } else {
        available_sheets[0].clone()
    };

    let range = workbook.worksheet_range(&selected_sheet).map_err(|e| {
        DatasetIngestError::InvalidFormat {
            format: "xlsx",
            message: format!("failed reading worksheet `{selected_sheet}`: {e}"),
        }
    })?;

    let mut rows_iter = range.rows();
    let Some(first_row) = rows_iter.next() else {
        return Err(DatasetIngestError::EmptyInput);
    };

    let num_cols = first_row.len();
    if num_cols == 0 {
        return Err(DatasetIngestError::EmptyInput);
    }

    let raw_headers: Vec<String> = if options.has_header {
        first_row
            .iter()
            .enumerate()
            .map(|(i, cell)| {
                let s = xlsx_cell_to_string(cell).unwrap_or_default();
                let trimmed = s.trim();
                if trimmed.is_empty() {
                    format!("column_{}", i + 1)
                } else {
                    trimmed.to_owned()
                }
            })
            .collect()
    } else {
        (0..num_cols).map(|i| format!("column_{}", i + 1)).collect()
    };

    let mut data_rows: Vec<&[Data]> = Vec::new();
    if !options.has_header {
        data_rows.push(first_row);
    }
    for row in rows_iter {
        if row.iter().all(|c| matches!(c, Data::Empty)) {
            continue;
        }
        data_rows.push(row);
        if data_rows.len() > options.max_rows {
            return Err(DatasetIngestError::RowLimitExceeded {
                max_rows: options.max_rows,
            });
        }
    }

    let mut inferred = vec![XlsxInferredKind::Empty; num_cols];
    for row in &data_rows {
        for (col_idx, cell) in row.iter().take(num_cols).enumerate() {
            let kind = match cell {
                Data::Empty | Data::Error(_) => XlsxInferredKind::Empty,
                Data::Bool(_) => XlsxInferredKind::Bool,
                Data::Int(_) => XlsxInferredKind::Int,
                Data::Float(v) => {
                    if is_exact_f64_int(*v) {
                        XlsxInferredKind::Int
                    } else {
                        XlsxInferredKind::Float
                    }
                }
                Data::String(_)
                | Data::DateTime(_)
                | Data::DateTimeIso(_)
                | Data::DurationIso(_) => XlsxInferredKind::String,
            };
            inferred[col_idx] = inferred[col_idx].merge(kind);
        }
    }

    let raw_schema = Schema::new(
        raw_headers
            .into_iter()
            .zip(inferred.iter())
            .map(|(name, kind)| Field::new(name, kind.to_arrow(), true))
            .collect::<Vec<_>>(),
    );
    let normalized = normalize_header_names(&raw_schema);
    let target_schema = apply_schema_overrides(&normalized, &options.column_type_overrides);

    let mut columns: Vec<ArrayRef> = Vec::with_capacity(num_cols);
    for (col_idx, field) in target_schema.fields().iter().enumerate() {
        let array = build_xlsx_column(field.data_type(), &data_rows, col_idx)?;
        columns.push(array);
    }

    let batch = RecordBatch::try_new(Arc::clone(&target_schema), columns).map_err(|e| {
        DatasetIngestError::InvalidFormat {
            format: "xlsx",
            message: format!("failed constructing Arrow batch from XLSX: {e}"),
        }
    })?;

    Ok(ParsedInput {
        schema: target_schema,
        batches: vec![batch],
        available_sheets,
        selected_sheet: Some(selected_sheet),
        detected_delimiter: None,
    })
}

fn build_xlsx_column(
    target: &DataType,
    rows: &[&[Data]],
    col_idx: usize,
) -> Result<ArrayRef, DatasetIngestError> {
    match target {
        DataType::Boolean => {
            let mut b = BooleanBuilder::with_capacity(rows.len());
            for row in rows {
                match row.get(col_idx) {
                    Some(Data::Bool(v)) => b.append_value(*v),
                    Some(Data::Int(v)) => b.append_value(*v != 0),
                    Some(Data::String(s)) => match s.trim().to_ascii_lowercase().as_str() {
                        "true" | "1" | "yes" => b.append_value(true),
                        "false" | "0" | "no" => b.append_value(false),
                        _ => b.append_null(),
                    },
                    _ => b.append_null(),
                }
            }
            Ok(Arc::new(b.finish()))
        }
        DataType::Int64 => {
            let mut b = Int64Builder::with_capacity(rows.len());
            for row in rows {
                match row.get(col_idx) {
                    Some(Data::Int(v)) => b.append_value(*v),
                    Some(Data::Float(v)) if v.is_finite() => b.append_value(*v as i64),
                    Some(Data::String(s)) => match s.trim().parse::<i64>() {
                        Ok(v) => b.append_value(v),
                        Err(_) => b.append_null(),
                    },
                    _ => b.append_null(),
                }
            }
            Ok(Arc::new(b.finish()))
        }
        DataType::Float64 => {
            let mut b = Float64Builder::with_capacity(rows.len());
            for row in rows {
                match row.get(col_idx) {
                    Some(Data::Float(v)) if v.is_finite() => b.append_value(*v),
                    Some(Data::Int(v)) => b.append_value(*v as f64),
                    Some(Data::String(s)) => match s.trim().parse::<f64>() {
                        Ok(v) if v.is_finite() => b.append_value(v),
                        _ => b.append_null(),
                    },
                    _ => b.append_null(),
                }
            }
            Ok(Arc::new(b.finish()))
        }
        other => {
            let mut b = StringBuilder::with_capacity(rows.len(), rows.len() * 16);
            for row in rows {
                match row.get(col_idx).and_then(xlsx_cell_to_string) {
                    Some(s) => b.append_value(s),
                    None => b.append_null(),
                }
            }
            let str_arr: ArrayRef = Arc::new(b.finish());
            if *other == DataType::Utf8 {
                Ok(str_arr)
            } else {
                cast(str_arr.as_ref(), other).map_err(|e| DatasetIngestError::InvalidFormat {
                    format: "xlsx",
                    message: format!("failed casting XLSX column to {other:?}: {e}"),
                })
            }
        }
    }
}

const MAX_EXACT_F64_INT: f64 = 9_007_199_254_740_992.0;

fn is_exact_f64_int(v: f64) -> bool {
    v.is_finite() && v.fract() == 0.0 && (-MAX_EXACT_F64_INT..=MAX_EXACT_F64_INT).contains(&v)
}

fn xlsx_cell_to_string(cell: &Data) -> Option<String> {
    match cell {
        Data::Empty | Data::Error(_) => None,
        Data::String(s) => Some(s.clone()),
        Data::Int(v) => Some(v.to_string()),
        Data::Float(v) => {
            if is_exact_f64_int(*v) {
                Some((*v as i64).to_string())
            } else {
                Some(v.to_string())
            }
        }
        Data::Bool(b) => Some(b.to_string()),
        Data::DateTime(dt) => dt
            .as_datetime()
            .map(|naive| naive.format("%Y-%m-%d %H:%M:%S").to_string())
            .or_else(|| Some(dt.as_f64().to_string())),
        Data::DateTimeIso(s) | Data::DurationIso(s) => Some(s.clone()),
    }
}

fn encode_zstd_parquet(
    schema: &SchemaRef,
    batches: &[RecordBatch],
    max_rows: usize,
    preview_limit: usize,
) -> Result<(Bytes, u64, Vec<serde_json::Value>), DatasetIngestError> {
    let zstd_level = ZstdLevel::try_new(3)
        .map_err(|e| DatasetIngestError::ParquetEncode(format!("invalid zstd level: {e}")))?;
    let props = WriterProperties::builder()
        .set_compression(Compression::ZSTD(zstd_level))
        .set_max_row_group_row_count(Some(PARQUET_ROW_GROUP_SIZE))
        .build();

    let mut buffer = Vec::new();
    let mut writer = ArrowWriter::try_new(&mut buffer, Arc::clone(schema), Some(props))
        .map_err(|e| DatasetIngestError::ParquetEncode(e.to_string()))?;

    let mut total_rows: u64 = 0;
    let mut preview_rows = Vec::with_capacity(preview_limit.min(64));

    for batch in batches {
        total_rows = total_rows.saturating_add(batch.num_rows() as u64);
        if total_rows > max_rows as u64 {
            return Err(DatasetIngestError::RowLimitExceeded { max_rows });
        }

        if preview_rows.len() < preview_limit {
            let take = (preview_limit - preview_rows.len()).min(batch.num_rows());
            for row_idx in 0..take {
                let mut obj = serde_json::Map::with_capacity(batch.num_columns());
                for (col_idx, field) in schema.fields().iter().enumerate() {
                    obj.insert(
                        field.name().clone(),
                        arrow_cell_to_json(batch.column(col_idx).as_ref(), row_idx),
                    );
                }
                preview_rows.push(serde_json::Value::Object(obj));
            }
        }

        writer
            .write(batch)
            .map_err(|e| DatasetIngestError::ParquetEncode(e.to_string()))?;
    }

    writer
        .close()
        .map_err(|e| DatasetIngestError::ParquetEncode(e.to_string()))?;

    Ok((Bytes::from(buffer), total_rows, preview_rows))
}

fn widen_data_type(a: &DataType, b: &DataType) -> DataType {
    if a == b {
        return a.clone();
    }
    if *a == DataType::Null {
        return b.clone();
    }
    if *b == DataType::Null {
        return a.clone();
    }

    let is_int = |dt: &DataType| {
        matches!(
            dt,
            DataType::Int8
                | DataType::Int16
                | DataType::Int32
                | DataType::Int64
                | DataType::UInt8
                | DataType::UInt16
                | DataType::UInt32
                | DataType::UInt64
        )
    };
    let is_float = |dt: &DataType| {
        matches!(
            dt,
            DataType::Float16 | DataType::Float32 | DataType::Float64
        )
    };

    if is_int(a) && is_int(b) {
        return DataType::Int64;
    }
    if (is_int(a) || is_float(a)) && (is_int(b) || is_float(b)) {
        return DataType::Float64;
    }
    if matches!(
        a,
        DataType::Date32 | DataType::Date64 | DataType::Timestamp(_, _)
    ) && matches!(
        b,
        DataType::Date32 | DataType::Date64 | DataType::Timestamp(_, _)
    ) {
        return DataType::Timestamp(TimeUnit::Microsecond, None);
    }

    DataType::Utf8
}

fn sha256_hex(bytes: &[u8]) -> String {
    let d = digest(&SHA256, bytes);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for b in d.as_ref() {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}
