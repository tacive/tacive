#![cfg(feature = "datasets")]

use std::collections::BTreeMap;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axum::body::to_bytes;
use futures_util::StreamExt;
use http::{HeaderMap, HeaderValue, header};
use serde_json::json;
use tacive_core::datasets::{
    DEFAULT_MAX_XLSX_UNZIPPED_BYTES, DatasetColumnType, DatasetDiskCache, DatasetEngineConfig,
    DatasetFormat, DatasetIngestError, DatasetQueryError, DatasetQueryExecutor,
    DatasetQueryRequest, DatasetTableSpec, InProcessDatasetExecutor, IngestOptions,
    csv_stream_http_response, ingest_bytes_to_parquet, normalize_positional_placeholders,
    wants_csv_response,
};
use tacive_core::handlers::db::RowFormat;
use uuid::Uuid;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("tacive-datasets-test-{label}-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Builds a minimal valid OOXML `.xlsx` workbook in memory with two sheets (`Summary`, `Orders`).
fn build_minimal_xlsx_bytes() -> Vec<u8> {
    let mut cursor = std::io::Cursor::new(Vec::new());
    {
        let mut zip = ZipWriter::new(&mut cursor);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);

        zip.start_file("[Content_Types].xml", opts).unwrap();
        zip.write_all(
            br#"<?xml version="1.0" encoding="UTF-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
  <Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
  <Override PartName="/xl/worksheets/sheet2.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
</Types>"#,
        )
        .unwrap();

        zip.start_file("_rels/.rels", opts).unwrap();
        zip.write_all(
            br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>
</Relationships>"#,
        )
        .unwrap();

        zip.start_file("xl/workbook.xml", opts).unwrap();
        zip.write_all(
            br#"<?xml version="1.0" encoding="UTF-8"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <sheets>
    <sheet name="Summary" sheetId="1" r:id="rId1"/>
    <sheet name="Orders" sheetId="2" r:id="rId2"/>
  </sheets>
</workbook>"#,
        )
        .unwrap();

        zip.start_file("xl/_rels/workbook.xml.rels", opts).unwrap();
        zip.write_all(
            br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
  <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet2.xml"/>
</Relationships>"#,
        )
        .unwrap();

        zip.start_file("xl/worksheets/sheet1.xml", opts).unwrap();
        zip.write_all(
            br#"<?xml version="1.0" encoding="UTF-8"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData>
    <row r="1"><c r="A1" t="inlineStr"><is><t>metric</t></is></c><c r="B1" t="inlineStr"><is><t>value</t></is></c></row>
    <row r="2"><c r="A2" t="inlineStr"><is><t>arr</t></is></c><c r="B2"><v>42000</v></c></row>
  </sheetData>
</worksheet>"#,
        )
        .unwrap();

        zip.start_file("xl/worksheets/sheet2.xml", opts).unwrap();
        zip.write_all(
            br#"<?xml version="1.0" encoding="UTF-8"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData>
    <row r="1">
      <c r="A1" t="inlineStr"><is><t>order_id</t></is></c>
      <c r="B1" t="inlineStr"><is><t>customer</t></is></c>
      <c r="C1" t="inlineStr"><is><t>total</t></is></c>
      <c r="D1" t="inlineStr"><is><t>paid</t></is></c>
    </row>
    <row r="2">
      <c r="A2"><v>101</v></c>
      <c r="B2" t="inlineStr"><is><t>Acme</t></is></c>
      <c r="C2"><v>199.5</v></c>
      <c r="D2" t="b"><v>1</v></c>
    </row>
    <row r="3">
      <c r="A3"><v>102</v></c>
      <c r="B3" t="inlineStr"><is><t>Globex</t></is></c>
      <c r="C3"><v>50</v></c>
      <c r="D3" t="b"><v>0</v></c>
    </row>
  </sheetData>
</worksheet>"#,
        )
        .unwrap();

        zip.finish().unwrap();
    }
    cursor.into_inner()
}

/// Builds a tiny compressed `.xlsx`-like ZIP whose single XML entry inflates past 50 MiB.
fn build_xlsx_zip_bomb(uncompressed_bytes: usize) -> Vec<u8> {
    let mut cursor = std::io::Cursor::new(Vec::new());
    {
        let mut zip = ZipWriter::new(&mut cursor);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        zip.start_file("xl/worksheets/sheet1.xml", opts).unwrap();
        let chunk = vec![b' '; 64 * 1024];
        let mut remaining = uncompressed_bytes;
        while remaining > 0 {
            let n = remaining.min(chunk.len());
            zip.write_all(&chunk[..n]).unwrap();
            remaining -= n;
        }
        zip.finish().unwrap();
    }
    cursor.into_inner()
}

#[tokio::test]
async fn csv_bom_delimiter_sniffing_type_overrides_preview_and_cache_query() {
    let dir = temp_dir("csv");
    let cache = DatasetDiskCache::open(dir.join("cache"), 16 * 1024 * 1024).unwrap();

    // UTF-8 BOM + semicolon-delimited CSV with leading-zero zip codes.
    let mut raw = vec![0xEF, 0xBB, 0xBF];
    raw.extend_from_slice(
        b"sku;zip_code;amount;region\nA-1;00123;42.50;west\nA-2;00456;17.50;east\nA-3;00123;10.00;west\n",
    );

    let mut overrides = BTreeMap::new();
    overrides.insert("zip_code".to_owned(), DatasetColumnType::String);

    let ingested = ingest_bytes_to_parquet(
        DatasetFormat::Csv,
        &raw,
        &IngestOptions {
            column_type_overrides: overrides,
            ..IngestOptions::default()
        },
    )
    .unwrap();

    assert_eq!(ingested.summary.detected_delimiter.as_deref(), Some(";"));
    assert_eq!(ingested.summary.row_count, 3);
    assert_eq!(ingested.summary.preview_rows.len(), 3);
    assert_eq!(ingested.summary.preview_rows[0]["zip_code"], json!("00123"));

    let key = DatasetDiskCache::managed_key(&ingested.summary.sha256);
    let parquet_path = cache.put_bytes(&key, &ingested.parquet).unwrap();
    assert_eq!(cache.get(&key), Some(parquet_path.clone()));

    let executor = InProcessDatasetExecutor::new(DatasetEngineConfig {
        spill_dir: dir.join("spill"),
        ..DatasetEngineConfig::default()
    })
    .unwrap();

    let res = executor
        .execute_json(DatasetQueryRequest {
            sql: "SELECT zip_code, SUM(amount) AS total, COUNT(*) AS cnt FROM sales GROUP BY zip_code ORDER BY zip_code".to_owned(),
            params: vec![],
            tables: vec![DatasetTableSpec::parquet_file("sales", &parquet_path)],
            max_rows: Some(100),
            timeout_ms: Some(5_000),
            row_format: RowFormat::Objects,
            query_id: None,
        })
        .await
        .unwrap();

    assert_eq!(res.row_count, 2);
    assert!(!res.truncated);
    assert_eq!(res.rows[0]["zip_code"], json!("00123"));
    assert_eq!(res.rows[0]["total"], json!(52.5));
    assert_eq!(res.rows[0]["cnt"], json!(2));
    assert_eq!(executor.active_reserved_memory_bytes(), 0);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn ndjson_and_xlsx_ingest_with_sheet_selection_and_sql() {
    let dir = temp_dir("ndjson-xlsx");

    let ndjson = br#"{"id":1,"name":"Ada","score":98.5}
{"id":2,"name":"Grace","score":99.5}
"#;
    let ndjson_ingested =
        ingest_bytes_to_parquet(DatasetFormat::Ndjson, ndjson, &IngestOptions::default()).unwrap();
    assert_eq!(ndjson_ingested.summary.row_count, 2);

    let xlsx_bytes = build_minimal_xlsx_bytes();
    let xlsx_ingested = ingest_bytes_to_parquet(
        DatasetFormat::Xlsx,
        &xlsx_bytes,
        &IngestOptions {
            sheet_name: Some("Orders".to_owned()),
            ..IngestOptions::default()
        },
    )
    .unwrap();
    assert_eq!(
        xlsx_ingested.summary.available_sheets,
        vec!["Summary".to_owned(), "Orders".to_owned()]
    );
    assert_eq!(
        xlsx_ingested.summary.selected_sheet.as_deref(),
        Some("Orders")
    );
    assert_eq!(xlsx_ingested.summary.row_count, 2);

    let orders_path = dir.join("orders.parquet");
    std::fs::write(&orders_path, &xlsx_ingested.parquet).unwrap();

    let executor = InProcessDatasetExecutor::new(DatasetEngineConfig {
        spill_dir: dir.join("spill"),
        ..DatasetEngineConfig::default()
    })
    .unwrap();

    let res = executor
        .execute_json(DatasetQueryRequest {
            sql: "SELECT customer, total, paid FROM orders WHERE paid = $1".to_owned(),
            params: vec![json!(true)],
            tables: vec![DatasetTableSpec::parquet_file("orders", &orders_path)],
            max_rows: None,
            timeout_ms: None,
            row_format: RowFormat::Objects,
            query_id: None,
        })
        .await
        .unwrap();

    assert_eq!(res.row_count, 1);
    assert_eq!(res.rows[0]["customer"], json!("Acme"));
    assert_eq!(res.rows[0]["total"], json!(199.5));
    assert_eq!(res.rows[0]["paid"], json!(true));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn xlsx_zip_bomb_and_parquet_decompression_bomb_are_rejected_cleanly() {
    // 1) XLSX zip-bomb (>50 MiB unzipped XML, tiny compressed payload <100 KiB).
    let bomb = build_xlsx_zip_bomb((DEFAULT_MAX_XLSX_UNZIPPED_BYTES as usize) + 1024 * 1024);
    assert!(
        bomb.len() < 256 * 1024,
        "zip bomb fixture should be tiny compressed (got {} bytes)",
        bomb.len()
    );
    let err =
        ingest_bytes_to_parquet(DatasetFormat::Xlsx, &bomb, &IngestOptions::default()).unwrap_err();
    assert!(
        matches!(err, DatasetIngestError::XlsxSafetyViolation { .. }),
        "expected XlsxSafetyViolation, got {err:?}"
    );

    // 2) Parquet decompression-bomb (tiny compressed Parquet whose footer reports > ceiling uncompressed).
    let mut csv = String::from("id,payload\n");
    let repeated = "A".repeat(4096);
    for i in 0..400 {
        csv.push_str(&format!("{i},{repeated}\n"));
    }
    let ingested = ingest_bytes_to_parquet(
        DatasetFormat::Csv,
        csv.as_bytes(),
        &IngestOptions::default(),
    )
    .unwrap();
    // Highly repetitive 1.6+ MiB payload compresses to a few KB in Zstd Parquet.
    assert!(ingested.parquet.len() < 32 * 1024);

    let err = ingest_bytes_to_parquet(
        DatasetFormat::Parquet,
        &ingested.parquet,
        &IngestOptions {
            max_parquet_uncompressed_bytes: 256 * 1024,
            ..IngestOptions::default()
        },
    )
    .unwrap_err();
    assert!(
        matches!(err, DatasetIngestError::ParquetTooLargeUncompressed { .. }),
        "expected ParquetTooLargeUncompressed, got {err:?}"
    );
}

#[tokio::test]
async fn parameterized_queries_cte_explain_truncation_and_readonly_sandbox() {
    let dir = temp_dir("params-sandbox");
    let csv = b"id,city,note,amount\n1,Austin,hello?,10\n2,Boston,world?,25\n3,Austin,ok,30\n4,Denver,hi,40\n";
    let ingested =
        ingest_bytes_to_parquet(DatasetFormat::Csv, csv, &IngestOptions::default()).unwrap();
    let path = dir.join("orders.parquet");
    std::fs::write(&path, &ingested.parquet).unwrap();

    let executor = InProcessDatasetExecutor::new(DatasetEngineConfig {
        spill_dir: dir.join("spill"),
        ..DatasetEngineConfig::default()
    })
    .unwrap();

    // Ensure `?` inside string literals is untouched while positional `?` converts to `$1, $2`.
    assert_eq!(
        normalize_positional_placeholders(
            "SELECT * FROM orders WHERE note = 'hello?' AND city = ? AND amount >= ?"
        ),
        "SELECT * FROM orders WHERE note = 'hello?' AND city = $1 AND amount >= $2"
    );

    // `$1` + `$2` CTE query
    let cte = executor
        .execute_json(DatasetQueryRequest {
            sql: "WITH filtered AS (SELECT city, amount FROM orders WHERE city = $1 AND amount >= $2) SELECT city, SUM(amount) AS total FROM filtered GROUP BY city".to_owned(),
            params: vec![json!("Austin"), json!(15)],
            tables: vec![DatasetTableSpec::parquet_file("orders", &path)],
            max_rows: None,
            timeout_ms: None,
            row_format: RowFormat::Objects,
            query_id: None,
        })
        .await
        .unwrap();
    assert_eq!(cte.row_count, 1);
    assert_eq!(cte.rows[0]["total"], json!(30));

    // `?` placeholder + RowFormat::Arrays + truncation at max_rows = 2
    let qmark = executor
        .execute_json(DatasetQueryRequest {
            sql: "SELECT id, city FROM orders WHERE amount >= ? ORDER BY id".to_owned(),
            params: vec![json!(10)],
            tables: vec![DatasetTableSpec::parquet_file("orders", &path)],
            max_rows: Some(2),
            timeout_ms: None,
            row_format: RowFormat::Arrays,
            query_id: None,
        })
        .await
        .unwrap();
    assert_eq!(qmark.row_count, 2);
    assert!(qmark.truncated);
    assert_eq!(qmark.rows[0], json!([1, "Austin"]));

    // EXPLAIN is allowed
    let explain = executor
        .execute_json(DatasetQueryRequest {
            sql: "EXPLAIN SELECT COUNT(*) FROM orders".to_owned(),
            params: vec![],
            tables: vec![DatasetTableSpec::parquet_file("orders", &path)],
            max_rows: None,
            timeout_ms: None,
            row_format: RowFormat::Objects,
            query_id: None,
        })
        .await
        .unwrap();
    assert!(explain.row_count >= 1);

    // Non-read-only operations and arbitrary filesystem reads must fail closed.
    for blocked_sql in [
        "INSERT INTO orders VALUES (9, 'X', 'y', 1)",
        "DELETE FROM orders",
        "DROP TABLE orders",
        "CREATE TABLE evil (id INT)",
        "COPY orders TO '/tmp/evil.csv'",
        "SELECT 1; DROP TABLE orders",
        "SELECT * FROM '/etc/passwd'",
    ] {
        let err = executor
            .execute_json(DatasetQueryRequest {
                sql: blocked_sql.to_owned(),
                params: vec![],
                tables: vec![DatasetTableSpec::parquet_file("orders", &path)],
                max_rows: None,
                timeout_ms: None,
                row_format: RowFormat::Objects,
                query_id: None,
            })
            .await
            .unwrap_err();
        assert!(
            matches!(
                err,
                DatasetQueryError::ReadOnlyViolation(_)
                    | DatasetQueryError::InvalidRequest(_)
                    | DatasetQueryError::Execution(_)
            ),
            "expected blocked query `{blocked_sql}` to fail cleanly, got {err:?}"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn streaming_csv_export_handles_rfc4180_quoting_and_zero_rows() {
    let dir = temp_dir("csv-stream");
    let csv = b"id,label,amount\n1,\"Acme, Inc.\",100\n2,\"Line \"\"B\"\"\",200\n";
    let ingested =
        ingest_bytes_to_parquet(DatasetFormat::Csv, csv, &IngestOptions::default()).unwrap();
    let path = dir.join("items.parquet");
    std::fs::write(&path, &ingested.parquet).unwrap();

    let mut headers = HeaderMap::new();
    headers.insert(header::ACCEPT, HeaderValue::from_static("text/csv"));
    assert!(wants_csv_response(&headers));

    let executor = InProcessDatasetExecutor::new(DatasetEngineConfig {
        spill_dir: dir.join("spill"),
        ..DatasetEngineConfig::default()
    })
    .unwrap();

    let stream = executor
        .execute_csv_stream(DatasetQueryRequest {
            sql: "SELECT id, label, amount FROM items ORDER BY id".to_owned(),
            params: vec![],
            tables: vec![DatasetTableSpec::parquet_file("items", &path)],
            max_rows: Some(10),
            timeout_ms: Some(5_000),
            row_format: RowFormat::Objects,
            query_id: None,
        })
        .await
        .unwrap();

    let resp = csv_stream_http_response(stream, Some("export.csv"));
    assert_eq!(resp.status(), http::StatusCode::OK);
    assert_eq!(
        resp.headers().get(header::CONTENT_TYPE).unwrap(),
        "text/csv; charset=utf-8"
    );
    let body = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
    let text = String::from_utf8(body.to_vec()).unwrap();
    assert!(text.contains("id,label,amount"));
    assert!(text.contains("1,\"Acme, Inc.\",100"));
    assert!(text.contains("2,\"Line \"\"B\"\"\",200"));

    // Zero-row query still emits valid CSV header.
    let mut empty_stream = executor
        .execute_csv_stream(DatasetQueryRequest {
            sql: "SELECT id, label FROM items WHERE id = -1".to_owned(),
            params: vec![],
            tables: vec![DatasetTableSpec::parquet_file("items", &path)],
            max_rows: Some(10),
            timeout_ms: Some(5_000),
            row_format: RowFormat::Objects,
            query_id: None,
        })
        .await
        .unwrap();
    let mut empty_bytes = Vec::new();
    while let Some(chunk) = empty_stream.next().await {
        empty_bytes.extend_from_slice(&chunk.unwrap());
    }
    assert_eq!(String::from_utf8(empty_bytes).unwrap().trim(), "id,label");

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn multi_file_schema_drift_widens_types_and_null_fills_missing_columns() {
    let dir = temp_dir("schema-drift");
    // File 1: amount is integer, has region, no discount.
    let f1 = ingest_bytes_to_parquet(
        DatasetFormat::Csv,
        b"id,amount,region\n1,10,west\n2,20,east\n",
        &IngestOptions::default(),
    )
    .unwrap();
    // File 2: amount is float, no region, adds discount.
    let f2 = ingest_bytes_to_parquet(
        DatasetFormat::Csv,
        b"id,amount,discount\n3,30.5,5.0\n",
        &IngestOptions::default(),
    )
    .unwrap();

    let p1 = dir.join("part1.parquet");
    let p2 = dir.join("part2.parquet");
    std::fs::write(&p1, &f1.parquet).unwrap();
    std::fs::write(&p2, &f2.parquet).unwrap();

    let executor = InProcessDatasetExecutor::new(DatasetEngineConfig {
        spill_dir: dir.join("spill"),
        ..DatasetEngineConfig::default()
    })
    .unwrap();

    let res = executor
        .execute_json(DatasetQueryRequest {
            sql: "SELECT id, amount, region, discount FROM exports ORDER BY id".to_owned(),
            params: vec![],
            tables: vec![DatasetTableSpec::parquet_files(
                "exports",
                vec![p1, p2],
                BTreeMap::new(),
            )],
            max_rows: None,
            timeout_ms: None,
            row_format: RowFormat::Objects,
            query_id: None,
        })
        .await
        .unwrap();

    assert_eq!(res.row_count, 3);
    assert_eq!(
        res.rows[0],
        json!({"id": 1, "amount": 10.0, "region": "west", "discount": null})
    );
    assert_eq!(
        res.rows[2],
        json!({"id": 3, "amount": 30.5, "region": null, "discount": 5.0})
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn idle_zero_memory_concurrent_burst_and_spill_ceiling_are_respected() {
    let dir = temp_dir("burst-spill");

    let mut csv = String::from("id,grp,payload\n");
    for i in 0..8_000 {
        csv.push_str(&format!("{i},g{},val_{:05}_padding_text\n", i % 50, i));
    }
    let ingested = ingest_bytes_to_parquet(
        DatasetFormat::Csv,
        csv.as_bytes(),
        &IngestOptions::default(),
    )
    .unwrap();
    let path = dir.join("big.parquet");
    std::fs::write(&path, &ingested.parquet).unwrap();

    let ceiling = 8 * 1024 * 1024; // 8 MiB node ceiling
    let executor = Arc::new(
        InProcessDatasetExecutor::new(DatasetEngineConfig {
            max_concurrent_queries: 3,
            per_query_memory_bytes: 3 * 1024 * 1024, // 3 MiB per query (spills if needed)
            node_memory_ceiling_bytes: ceiling,
            spill_dir: dir.join("spill"),
            ..DatasetEngineConfig::default()
        })
        .unwrap(),
    );

    // Idle memory overhead must be 0 bytes before any query runs.
    assert_eq!(executor.active_reserved_memory_bytes(), 0);
    assert_eq!(executor.available_concurrency_permits(), 3);

    // Fire 10 concurrent sort + aggregate queries against 3 semaphore slots.
    let mut handles = Vec::new();
    for _ in 0..10 {
        let exec = Arc::clone(&executor);
        let p = path.clone();
        handles.push(tokio::spawn(async move {
            exec.execute_json(DatasetQueryRequest {
                sql: "SELECT grp, COUNT(*) AS cnt, MAX(payload) AS top_val FROM big GROUP BY grp ORDER BY cnt DESC, grp ASC".to_owned(),
                params: vec![],
                tables: vec![DatasetTableSpec::parquet_file("big", &p)],
                max_rows: Some(100),
                timeout_ms: Some(15_000),
                row_format: RowFormat::Objects,
                query_id: None,
            })
            .await
        }));
    }

    for h in handles {
        let res = h.await.unwrap().unwrap();
        assert_eq!(res.row_count, 50);
    }

    // All permits and memory must return to 0, and peak reserved must never exceed node ceiling.
    assert_eq!(executor.available_concurrency_permits(), 3);
    assert_eq!(executor.active_reserved_memory_bytes(), 0);
    assert!(
        executor.peak_reserved_memory_bytes() <= ceiling,
        "peak reserved {} exceeded node ceiling {}",
        executor.peak_reserved_memory_bytes(),
        ceiling
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn cancel_by_query_id_and_drop_abort_release_resources() {
    let dir = temp_dir("cancel");

    let mut csv = String::from("id\n");
    for i in 0..3_000 {
        csv.push_str(&format!("{i}\n"));
    }
    let ingested = ingest_bytes_to_parquet(
        DatasetFormat::Csv,
        csv.as_bytes(),
        &IngestOptions::default(),
    )
    .unwrap();
    let path = dir.join("nums.parquet");
    std::fs::write(&path, &ingested.parquet).unwrap();

    let executor = Arc::new(
        InProcessDatasetExecutor::new(DatasetEngineConfig {
            max_concurrent_queries: 2,
            spill_dir: dir.join("spill"),
            ..DatasetEngineConfig::default()
        })
        .unwrap(),
    );

    // Launch an expensive cross-join (9,000,000 rows) with a query_id, then cancel it.
    let exec_bg = Arc::clone(&executor);
    let path_bg = path.clone();
    let query_task = tokio::spawn(async move {
        exec_bg
            .execute_json(DatasetQueryRequest {
                sql: "SELECT COUNT(*) FROM nums a CROSS JOIN nums b WHERE (a.id + b.id) % 7 = 0"
                    .to_owned(),
                params: vec![],
                tables: vec![DatasetTableSpec::parquet_file("nums", &path_bg)],
                max_rows: Some(10),
                timeout_ms: Some(15_000),
                row_format: RowFormat::Objects,
                query_id: Some("q-cancel-me".to_owned()),
            })
            .await
    });

    // Wait briefly until query_id registers, then cancel.
    let mut cancelled = false;
    for _ in 0..100 {
        if executor.cancel("q-cancel-me").await {
            cancelled = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let outcome = query_task.await.unwrap();
    if cancelled {
        assert!(
            matches!(outcome, Err(DatasetQueryError::Cancelled)),
            "expected Cancelled after cancel(), got {outcome:?}"
        );
    }

    // Wait briefly for compute task cleanup, then verify idle state.
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(executor.active_query_count(), 0);
    assert_eq!(executor.available_concurrency_permits(), 2);
    assert_eq!(executor.active_reserved_memory_bytes(), 0);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn csv_type_drift_past_1000_rows_sandbox_escapes_and_error_scrubbing() {
    let dir = temp_dir("hardening");

    // 1. Type drift past row 1,000: rows 1..=1019 are integers, row 1020 introduces "TBD".
    let mut csv = String::from("id,code\n");
    for i in 1..=1019 {
        csv.push_str(&format!("{i},{i}\n"));
    }
    csv.push_str("1020,TBD\n");

    let ingested = ingest_bytes_to_parquet(
        DatasetFormat::Csv,
        csv.as_bytes(),
        &IngestOptions::default(),
    )
    .expect("full-file CSV schema inference must handle type drift past row 1000");
    assert_eq!(ingested.summary.row_count, 1020);
    let code_col = ingested
        .summary
        .columns
        .iter()
        .find(|c| c.name == "code")
        .unwrap();
    assert_eq!(code_col.type_name, "text");

    let pq_path = dir.join("drift.parquet");
    std::fs::write(&pq_path, &ingested.parquet).unwrap();

    // 2. Footer-only file validator succeeds on valid file and rejects tight uncompressed cap.
    let (uncompressed, rows) = tacive_core::datasets::validate_parquet_file_uncompressed_safety(
        &pq_path,
        16 * 1024 * 1024,
        10_000,
    )
    .unwrap();
    assert_eq!(rows, 1020);
    assert!(uncompressed > 0);
    assert!(matches!(
        tacive_core::datasets::validate_parquet_file_uncompressed_safety(&pq_path, 1, 10_000),
        Err(DatasetIngestError::ParquetTooLargeUncompressed { .. })
    ));

    // 3. Sandboxed executor blocks local filesystem reads, URL tables, and COPY/DDL escapes.
    let executor = InProcessDatasetExecutor::new(DatasetEngineConfig {
        spill_dir: dir.join("spill"),
        ..DatasetEngineConfig::default()
    })
    .unwrap();

    for blocked_sql in [
        "SELECT * FROM '/etc/passwd'",
        "SELECT * FROM read_parquet('/etc/passwd')",
        "COPY (SELECT 1) TO '/tmp/escape.csv'",
        "CREATE EXTERNAL TABLE leak STORED AS CSV LOCATION '/etc/passwd'",
    ] {
        let res = executor
            .execute_json(DatasetQueryRequest {
                sql: blocked_sql.to_owned(),
                params: vec![],
                tables: vec![DatasetTableSpec::parquet_file("drift", &pq_path)],
                max_rows: Some(10),
                timeout_ms: Some(5_000),
                row_format: RowFormat::Objects,
                query_id: None,
            })
            .await;
        assert!(
            res.is_err(),
            "sandbox must block filesystem/escape SQL: {blocked_sql}"
        );
    }

    // 4. Error sanitization scrubs local spill/cache paths before returning to callers.
    let err = DatasetQueryError::Execution(
        "I/O failure reading /tmp/tacive-dataset-cache/abcdef1234.parquet in /tmp/tacive-datafusion-spill/q-1"
            .to_owned(),
    )
    .into_handler_error();
    assert!(
        !err.message.contains("/tmp/"),
        "leaked /tmp/ path: {}",
        err.message
    );
    assert!(
        !err.message.contains("tacive-dataset-cache"),
        "leaked cache path: {}",
        err.message
    );
    assert!(
        !err.message.contains("tacive-datafusion-spill"),
        "leaked spill path: {}",
        err.message
    );

    let _ = std::fs::remove_dir_all(&dir);
}
