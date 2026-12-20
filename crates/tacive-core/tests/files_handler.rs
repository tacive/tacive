#![cfg(feature = "files")]

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::body::{Body, Bytes, to_bytes};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use russh::keys::{HashAlg, PrivateKey, ssh_key};
use russh::server::{Auth, ChannelOpenHandle, Msg, Server as _, Session};
use russh_sftp::protocol::{
    Attrs, Data, FileAttributes, Handle, Name, OpenFlags, SftpHandle, Status,
    StatusCode as SftpCode, Version,
};
use serde_json::{Value, json};
use tacive_core::handlers::files::{DEFAULT_MAX_STREAM_BYTES, DEFAULT_STREAM_TIMEOUT_MS};
use tacive_core::{
    AppState, AuthProviderRegistry, ConnectorRegistry, FilesHandler, FilesSourceConfig,
    LiveMetricsHub, McpCaller, McpServerMetrics, MemoryAccessLogSink, MemoryCapacityCoordinator,
    MemoryResponseCache, MemoryVaultStore, OAuthConnectEngine, ResolverMode, SecretSealer,
    SidecarRegistry, SourceConfig, SourceRegistry, TokenMcpAuthVerifier, Vault,
    build_source_entry_with_policy, default_http_client, handle_jsonrpc_value,
};
use tacive_sdk::{
    CallerIdentity, ControlCtx, Handler, PolicyEffect, PolicyStatement, RequestCtx,
    SourceLimitConfig, SourcePolicy,
};
use tokio::net::TcpListener;

type MultipartUploads = Arc<Mutex<HashMap<String, (String, BTreeMap<u32, Vec<u8>>)>>>;

#[derive(Clone, Default)]
struct MockS3State {
    objects: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
    uploads: MultipartUploads,
    last_auth: Arc<Mutex<Option<String>>>,
    ignore_range: Arc<AtomicBool>,
    multipart_started: Arc<AtomicUsize>,
    multipart_parts: Arc<AtomicUsize>,
    multipart_completed: Arc<AtomicUsize>,
    multipart_aborted: Arc<AtomicUsize>,
    simulate_complete_conflict: Arc<AtomicBool>,
    last_complete_if_none_match: Arc<Mutex<Option<String>>>,
}

async fn mock_s3_root(
    State(state): State<MockS3State>,
    Query(q): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    if let Some(auth) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        *state.last_auth.lock().unwrap() = Some(auth.to_owned());
    }
    let prefix = q.get("prefix").map(String::as_str).unwrap_or("");
    let delimiter = q.get("delimiter").map(String::as_str);
    let max_keys = q
        .get("max-keys")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(1000);
    let cursor = q
        .get("continuation-token")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(0);

    let mut items: Vec<(bool, String, usize)> = Vec::new();
    let mut seen_prefixes = BTreeSet::new();
    for (k, v) in state.objects.lock().unwrap().iter() {
        if !k.starts_with(prefix) {
            continue;
        }
        if let Some(delim) = delimiter {
            let rest = &k[prefix.len()..];
            if let Some(idx) = rest.find(delim) {
                let cp = format!("{prefix}{}", &rest[..idx + delim.len()]);
                if seen_prefixes.insert(cp.clone()) {
                    items.push((true, cp, 0));
                }
                continue;
            }
        }
        items.push((false, k.clone(), v.len()));
    }

    let slice_start = cursor.min(items.len());
    let slice_end = slice_start.saturating_add(max_keys).min(items.len());
    let truncated = slice_end < items.len();

    let mut xml = String::from(r#"<?xml version="1.0" encoding="UTF-8"?><ListBucketResult>"#);
    xml.push_str(&format!("<IsTruncated>{truncated}</IsTruncated>"));
    if truncated {
        xml.push_str(&format!(
            "<NextContinuationToken>{slice_end}</NextContinuationToken>"
        ));
    }
    for (is_prefix, name, size) in &items[slice_start..slice_end] {
        if *is_prefix {
            xml.push_str(&format!(
                "<CommonPrefixes><Prefix>{name}</Prefix></CommonPrefixes>"
            ));
        } else {
            xml.push_str(&format!(
                "<Contents><Key>{name}</Key><Size>{size}</Size><LastModified>2026-12-15T10:00:00Z</LastModified><ETag>\"etag-{size}\"</ETag></Contents>"
            ));
        }
    }
    xml.push_str("</ListBucketResult>");
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/xml")],
        xml,
    )
        .into_response()
}

async fn mock_s3_bucket_root(
    State(state): State<MockS3State>,
    Query(q): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    mock_s3_root(State(state), Query(q), headers).await
}

async fn mock_s3_object(
    State(state): State<MockS3State>,
    Path((_bucket, key)): Path<(String, String)>,
    Query(q): Query<HashMap<String, String>>,
    method: http::Method,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Some(auth) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        *state.last_auth.lock().unwrap() = Some(auth.to_owned());
    }
    match method {
        http::Method::POST => {
            if q.contains_key("uploads") {
                let uid = format!(
                    "up-{}",
                    state.multipart_started.fetch_add(1, Ordering::SeqCst) + 1
                );
                state
                    .uploads
                    .lock()
                    .unwrap()
                    .insert(uid.clone(), (key, BTreeMap::new()));
                let xml = format!(
                    "<InitiateMultipartUploadResult><UploadId>{uid}</UploadId></InitiateMultipartUploadResult>"
                );
                return (
                    StatusCode::OK,
                    [(header::CONTENT_TYPE, "application/xml")],
                    xml,
                )
                    .into_response();
            }
            if let Some(uid) = q.get("uploadId") {
                *state.last_complete_if_none_match.lock().unwrap() = headers
                    .get(header::IF_NONE_MATCH)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                if state.simulate_complete_conflict.load(Ordering::SeqCst)
                    && headers
                        .get(header::IF_NONE_MATCH)
                        .and_then(|v| v.to_str().ok())
                        == Some("*")
                {
                    return (
                        StatusCode::PRECONDITION_FAILED,
                        "<Error><Code>PreconditionFailed</Code><Message>object already exists</Message></Error>",
                    )
                        .into_response();
                }
                let mut uploads = state.uploads.lock().unwrap();
                let Some((dest_key, parts)) = uploads.remove(uid) else {
                    return (
                        StatusCode::NOT_FOUND,
                        "<Error><Code>NoSuchUpload</Code><Message>missing upload</Message></Error>",
                    )
                        .into_response();
                };
                let mut assembled = Vec::new();
                for (_num, chunk) in parts {
                    assembled.extend_from_slice(&chunk);
                }
                let total = assembled.len();
                state.objects.lock().unwrap().insert(dest_key, assembled);
                state.multipart_completed.fetch_add(1, Ordering::SeqCst);
                let xml = format!(
                    "<CompleteMultipartUploadResult><ETag>\"mp-{total}\"</ETag></CompleteMultipartUploadResult>"
                );
                return (
                    StatusCode::OK,
                    [(header::CONTENT_TYPE, "application/xml")],
                    xml,
                )
                    .into_response();
            }
            StatusCode::BAD_REQUEST.into_response()
        }
        http::Method::HEAD => {
            let map = state.objects.lock().unwrap();
            let Some(data) = map.get(&key) else {
                return (
                    StatusCode::NOT_FOUND,
                    "<Error><Code>NoSuchKey</Code><Message>not found</Message></Error>",
                )
                    .into_response();
            };
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_LENGTH, data.len().to_string())
                .header(header::ETAG, format!("\"etag-{}\"", data.len()))
                .header(header::CONTENT_TYPE, "text/csv")
                .header(header::LAST_MODIFIED, "Tue, 15 Dec 2026 10:00:00 GMT")
                .body(Body::empty())
                .unwrap()
        }
        http::Method::GET => {
            let map = state.objects.lock().unwrap();
            let Some(data) = map.get(&key) else {
                return (
                    StatusCode::NOT_FOUND,
                    "<Error><Code>NoSuchKey</Code><Message>not found</Message></Error>",
                )
                    .into_response();
            };
            let etag = format!("\"etag-{}\"", data.len());
            if headers
                .get(header::IF_NONE_MATCH)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v == etag)
            {
                return Response::builder()
                    .status(StatusCode::NOT_MODIFIED)
                    .header(header::ETAG, etag)
                    .body(Body::empty())
                    .unwrap();
            }
            if !state.ignore_range.load(Ordering::SeqCst)
                && let Some(range_hdr) = headers.get(header::RANGE).and_then(|v| v.to_str().ok())
                && let Some(spec) = range_hdr.strip_prefix("bytes=")
                && let Some((s, e)) = spec.split_once('-')
            {
                let start = s.parse::<usize>().unwrap_or(0);
                if start >= data.len() {
                    return Response::builder()
                        .status(StatusCode::RANGE_NOT_SATISFIABLE)
                        .header(header::CONTENT_RANGE, format!("bytes */{}", data.len()))
                        .body(Body::empty())
                        .unwrap();
                }
                let end = e
                    .parse::<usize>()
                    .unwrap_or(data.len().saturating_sub(1))
                    .min(data.len().saturating_sub(1));
                let slice = data[start..=end].to_vec();
                return Response::builder()
                    .status(StatusCode::PARTIAL_CONTENT)
                    .header(
                        header::CONTENT_RANGE,
                        format!("bytes {start}-{end}/{}", data.len()),
                    )
                    .header(header::CONTENT_LENGTH, slice.len().to_string())
                    .header(header::ETAG, etag)
                    .body(Body::from(slice))
                    .unwrap();
            }
            let inferred_ct = if key.ends_with(".html") {
                "text/html; charset=utf-8"
            } else if key.ends_with(".svg") {
                "image/svg+xml"
            } else if key.ends_with(".json") {
                "application/json"
            } else {
                "text/plain"
            };
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, inferred_ct)
                .header(header::CONTENT_LENGTH, data.len().to_string())
                .header(header::ETAG, etag)
                .body(Body::from(data.clone()))
                .unwrap()
        }
        http::Method::PUT => {
            if let (Some(uid), Some(part_s)) = (q.get("uploadId"), q.get("partNumber")) {
                let part_num = part_s.parse::<u32>().unwrap_or(1);
                let part_data = if let Some(copy_src) = headers
                    .get("x-amz-copy-source")
                    .and_then(|v| v.to_str().ok())
                {
                    let decoded = copy_src
                        .trim_start_matches('/')
                        .split_once('/')
                        .map(|(_, k)| k.replace("%20", " "))
                        .unwrap_or_default();
                    let map = state.objects.lock().unwrap();
                    let Some(src) = map.get(&decoded) else {
                        return (
                            StatusCode::NOT_FOUND,
                            "<Error><Code>NoSuchKey</Code><Message>missing src</Message></Error>",
                        )
                            .into_response();
                    };
                    if let Some(range) = headers
                        .get("x-amz-copy-source-range")
                        .and_then(|v| v.to_str().ok())
                        .and_then(|r| r.strip_prefix("bytes="))
                        && let Some((s, e)) = range.split_once('-')
                    {
                        let start = s.parse::<usize>().unwrap_or(0);
                        let end = e
                            .parse::<usize>()
                            .unwrap_or(src.len().saturating_sub(1))
                            .min(src.len().saturating_sub(1));
                        src[start..=end].to_vec()
                    } else {
                        src.clone()
                    }
                } else {
                    body.to_vec()
                };
                let etag = format!("part-{part_num}-{}", part_data.len());
                if let Some((_, parts)) = state.uploads.lock().unwrap().get_mut(uid) {
                    parts.insert(part_num, part_data);
                }
                state.multipart_parts.fetch_add(1, Ordering::SeqCst);
                if headers.contains_key("x-amz-copy-source") {
                    let xml = format!("<CopyPartResult><ETag>\"{etag}\"</ETag></CopyPartResult>");
                    return (
                        StatusCode::OK,
                        [(header::CONTENT_TYPE, "application/xml")],
                        xml,
                    )
                        .into_response();
                }
                return Response::builder()
                    .status(StatusCode::OK)
                    .header(header::ETAG, format!("\"{etag}\""))
                    .body(Body::empty())
                    .unwrap();
            }

            let mut map = state.objects.lock().unwrap();
            if headers
                .get(header::IF_NONE_MATCH)
                .and_then(|v| v.to_str().ok())
                == Some("*")
                && map.contains_key(&key)
            {
                return (
                    StatusCode::PRECONDITION_FAILED,
                    "<Error><Code>PreconditionFailed</Code><Message>exists</Message></Error>",
                )
                    .into_response();
            }
            if let Some(copy_src) = headers
                .get("x-amz-copy-source")
                .and_then(|v| v.to_str().ok())
            {
                let decoded = copy_src
                    .trim_start_matches('/')
                    .split_once('/')
                    .map(|(_, k)| k.replace("%20", " "))
                    .unwrap_or_default();
                let Some(existing) = map.get(&decoded).cloned() else {
                    return (
                        StatusCode::NOT_FOUND,
                        "<Error><Code>NoSuchKey</Code><Message>missing src</Message></Error>",
                    )
                        .into_response();
                };
                map.insert(key, existing);
                return (
                    StatusCode::OK,
                    "<CopyObjectResult><ETag>\"copied\"</ETag></CopyObjectResult>",
                )
                    .into_response();
            }
            let len = body.len();
            map.insert(key, body.to_vec());
            Response::builder()
                .status(StatusCode::OK)
                .header(header::ETAG, format!("\"etag-{len}\""))
                .body(Body::empty())
                .unwrap()
        }
        http::Method::DELETE => {
            if let Some(uid) = q.get("uploadId") {
                state.uploads.lock().unwrap().remove(uid);
                state.multipart_aborted.fetch_add(1, Ordering::SeqCst);
                return StatusCode::NO_CONTENT.into_response();
            }
            state.objects.lock().unwrap().remove(&key);
            StatusCode::NO_CONTENT.into_response()
        }
        _ => StatusCode::METHOD_NOT_ALLOWED.into_response(),
    }
}

async fn start_mock_s3() -> (String, MockS3State) {
    let state = MockS3State::default();
    let app = Router::new()
        .route("/{bucket}", get(mock_s3_bucket_root))
        .route("/{bucket}/", get(mock_s3_root))
        .route("/{bucket}/{*key}", any(mock_s3_object))
        .with_state(state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), state)
}

async fn build_app_state(
    source_id: &str,
    cfg: SourceConfig,
) -> (Arc<AppState>, Arc<MemoryAccessLogSink>) {
    let http_client = default_http_client().unwrap();
    let vault = Arc::new(Vault::new(
        SecretSealer::ephemeral().unwrap(),
        Arc::new(MemoryVaultStore::default()),
        http_client.clone(),
    ));
    let logs = Arc::new(MemoryAccessLogSink::default());
    let connectors = Arc::new(ConnectorRegistry::with_official());
    let auth_providers = Arc::new(AuthProviderRegistry::with_official());
    let sidecars = Arc::new(SidecarRegistry::new());
    let response_cache = Arc::new(MemoryResponseCache::new());
    let capacity = Arc::new(MemoryCapacityCoordinator::new());

    let registry = SourceRegistry::new();
    let entry = build_source_entry_with_policy(
        source_id,
        &cfg,
        &connectors,
        &auth_providers,
        &sidecars,
        &http_client,
        &vault,
        response_cache.clone(),
        capacity.clone(),
        None,
        false,
    )
    .await
    .expect("source entry should build");
    registry.upsert(Arc::new(entry));

    let state = Arc::new(AppState {
        resolver: ResolverMode::Path,
        sources: registry,
        connectors,
        auth_providers,
        sidecars,
        vault,
        response_cache,
        capacity,
        http_client,
        oauth_connect: Arc::new(OAuthConnectEngine::new()),
        public_base_url: None,
        log_sink: logs.clone(),
        log_batcher: None,
        log_store: None,
        live_hub: Arc::new(LiveMetricsHub::new()),
        admin_token: None,
        mcp_auth: Arc::new(TokenMcpAuthVerifier::default()),
        mcp_metrics: Arc::new(McpServerMetrics::default()),
    });
    (state, logs)
}

fn file_caller(read_only: bool) -> McpCaller {
    McpCaller {
        subject: "user:tester".to_owned(),
        is_admin: true,
        allowed_sources: None,
        identity: CallerIdentity {
            subject: Some("user:tester".to_owned()),
            read_only,
            ..Default::default()
        },
    }
}

fn extract_tool_body(resp: &Value) -> Value {
    let parsed: Value =
        serde_json::from_str(resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    parsed.get("body").cloned().unwrap_or(parsed)
}

#[tokio::test]
async fn s3_files_source_supports_crud_policy_filtering_preview_and_mcp_tools() {
    let (endpoint, mock) = start_mock_s3().await;
    {
        let mut objs = mock.objects.lock().unwrap();
        objs.insert(
            "tenant/outbound/shipments.csv".to_owned(),
            b"id,qty\n101,5\n102,9\n".to_vec(),
        );
        objs.insert("tenant/outbound/empty.txt".to_owned(), Vec::new());
        objs.insert(
            "tenant/outbound/payroll/secret.csv".to_owned(),
            b"name,salary\nalice,999\n".to_vec(),
        );
        objs.insert(
            "other-tenant/leak.txt".to_owned(),
            b"should-never-appear".to_vec(),
        );
    }

    let policy = SourcePolicy {
        statements: vec![
            PolicyStatement {
                id: None,
                description: None,
                effect: PolicyEffect::Allow,
                actions: vec!["file:*".into()],
                resources: vec!["/**".into()],
                when: BTreeMap::new(),
            },
            PolicyStatement {
                id: None,
                description: None,
                effect: PolicyEffect::Deny,
                actions: vec!["file:*".into()],
                resources: vec!["/outbound/payroll/**".into()],
                when: BTreeMap::new(),
            },
        ],
        ..Default::default()
    };

    let cfg = SourceConfig {
        connector: Some("s3".to_owned()),
        handler: Some("files".to_owned()),
        settings: json!({
            "protocol": "s3",
            "bucket": "demo-bucket",
            "region": "us-east-1",
            "endpoint": endpoint,
            "path_style": true,
            "root_prefix": "/tenant",
            "read_only": false,
            "max_read_bytes": 1024
        }),
        secret: Some(tacive_core::config::SecretConfig {
            access_key_id: Some("AKIAEXAMPLE".to_owned()),
            secret_access_key: Some("SECRETEXAMPLE".to_owned()),
            ..Default::default()
        }),
        policy: Some(policy),
        limits: SourceLimitConfig::default(),
        ..Default::default()
    };

    let (state, logs) = build_app_state("partner-s3", cfg).await;
    let caller = file_caller(false);

    // 1. tools/list exposes all 6 file tools for writable caller
    let list_tools = handle_jsonrpc_value(
        &state,
        &caller,
        None,
        json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }),
    )
    .await
    .unwrap();
    let names: Vec<&str> = list_tools["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    for expected in [
        "source_list_files",
        "source_stat_file",
        "source_read_file",
        "source_write_file",
        "source_move_file",
        "source_delete_file",
    ] {
        assert!(
            names.contains(&expected),
            "missing tool {expected} in {names:?}"
        );
    }

    // Read-only caller hides write tools
    let ro_tools = handle_jsonrpc_value(
        &state,
        &file_caller(true),
        None,
        json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }),
    )
    .await
    .unwrap();
    let ro_names: Vec<&str> = ro_tools["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(ro_names.contains(&"source_list_files"));
    assert!(!ro_names.contains(&"source_write_file"));

    // 2. Preflight succeeds and signs with SigV4
    let entry = state.sources.get("partner-s3").unwrap();
    let preflight = entry
        .handler
        .control_action(
            ControlCtx {
                source_id: "partner-s3".to_owned(),
                config: entry.config.clone(),
            },
            "preflight",
            json!({}),
        )
        .await
        .expect("preflight should pass");
    assert_eq!(preflight["ok"], true);
    let last_auth = mock.last_auth.lock().unwrap().clone().unwrap();
    assert!(last_auth.starts_with("AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE/"));

    // 3. List filters out both other-tenant (root_prefix) and /outbound/payroll/** (policy deny)
    let listed = handle_jsonrpc_value(
        &state,
        &caller,
        None,
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "source_list_files",
                "arguments": { "source_id": "partner-s3", "prefix": "/outbound", "glob": "*.csv" }
            }
        }),
    )
    .await
    .unwrap();
    assert_eq!(listed["result"]["isError"], false, "listed={listed}");
    let listed_body = extract_tool_body(&listed);
    let entry_paths: Vec<&str> = listed_body["entries"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e["path"].as_str())
        .collect();
    assert_eq!(entry_paths, vec!["/outbound/shipments.csv"]);

    // 4. Path traversal is rejected with 400
    let trav = handle_jsonrpc_value(
        &state,
        &caller,
        None,
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "source_read_file",
                "arguments": { "source_id": "partner-s3", "path": "/outbound/../other/leak.txt" }
            }
        }),
    )
    .await
    .unwrap();
    assert_eq!(trav["result"]["isError"], true);

    // 5. Read CSV with preview + 0-byte read
    let read_csv = handle_jsonrpc_value(
        &state,
        &caller,
        None,
        json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "source_read_file",
                "arguments": {
                    "source_id": "partner-s3",
                    "path": "/outbound/shipments.csv",
                    "preview": "csv"
                }
            }
        }),
    )
    .await
    .unwrap();
    assert_eq!(read_csv["result"]["isError"], false);
    let read_body = extract_tool_body(&read_csv);
    assert_eq!(read_body["preview"]["kind"], "csv");
    assert_eq!(read_body["preview"]["count"], 2);

    let read_empty = handle_jsonrpc_value(
        &state,
        &caller,
        None,
        json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "source_read_file",
                "arguments": { "source_id": "partner-s3", "path": "/outbound/empty.txt" }
            }
        }),
    )
    .await
    .unwrap();
    assert_eq!(read_empty["result"]["isError"], false);
    let empty_body = extract_tool_body(&read_empty);
    assert_eq!(empty_body["bytes_read"], 0);
    assert_eq!(empty_body["truncated"], false);

    // 6. Write, if_not_exists 409, move, and delete
    let write_ok = handle_jsonrpc_value(
        &state,
        &caller,
        None,
        json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "source_write_file",
                "arguments": {
                    "source_id": "partner-s3",
                    "path": "/outbound/note.txt",
                    "content": "hello world",
                    "if_not_exists": true
                }
            }
        }),
    )
    .await
    .unwrap();
    assert_eq!(write_ok["result"]["isError"], false);

    let write_conflict = handle_jsonrpc_value(
        &state,
        &caller,
        None,
        json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": {
                "name": "source_write_file",
                "arguments": {
                    "source_id": "partner-s3",
                    "path": "/outbound/note.txt",
                    "content": "overwrite",
                    "if_not_exists": true
                }
            }
        }),
    )
    .await
    .unwrap();
    assert_eq!(write_conflict["result"]["isError"], true);

    let moved = handle_jsonrpc_value(
        &state,
        &caller,
        None,
        json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {
                "name": "source_move_file",
                "arguments": {
                    "source_id": "partner-s3",
                    "from": "/outbound/note.txt",
                    "to": "/archive/note.txt"
                }
            }
        }),
    )
    .await
    .unwrap();
    assert_eq!(moved["result"]["isError"], false);
    assert!(
        mock.objects
            .lock()
            .unwrap()
            .contains_key("tenant/archive/note.txt")
    );

    let deleted = handle_jsonrpc_value(
        &state,
        &caller,
        None,
        json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "source_delete_file",
                "arguments": { "source_id": "partner-s3", "path": "/archive/note.txt" }
            }
        }),
    )
    .await
    .unwrap();
    assert_eq!(deleted["result"]["isError"], false);
    assert!(
        !mock
            .objects
            .lock()
            .unwrap()
            .contains_key("tenant/archive/note.txt")
    );

    // 7. Audit log records fileAction and filePath
    let entries = logs.snapshot();
    assert!(
        entries.iter().any(|e| {
            e["attrs"].get("fileAction").and_then(Value::as_str) == Some("read")
                && e["attrs"].get("filePath").and_then(Value::as_str)
                    == Some("/outbound/shipments.csv")
        }),
        "expected read audit entry in {entries:?}"
    );
}

// --- Minimal in-process SSH + SFTP test server ---

#[derive(Clone)]
struct MemSftpServer {
    files: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
    dirs: Arc<Mutex<BTreeSet<String>>>,
    symlinks: Arc<Mutex<BTreeMap<String, String>>>,
    expected_user: String,
    expected_password: String,
    allowed_pubkey: String,
}

struct MemSftpHandler {
    files: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
    dirs: Arc<Mutex<BTreeSet<String>>>,
    symlinks: Arc<Mutex<BTreeMap<String, String>>>,
    next_handle: u64,
    open_dirs: HashMap<Vec<u8>, Vec<(String, u8, u64)>>,
    open_files: HashMap<Vec<u8>, String>,
}

impl russh_sftp::server::Handler for MemSftpHandler {
    type Error = SftpCode;

    fn unimplemented(&self) -> Self::Error {
        SftpCode::OpUnsupported
    }

    async fn init(
        &mut self,
        _version: u32,
        _extensions: HashMap<String, String>,
    ) -> Result<Version, Self::Error> {
        Ok(Version::new())
    }

    async fn open(
        &mut self,
        id: u32,
        filename: String,
        pflags: OpenFlags,
        _attrs: FileAttributes,
    ) -> Result<Handle, Self::Error> {
        let mut files = self.files.lock().unwrap();
        if pflags.contains(OpenFlags::CREATE) && pflags.contains(OpenFlags::EXCLUDE) {
            if files.contains_key(&filename) {
                return Err(SftpCode::Failure);
            }
            files.insert(filename.clone(), Vec::new());
        } else if pflags.contains(OpenFlags::CREATE) {
            if pflags.contains(OpenFlags::TRUNCATE) || !files.contains_key(&filename) {
                files.insert(filename.clone(), Vec::new());
            }
        } else if !files.contains_key(&filename) {
            return Err(SftpCode::NoSuchFile);
        }
        self.next_handle += 1;
        let h = format!("f{}", self.next_handle);
        self.open_files.insert(h.as_bytes().to_vec(), filename);
        Ok(Handle {
            id,
            handle: h.into_bytes().into(),
        })
    }

    async fn close(&mut self, id: u32, handle: SftpHandle) -> Result<Status, Self::Error> {
        self.open_dirs.remove(handle.as_bytes());
        self.open_files.remove(handle.as_bytes());
        Ok(Status {
            id,
            status_code: SftpCode::Ok,
            error_message: "Ok".to_owned(),
            language_tag: "en-US".to_owned(),
        })
    }

    async fn read(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        len: u32,
    ) -> Result<Data, Self::Error> {
        let path = self
            .open_files
            .get(handle.as_bytes())
            .ok_or(SftpCode::BadMessage)?;
        let files = self.files.lock().unwrap();
        let data = files.get(path).ok_or(SftpCode::NoSuchFile)?;
        let start = offset as usize;
        if start >= data.len() {
            return Err(SftpCode::Eof);
        }
        let end = start.saturating_add(len as usize).min(data.len());
        Ok(Data {
            id,
            data: data[start..end].to_vec(),
        })
    }

    async fn write(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        data: Vec<u8>,
    ) -> Result<Status, Self::Error> {
        let path = self
            .open_files
            .get(handle.as_bytes())
            .ok_or(SftpCode::BadMessage)?;
        let mut files = self.files.lock().unwrap();
        let buf = files.entry(path.clone()).or_default();
        let start = offset as usize;
        if buf.len() < start + data.len() {
            buf.resize(start + data.len(), 0);
        }
        buf[start..start + data.len()].copy_from_slice(&data);
        Ok(Status {
            id,
            status_code: SftpCode::Ok,
            error_message: "Ok".to_owned(),
            language_tag: "en-US".to_owned(),
        })
    }

    async fn realpath(&mut self, id: u32, path: String) -> Result<Name, Self::Error> {
        let resolved = self
            .symlinks
            .lock()
            .unwrap()
            .get(&path)
            .cloned()
            .unwrap_or_else(|| {
                let trimmed = path.trim_end_matches('/');
                if trimmed.is_empty() || trimmed == "." {
                    "/".to_owned()
                } else {
                    trimmed.to_owned()
                }
            });
        Ok(Name {
            id,
            files: vec![russh_sftp::protocol::File::new(
                resolved,
                FileAttributes::default(),
            )],
        })
    }

    async fn mkdir(
        &mut self,
        id: u32,
        path: String,
        _attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        self.dirs.lock().unwrap().insert(path);
        Ok(Status {
            id,
            status_code: SftpCode::Ok,
            error_message: "Ok".to_owned(),
            language_tag: "en-US".to_owned(),
        })
    }

    async fn lstat(&mut self, id: u32, path: String) -> Result<Attrs, Self::Error> {
        if self.symlinks.lock().unwrap().contains_key(&path) {
            return Ok(Attrs {
                id,
                attrs: FileAttributes {
                    size: Some(0),
                    permissions: Some(0o120777),
                    ..Default::default()
                },
            });
        }
        self.stat(id, path).await
    }

    async fn stat(&mut self, id: u32, path: String) -> Result<Attrs, Self::Error> {
        let files = self.files.lock().unwrap();
        let dirs = self.dirs.lock().unwrap();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as u32;
        if let Some(data) = files.get(&path) {
            return Ok(Attrs {
                id,
                attrs: FileAttributes {
                    size: Some(data.len() as u64),
                    mtime: Some(now),
                    permissions: Some(0o100644),
                    ..Default::default()
                },
            });
        }
        let prefix = if path == "/" {
            "/".to_owned()
        } else {
            format!("{}/", path.trim_end_matches('/'))
        };
        if path == "/"
            || dirs.contains(&path)
            || files.keys().any(|k| k.starts_with(&prefix))
            || dirs.iter().any(|d| d.starts_with(&prefix))
        {
            return Ok(Attrs {
                id,
                attrs: FileAttributes {
                    size: Some(0),
                    mtime: Some(now),
                    permissions: Some(0o040755),
                    ..Default::default()
                },
            });
        }
        Err(SftpCode::NoSuchFile)
    }

    async fn fstat(&mut self, id: u32, handle: SftpHandle) -> Result<Attrs, Self::Error> {
        let path = self
            .open_files
            .get(handle.as_bytes())
            .ok_or(SftpCode::BadMessage)?
            .clone();
        self.stat(id, path).await
    }

    async fn opendir(&mut self, id: u32, path: String) -> Result<Handle, Self::Error> {
        let prefix = if path == "/" {
            "/".to_owned()
        } else {
            format!("{}/", path.trim_end_matches('/'))
        };
        let files = self.files.lock().unwrap();
        let dirs = self.dirs.lock().unwrap();
        let symlinks = self.symlinks.lock().unwrap();
        let mut seen: BTreeMap<String, (u8, u64)> = BTreeMap::new();
        for (k, v) in files.iter() {
            if let Some(rest) = k.strip_prefix(&prefix)
                && let Some(name) = rest.split('/').next()
                && !name.is_empty()
            {
                let is_dir = rest.contains('/');
                seen.entry(name.to_owned()).or_insert(if is_dir {
                    (1, 0)
                } else {
                    (0, v.len() as u64)
                });
            }
        }
        for d in dirs.iter() {
            if let Some(rest) = d.strip_prefix(&prefix)
                && let Some(name) = rest.split('/').next()
                && !name.is_empty()
            {
                seen.entry(name.to_owned()).or_insert((1, 0));
            }
        }
        for s in symlinks.keys() {
            if let Some(rest) = s.strip_prefix(&prefix)
                && !rest.contains('/')
                && !rest.is_empty()
            {
                seen.insert(rest.to_owned(), (2, 0));
            }
        }
        self.next_handle += 1;
        let h = format!("d{}", self.next_handle);
        self.open_dirs.insert(
            h.as_bytes().to_vec(),
            seen.into_iter().map(|(n, (k, sz))| (n, k, sz)).collect(),
        );
        Ok(Handle {
            id,
            handle: h.into_bytes().into(),
        })
    }

    async fn readdir(&mut self, id: u32, handle: SftpHandle) -> Result<Name, Self::Error> {
        let items = self
            .open_dirs
            .get_mut(handle.as_bytes())
            .ok_or(SftpCode::Eof)?;
        if items.is_empty() {
            return Err(SftpCode::Eof);
        }
        let batch = std::mem::take(items);
        let files = batch
            .into_iter()
            .map(|(name, kind, size)| {
                let perms = match kind {
                    1 => 0o040755,
                    2 => 0o120777,
                    _ => 0o100644,
                };
                russh_sftp::protocol::File::new(
                    name,
                    FileAttributes {
                        size: Some(if kind == 0 { size } else { 0 }),
                        permissions: Some(perms),
                        ..Default::default()
                    },
                )
            })
            .collect();
        Ok(Name { id, files })
    }

    async fn remove(&mut self, id: u32, filename: String) -> Result<Status, Self::Error> {
        let mut files = self.files.lock().unwrap();
        if files.remove(&filename).is_none() {
            return Err(SftpCode::NoSuchFile);
        }
        Ok(Status {
            id,
            status_code: SftpCode::Ok,
            error_message: "Ok".to_owned(),
            language_tag: "en-US".to_owned(),
        })
    }

    async fn rename(
        &mut self,
        id: u32,
        oldpath: String,
        newpath: String,
    ) -> Result<Status, Self::Error> {
        let mut files = self.files.lock().unwrap();
        let data = files.remove(&oldpath).ok_or(SftpCode::NoSuchFile)?;
        files.insert(newpath, data);
        Ok(Status {
            id,
            status_code: SftpCode::Ok,
            error_message: "Ok".to_owned(),
            language_tag: "en-US".to_owned(),
        })
    }
}

struct TestSshSession {
    server: MemSftpServer,
    clients: Arc<Mutex<HashMap<russh::ChannelId, russh::Channel<Msg>>>>,
}

impl russh::server::Handler for TestSshSession {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        if user == self.server.expected_user && password == self.server.expected_password {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: russh::server::VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        let offered = key.public_key.fingerprint(HashAlg::Sha256).to_string();
        if user == self.server.expected_user && offered == self.server.allowed_pubkey {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn channel_open_session(
        &mut self,
        channel: russh::Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.clients.lock().unwrap().insert(channel.id(), channel);
        reply.accept().await;
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel_id: russh::ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if name == "sftp"
            && let Some(channel) = self.clients.lock().unwrap().remove(&channel_id)
        {
            let _ = session.channel_success(channel_id);
            let sftp = MemSftpHandler {
                files: Arc::clone(&self.server.files),
                dirs: Arc::clone(&self.server.dirs),
                symlinks: Arc::clone(&self.server.symlinks),
                next_handle: 0,
                open_dirs: HashMap::new(),
                open_files: HashMap::new(),
            };
            tokio::spawn(russh_sftp::server::run(channel.into_stream(), sftp));
        } else {
            let _ = session.channel_failure(channel_id);
        }
        Ok(())
    }
}

impl russh::server::Server for MemSftpServer {
    type Handler = TestSshSession;

    fn new_client(&mut self, _peer_addr: Option<std::net::SocketAddr>) -> Self::Handler {
        TestSshSession {
            server: self.clone(),
            clients: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}

fn generate_ed25519_keypair(seed_byte: u8) -> (PrivateKey, String, String) {
    let seed = [seed_byte; 32];
    let keypair = ssh_key::private::Ed25519Keypair::from_seed(&seed);
    let key = PrivateKey::from(keypair);
    let openssh = key
        .to_openssh(ssh_key::LineEnding::LF)
        .expect("encode openssh key")
        .to_string();
    let fp = key.public_key().fingerprint(HashAlg::Sha256).to_string();
    (key, openssh, fp)
}

async fn start_mock_sftp() -> (u16, String, String, Arc<Mutex<BTreeMap<String, Vec<u8>>>>) {
    let (host_key, _, host_fp) = generate_ed25519_keypair(11);
    let (_, client_key_pem, client_fp) = generate_ed25519_keypair(22);

    let files = Arc::new(Mutex::new(BTreeMap::from([
        (
            "/tenant/inbound/orders.csv".to_owned(),
            b"order_id,total\n1,42.50\n2,18.00\n".to_vec(),
        ),
        ("/tenant/inbound/empty.txt".to_owned(), Vec::new()),
    ])));

    let config = Arc::new(russh::server::Config {
        keys: vec![host_key],
        ..Default::default()
    });
    let dirs = Arc::new(Mutex::new(BTreeSet::from([
        "/tenant".to_owned(),
        "/tenant/inbound".to_owned(),
        "/tenant/archive".to_owned(),
    ])));
    let symlinks = Arc::new(Mutex::new(BTreeMap::from([(
        "/tenant/inbound/escape.txt".to_owned(),
        "/etc/passwd".to_owned(),
    )])));
    let server = MemSftpServer {
        files: Arc::clone(&files),
        dirs,
        symlinks,
        expected_user: "edi".to_owned(),
        expected_password: "pw!".to_owned(),
        allowed_pubkey: client_fp,
    };

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let cfg = Arc::clone(&config);
            let mut srv = server.clone();
            tokio::spawn(async move {
                let handler = srv.new_client(None);
                let _ = russh::server::run_stream(cfg, socket, handler).await;
            });
        }
    });

    (port, host_fp, client_key_pem, files)
}

#[tokio::test]
async fn sftp_files_source_enforces_host_key_pinning_and_supports_key_and_password_auth() {
    let (port, host_fp, client_key_pem, files) = start_mock_sftp().await;
    let vault = Arc::new(Vault::new(
        SecretSealer::ephemeral().unwrap(),
        Arc::new(MemoryVaultStore::default()),
        default_http_client().unwrap(),
    ));

    // 1. Mismatched host key fails closed and surfaces observed SHA256 fingerprint
    vault
        .put_secret(
            "sftp-bad-pin",
            &json!({ "username": "edi", "password": "pw!" }),
        )
        .await
        .unwrap();
    let bad_cfg = FilesSourceConfig {
        protocol: tacive_core::FileProtocol::Sftp,
        bucket: None,
        region: None,
        endpoint: None,
        path_style: false,
        access_key_id: None,
        host: Some("127.0.0.1".to_owned()),
        port,
        username: Some("edi".to_owned()),
        host_key_fingerprint: Some("SHA256:WRONGFINGERPRINT".to_owned()),
        verify_host_key: true,
        max_connections: Some(2),
        root_prefix: Some("/tenant".to_owned()),
        read_only: false,
        max_list_entries: 100,
        max_read_bytes: 64 * 1024,
        max_write_bytes: 64 * 1024,
        max_stream_bytes: DEFAULT_MAX_STREAM_BYTES,
        timeout_ms: 10_000,
        stream_timeout_ms: DEFAULT_STREAM_TIMEOUT_MS,
    };
    let bad_handler = FilesHandler::new_with_policy(
        "sftp-bad-pin".to_owned(),
        bad_cfg,
        default_http_client().unwrap(),
        Arc::clone(&vault),
        2,
        false,
    )
    .unwrap();
    let err = bad_handler
        .control_action(
            ControlCtx {
                source_id: "sftp-bad-pin".to_owned(),
                config: Arc::new(json!({})),
            },
            "preflight",
            json!({}),
        )
        .await
        .expect_err("wrong host key must fail");
    assert_eq!(err.code, "host_key_mismatch");
    assert!(
        err.message.contains(&host_fp),
        "error should expose observed fingerprint `{host_fp}`, got: {}",
        err.message
    );

    // 2. Pinned host key + Ed25519 private key works end-to-end
    let cfg = SourceConfig {
        connector: Some("sftp".to_owned()),
        handler: Some("files".to_owned()),
        settings: json!({
            "protocol": "sftp",
            "host": "127.0.0.1",
            "port": port,
            "username": "edi",
            "host_key_fingerprint": host_fp,
            "verify_host_key": true,
            "root_prefix": "/tenant",
            "read_only": false,
            "max_connections": 2
        }),
        secret: Some(tacive_core::config::SecretConfig {
            private_key: Some(client_key_pem),
            ..Default::default()
        }),
        policy: Some(SourcePolicy {
            statements: vec![PolicyStatement {
                id: None,
                description: None,
                effect: PolicyEffect::Allow,
                actions: vec!["file:*".into()],
                resources: vec!["/**".into()],
                when: BTreeMap::new(),
            }],
            ..Default::default()
        }),
        ..Default::default()
    };

    let (state, _logs) = build_app_state("partner-sftp", cfg).await;
    let caller = file_caller(false);

    // List
    let listed = handle_jsonrpc_value(
        &state,
        &caller,
        None,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "source_list_files",
                "arguments": { "source_id": "partner-sftp", "prefix": "/inbound" }
            }
        }),
    )
    .await
    .unwrap();
    assert_eq!(listed["result"]["isError"], false, "listed={listed}");

    // Read CSV
    let read_res = handle_jsonrpc_value(
        &state,
        &caller,
        None,
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "source_read_file",
                "arguments": {
                    "source_id": "partner-sftp",
                    "path": "/inbound/orders.csv",
                    "preview": "csv"
                }
            }
        }),
    )
    .await
    .unwrap();
    assert_eq!(read_res["result"]["isError"], false, "read_res={read_res}");
    let read_body = extract_tool_body(&read_res);
    assert_eq!(read_body["preview"]["count"], 2);

    // 0-byte read
    let empty_res = handle_jsonrpc_value(
        &state,
        &caller,
        None,
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "source_read_file",
                "arguments": { "source_id": "partner-sftp", "path": "/inbound/empty.txt" }
            }
        }),
    )
    .await
    .unwrap();
    assert_eq!(empty_res["result"]["isError"], false);
    let empty_body = extract_tool_body(&empty_res);
    assert_eq!(empty_body["bytes_read"], 0);
    assert_eq!(empty_body["truncated"], false);

    // Write base64, move, delete
    let write_res = handle_jsonrpc_value(
        &state,
        &caller,
        None,
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "source_write_file",
                "arguments": {
                    "source_id": "partner-sftp",
                    "path": "/inbound/ack.bin",
                    "content": BASE64_STD.encode(b"ACK"),
                    "encoding": "base64",
                    "if_not_exists": true
                }
            }
        }),
    )
    .await
    .unwrap();
    assert_eq!(write_res["result"]["isError"], false, "write={write_res}");
    assert_eq!(
        files.lock().unwrap().get("/tenant/inbound/ack.bin"),
        Some(&b"ACK".to_vec())
    );

    let mv_res = handle_jsonrpc_value(
        &state,
        &caller,
        None,
        json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "source_move_file",
                "arguments": {
                    "source_id": "partner-sftp",
                    "from": "/inbound/ack.bin",
                    "to": "/archive/ack.bin"
                }
            }
        }),
    )
    .await
    .unwrap();
    assert_eq!(mv_res["result"]["isError"], false, "mv={mv_res}");
    assert!(
        files
            .lock()
            .unwrap()
            .contains_key("/tenant/archive/ack.bin")
    );

    let del_res = handle_jsonrpc_value(
        &state,
        &caller,
        None,
        json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "source_delete_file",
                "arguments": { "source_id": "partner-sftp", "path": "/archive/ack.bin" }
            }
        }),
    )
    .await
    .unwrap();
    assert_eq!(del_res["result"]["isError"], false);
    assert!(
        !files
            .lock()
            .unwrap()
            .contains_key("/tenant/archive/ack.bin")
    );
}

#[derive(Default)]
struct NoopReleaser;

impl tacive_sdk::SlotReleaser for NoopReleaser {
    fn release(&self, _slot_id: uuid::Uuid, _outcome: Option<tacive_sdk::ReleaseOutcome>) {}
}

fn allow_decision() -> tacive_sdk::PolicyDecision {
    tacive_sdk::PolicyDecision {
        allowed: true,
        effect: "allow".to_owned(),
        matched_statement_id: None,
        matched_description: None,
        reason: "allowed by test runtime".to_owned(),
    }
}

#[derive(Default)]
struct AllowAllRuntime;

#[async_trait::async_trait]
impl tacive_sdk::RuntimeHandle for AllowAllRuntime {
    async fn admit(
        &self,
        _token_id: Option<&str>,
        _opts: tacive_sdk::AdmitOptions,
    ) -> Result<tacive_sdk::SlotGuard, tacive_sdk::HandlerError> {
        Ok(tacive_sdk::SlotGuard::new(
            uuid::Uuid::new_v4(),
            0,
            tokio::time::Instant::now() + std::time::Duration::from_secs(30),
            tacive_sdk::GovernorStats {
                remaining_slots: 4,
                queue_depth: 0,
                effective_limit: 4,
                effective_rpm: None,
                remaining_rpm: None,
                retry_after_ms: None,
            },
            Arc::new(NoopReleaser),
            None,
        ))
    }

    async fn secret_raw(&self) -> Result<Option<Value>, tacive_sdk::HandlerError> {
        Ok(None)
    }

    async fn oauth2_token(
        &self,
        _subject: Option<&str>,
    ) -> Result<String, tacive_sdk::HandlerError> {
        Err(tacive_sdk::HandlerError::unsupported("no oauth2"))
    }

    async fn invalidate_oauth2_token(&self, _subject: Option<&str>) -> bool {
        false
    }

    fn policy_needs_attr_prefix(&self, _prefix: &str) -> bool {
        false
    }

    fn evaluate_policy(
        &self,
        _input: &tacive_sdk::PolicyInput,
        _deferred_attr_prefix: Option<&str>,
    ) -> tacive_sdk::PolicyDecision {
        allow_decision()
    }

    fn check_policy(
        &self,
        _input: &tacive_sdk::PolicyInput,
    ) -> Result<tacive_sdk::PolicyDecision, tacive_sdk::HandlerError> {
        Ok(allow_decision())
    }

    fn record_log_attr(&self, _key: &'static str, _value: Value) {}

    fn cache_max_ttl_secs(&self) -> u64 {
        0
    }

    async fn cache_get(&self, _key: &str) -> Option<tacive_sdk::CachedResponse> {
        None
    }

    async fn cache_put(&self, _key: &str, _entry: tacive_sdk::CachedResponse) {}

    async fn forward_cancel(
        &self,
        _caller_owner: &str,
        _query_id: &str,
    ) -> Result<bool, tacive_sdk::HandlerError> {
        Ok(false)
    }
}

#[tokio::test]
async fn s3_streaming_multipart_upload_abort_copy_range_ignore_and_pagination() {
    let (endpoint, mock) = start_mock_s3().await;
    let payload: Vec<u8> = (0..(150 * 1024)).map(|i| (i % 251) as u8).collect();
    {
        let mut objs = mock.objects.lock().unwrap();
        objs.insert("tenant/outbound/a.txt".to_owned(), b"skip".to_vec());
        objs.insert("tenant/outbound/b.txt".to_owned(), b"skip2".to_vec());
        objs.insert("tenant/outbound/match.csv".to_owned(), b"ok".to_vec());
        objs.insert(
            "tenant/outbound/sub/nested.csv".to_owned(),
            b"nested".to_vec(),
        );
        objs.insert("tenant/outbound/big.bin".to_owned(), payload.clone());
    }

    let http_client = default_http_client().unwrap();
    let vault = Arc::new(Vault::new(
        SecretSealer::ephemeral().unwrap(),
        Arc::new(MemoryVaultStore::default()),
        http_client.clone(),
    ));
    vault
        .put_secret(
            "mp-s3",
            &json!({ "access_key_id": "AKIA", "secret_access_key": "SECRET" }),
        )
        .await
        .unwrap();

    let cfg = FilesSourceConfig {
        protocol: tacive_core::FileProtocol::S3,
        bucket: Some("demo-bucket".to_owned()),
        region: Some("us-east-1".to_owned()),
        endpoint: Some(endpoint),
        path_style: true,
        access_key_id: Some("AKIA".to_owned()),
        host: None,
        port: 22,
        username: None,
        host_key_fingerprint: None,
        verify_host_key: true,
        max_connections: None,
        root_prefix: Some("/tenant".to_owned()),
        read_only: false,
        max_list_entries: 10,
        max_read_bytes: 60 * 1024,
        max_write_bytes: 256 * 1024,
        max_stream_bytes: 200 * 1024,
        timeout_ms: 10_000,
        stream_timeout_ms: 30_000,
    };
    let handler = FilesHandler::new_with_policy(
        "mp-s3".to_owned(),
        cfg,
        http_client.clone(),
        Arc::clone(&vault),
        4,
        false,
    )
    .unwrap()
    .with_s3_multipart_thresholds(
        Arc::new(tacive_core::tunnel::ReqwestOutboundTransport::new(
            http_client,
        )),
        64 * 1024,
        64 * 1024,
    )
    .unwrap();

    let make_ctx = || {
        let state_policy = SourcePolicy {
            statements: vec![PolicyStatement {
                id: None,
                description: None,
                effect: PolicyEffect::Allow,
                actions: vec!["file:*".into()],
                resources: vec!["/**".into()],
                when: BTreeMap::new(),
            }],
            ..Default::default()
        };
        let _ = state_policy;
        RequestCtx::new(
            "mp-s3".to_owned(),
            CallerIdentity {
                subject: Some("user:test".to_owned()),
                read_only: false,
                ..Default::default()
            },
            Arc::new(json!({})),
            Arc::new(AllowAllRuntime),
        )
    };

    // 1. recursive: false returns CommonPrefixes dir entry; filtered multi-page finds match.csv
    let list_req = http::Request::builder()
        .method(http::Method::POST)
        .uri("/list")
        .body(Body::from(
            json!({ "prefix": "/outbound", "recursive": false, "glob": "*.csv", "limit": 2 })
                .to_string(),
        ))
        .unwrap();
    let list_resp = handler.handle(make_ctx(), list_req).await.unwrap();
    assert_eq!(list_resp.status(), StatusCode::OK);
    let list_json: Value =
        serde_json::from_slice(&to_bytes(list_resp.into_body(), 1024 * 1024).await.unwrap())
            .unwrap();
    let paths: Vec<&str> = list_json["entries"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e["path"].as_str())
        .collect();
    assert!(
        paths.contains(&"/outbound/match.csv"),
        "expected match.csv across pages, got {list_json}"
    );

    let list_dirs_req = http::Request::builder()
        .method(http::Method::POST)
        .uri("/list")
        .body(Body::from(
            json!({ "prefix": "/outbound", "recursive": false, "limit": 10 }).to_string(),
        ))
        .unwrap();
    let list_dirs_resp = handler.handle(make_ctx(), list_dirs_req).await.unwrap();
    let list_dirs_json: Value = serde_json::from_slice(
        &to_bytes(list_dirs_resp.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(
        list_dirs_json["entries"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["is_dir"] == true),
        "expected is_dir entry in {list_dirs_json}"
    );

    // 2. Streaming HEAD / GET / Range / 304
    let head_resp = handler
        .handle(
            make_ctx(),
            http::Request::builder()
                .method(http::Method::HEAD)
                .uri("/object/outbound/big.bin")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(head_resp.status(), StatusCode::OK);
    assert_eq!(
        head_resp.headers().get(header::CONTENT_LENGTH).unwrap(),
        &payload.len().to_string()
    );
    let etag = head_resp
        .headers()
        .get(header::ETAG)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();

    let range_resp = handler
        .handle(
            make_ctx(),
            http::Request::builder()
                .method(http::Method::GET)
                .uri("/object/outbound/big.bin")
                .header(header::RANGE, "bytes=10-25")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(range_resp.status(), StatusCode::PARTIAL_CONTENT);
    let slice = to_bytes(range_resp.into_body(), 1024).await.unwrap();
    assert_eq!(&slice[..], &payload[10..=25]);

    let nm_resp = handler
        .handle(
            make_ctx(),
            http::Request::builder()
                .method(http::Method::GET)
                .uri("/object/outbound/big.bin")
                .header(header::IF_NONE_MATCH, etag)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(nm_resp.status(), StatusCode::NOT_MODIFIED);

    // 3. Multipart upload via PUT /object/... and AbortMultipartUpload on overflow
    let put_resp = handler
        .handle(
            make_ctx(),
            http::Request::builder()
                .method(http::Method::PUT)
                .uri("/object/uploads/streamed.bin")
                .header(header::CONTENT_TYPE, "application/octet-stream")
                .body(Body::from(payload.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(put_resp.status(), StatusCode::OK);
    assert!(mock.multipart_started.load(Ordering::SeqCst) >= 1);
    assert!(mock.multipart_parts.load(Ordering::SeqCst) >= 3);
    assert!(mock.multipart_completed.load(Ordering::SeqCst) >= 1);
    assert_eq!(
        mock.objects
            .lock()
            .unwrap()
            .get("tenant/uploads/streamed.bin"),
        Some(&payload)
    );

    let too_big = vec![7u8; 210 * 1024]; // > 200 KiB max_stream_bytes, no Content-Length header
    let overflow_err = handler
        .handle(
            make_ctx(),
            http::Request::builder()
                .method(http::Method::PUT)
                .uri("/object/uploads/too-big.bin")
                .body(Body::from_stream(futures_util::stream::iter([
                    Ok::<Bytes, std::io::Error>(Bytes::from(too_big[..100 * 1024].to_vec())),
                    Ok::<Bytes, std::io::Error>(Bytes::from(too_big[100 * 1024..].to_vec())),
                ])))
                .unwrap(),
        )
        .await
        .expect_err("overflow must fail");
    assert_eq!(overflow_err.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert!(
        mock.multipart_aborted.load(Ordering::SeqCst) >= 1,
        "expected AbortMultipartUpload on stream overflow"
    );

    // 4. Multipart copy on move_file
    let before_mp_comp = mock.multipart_completed.load(Ordering::SeqCst);
    let mv_resp = handler
        .handle(
            make_ctx(),
            http::Request::builder()
                .method(http::Method::POST)
                .uri("/move")
                .body(Body::from(
                    json!({ "from": "/uploads/streamed.bin", "to": "/archive/streamed.bin" })
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(mv_resp.status(), StatusCode::OK);
    assert!(mock.multipart_completed.load(Ordering::SeqCst) > before_mp_comp);
    assert!(
        mock.objects
            .lock()
            .unwrap()
            .contains_key("tenant/archive/streamed.bin")
    );
    assert!(
        !mock
            .objects
            .lock()
            .unwrap()
            .contains_key("tenant/uploads/streamed.bin")
    );

    // 5. Ignore-Range (200 OK) + next_offset pagination reassembles entire file cleanly
    mock.ignore_range.store(true, Ordering::SeqCst);
    let mut reassembled = Vec::new();
    let mut offset = 0u64;
    loop {
        let r = handler
            .handle(
                make_ctx(),
                http::Request::builder()
                    .method(http::Method::POST)
                    .uri("/read")
                    .body(Body::from(
                        json!({
                            "path": "/archive/streamed.bin",
                            "offset": offset,
                            "max_bytes": 60 * 1024,
                            "encoding": "base64"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let body: Value =
            serde_json::from_slice(&to_bytes(r.into_body(), 1024 * 1024).await.unwrap()).unwrap();
        let chunk = BASE64_STD
            .decode(body["content"].as_str().unwrap())
            .unwrap();
        reassembled.extend_from_slice(&chunk);
        if body["truncated"] == true {
            offset = body["next_offset"].as_u64().expect("next_offset present");
        } else {
            assert!(body.get("next_offset").is_none());
            break;
        }
    }
    assert_eq!(reassembled, payload);
}

#[tokio::test]
async fn sftp_streaming_symlink_escape_safe_overwrite_create_parents_and_atomic() {
    let (port, host_fp, client_key_pem, files) = start_mock_sftp().await;
    let vault = Arc::new(Vault::new(
        SecretSealer::ephemeral().unwrap(),
        Arc::new(MemoryVaultStore::default()),
        default_http_client().unwrap(),
    ));
    vault
        .put_secret("sftp-hardened", &json!({ "private_key": client_key_pem }))
        .await
        .unwrap();

    let cfg = FilesSourceConfig {
        protocol: tacive_core::FileProtocol::Sftp,
        bucket: None,
        region: None,
        endpoint: None,
        path_style: false,
        access_key_id: None,
        host: Some("127.0.0.1".to_owned()),
        port,
        username: Some("edi".to_owned()),
        host_key_fingerprint: Some(host_fp),
        verify_host_key: true,
        max_connections: Some(2),
        root_prefix: Some("/tenant".to_owned()),
        read_only: false,
        max_list_entries: 100,
        max_read_bytes: 64 * 1024,
        max_write_bytes: 128 * 1024,
        max_stream_bytes: 256 * 1024,
        timeout_ms: 10_000,
        stream_timeout_ms: 30_000,
    };
    let handler = FilesHandler::new_with_policy(
        "sftp-hardened".to_owned(),
        cfg,
        default_http_client().unwrap(),
        Arc::clone(&vault),
        2,
        false,
    )
    .unwrap();

    let make_ctx = || {
        RequestCtx::new(
            "sftp-hardened".to_owned(),
            CallerIdentity {
                subject: Some("user:test".to_owned()),
                read_only: false,
                ..Default::default()
            },
            Arc::new(json!({})),
            Arc::new(AllowAllRuntime),
        )
    };

    // 1. Symlink escape is rejected with 403 symlink_denied across operations
    for (method, uri, body) in [
        (
            http::Method::POST,
            "/stat",
            json!({ "path": "/inbound/escape.txt" }).to_string(),
        ),
        (
            http::Method::POST,
            "/read",
            json!({ "path": "/inbound/escape.txt" }).to_string(),
        ),
        (
            http::Method::GET,
            "/object/inbound/escape.txt",
            String::new(),
        ),
        (
            http::Method::POST,
            "/write",
            json!({ "path": "/inbound/escape.txt", "content": "x" }).to_string(),
        ),
        (
            http::Method::POST,
            "/delete",
            json!({ "path": "/inbound/escape.txt" }).to_string(),
        ),
        (
            http::Method::POST,
            "/move",
            json!({ "from": "/inbound/escape.txt", "to": "/archive/stolen.txt" }).to_string(),
        ),
    ] {
        let err = handler
            .handle(
                make_ctx(),
                http::Request::builder()
                    .method(method)
                    .uri(uri)
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .expect_err("symlink escape must be denied");
        assert_eq!(err.code, "symlink_denied", "uri={uri}");
    }

    // 2. move_file with overwrite: true when `from` is missing MUST NOT delete `to`
    files.lock().unwrap().insert(
        "/tenant/archive/precious.txt".to_owned(),
        b"keep-me".to_vec(),
    );
    let mv_err = handler
        .handle(
            make_ctx(),
            http::Request::builder()
                .method(http::Method::POST)
                .uri("/move")
                .body(Body::from(
                    json!({
                        "from": "/inbound/does-not-exist.txt",
                        "to": "/archive/precious.txt",
                        "overwrite": true
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .expect_err("missing source must fail");
    assert_eq!(mv_err.status, StatusCode::NOT_FOUND);
    assert_eq!(
        files.lock().unwrap().get("/tenant/archive/precious.txt"),
        Some(&b"keep-me".to_vec())
    );

    // 3. create_parents + atomic streaming PUT /object and Range GET
    let content = b"0123456789abcdef-atomic-stream".to_vec();
    let put_resp = handler
        .handle(
            make_ctx(),
            http::Request::builder()
                .method(http::Method::PUT)
                .uri("/object/nested/2026/12/file.bin")
                .header("x-tacive-atomic", "true")
                .header("x-tacive-create-parents", "true")
                .body(Body::from(content.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(put_resp.status(), StatusCode::OK);
    {
        let map = files.lock().unwrap();
        assert_eq!(map.get("/tenant/nested/2026/12/file.bin"), Some(&content));
        assert!(
            !map.keys().any(|k| k.contains(".tacive-tmp-")),
            "no temp files should remain"
        );
    }

    let get_range = handler
        .handle(
            make_ctx(),
            http::Request::builder()
                .method(http::Method::GET)
                .uri("/object/nested/2026/12/file.bin")
                .header(header::RANGE, "bytes=10-15")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(get_range.status(), StatusCode::PARTIAL_CONTENT);
    let range_bytes = to_bytes(get_range.into_body(), 1024).await.unwrap();
    assert_eq!(&range_bytes[..], b"abcdef");

    // 4. recursive: false vs recursive: true parity
    let non_rec = handler
        .handle(
            make_ctx(),
            http::Request::builder()
                .method(http::Method::POST)
                .uri("/list")
                .body(Body::from(
                    json!({ "prefix": "/nested", "recursive": false }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let non_rec_json: Value =
        serde_json::from_slice(&to_bytes(non_rec.into_body(), 1024 * 1024).await.unwrap()).unwrap();
    assert_eq!(non_rec_json["entries"][0]["is_dir"], true);

    let rec = handler
        .handle(
            make_ctx(),
            http::Request::builder()
                .method(http::Method::POST)
                .uri("/list")
                .body(Body::from(
                    json!({ "prefix": "/nested", "recursive": true }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let rec_json: Value =
        serde_json::from_slice(&to_bytes(rec.into_body(), 1024 * 1024).await.unwrap()).unwrap();
    let rec_paths: Vec<&str> = rec_json["entries"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e["path"].as_str())
        .collect();
    assert_eq!(rec_paths, vec!["/nested/2026/12/file.bin"]);
}

#[tokio::test]
async fn mcp_source_read_file_defaults_to_256k_and_returns_next_offset() {
    let (endpoint, mock) = start_mock_s3().await;
    let large = vec![b'A'; 400 * 1024];
    mock.objects
        .lock()
        .unwrap()
        .insert("large.txt".to_owned(), large);

    let cfg = SourceConfig {
        connector: Some("s3".to_owned()),
        handler: Some("files".to_owned()),
        settings: json!({
            "protocol": "s3",
            "bucket": "demo-bucket",
            "region": "us-east-1",
            "endpoint": endpoint,
            "path_style": true,
            "read_only": true,
            "max_read_bytes": 1024 * 1024
        }),
        secret: Some(tacive_core::config::SecretConfig {
            access_key_id: Some("AKIA".to_owned()),
            secret_access_key: Some("SECRET".to_owned()),
            ..Default::default()
        }),
        policy: Some(SourcePolicy {
            statements: vec![PolicyStatement {
                id: None,
                description: None,
                effect: PolicyEffect::Allow,
                actions: vec!["file:read".into()],
                resources: vec!["/**".into()],
                when: BTreeMap::new(),
            }],
            ..Default::default()
        }),
        ..Default::default()
    };
    let (state, _logs) = build_app_state("large-s3", cfg).await;
    let resp = handle_jsonrpc_value(
        &state,
        &file_caller(true),
        None,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "source_read_file",
                "arguments": { "source_id": "large-s3", "path": "/large.txt" }
            }
        }),
    )
    .await
    .unwrap();
    assert_eq!(resp["result"]["isError"], false, "resp={resp}");
    let body = extract_tool_body(&resp);
    assert_eq!(body["bytes_read"], 256 * 1024);
    assert_eq!(body["truncated"], true);
    assert_eq!(body["next_offset"], 256 * 1024);
}

#[tokio::test]
async fn files_config_rejects_bucket_and_endpoint_injection_and_private_s3_ssrf() {
    let base_s3 = |bucket: &str, endpoint: Option<&str>| FilesSourceConfig {
        protocol: tacive_core::FileProtocol::S3,
        bucket: Some(bucket.to_owned()),
        region: Some("us-east-1".to_owned()),
        endpoint: endpoint.map(str::to_owned),
        path_style: false,
        access_key_id: None,
        host: None,
        port: 22,
        username: None,
        host_key_fingerprint: None,
        verify_host_key: true,
        max_connections: None,
        root_prefix: None,
        read_only: false,
        max_list_entries: 100,
        max_read_bytes: 1024 * 1024,
        max_write_bytes: 1024 * 1024,
        max_stream_bytes: DEFAULT_MAX_STREAM_BYTES,
        timeout_ms: 5_000,
        stream_timeout_ms: DEFAULT_STREAM_TIMEOUT_MS,
    };

    for bad_bucket in [
        "evil.com@",
        "bucket:8080",
        "169.254.169.254#",
        ".leading",
        "trailing-",
        "a..b",
    ] {
        assert!(
            base_s3(bad_bucket, Some("https://s3.example.com"))
                .validate()
                .is_err(),
            "expected bad bucket `{bad_bucket}` to fail validation"
        );
    }
    for bad_ep in [
        "https://user:pass@s3.example.com",
        "https://s3.example.com?foo=bar",
        "https://s3.example.com#frag",
        "ftp://s3.example.com",
    ] {
        assert!(
            base_s3("valid-bucket", Some(bad_ep)).validate().is_err(),
            "expected bad endpoint `{bad_ep}` to fail validation"
        );
    }
    let mut local_path_style = base_s3("valid-bucket", Some("http://127.0.0.1:9000"));
    local_path_style.path_style = true;
    assert!(local_path_style.validate_with_policy(true).is_err());
    assert!(
        base_s3("valid-bucket", Some("http://169.254.169.254"))
            .validate_with_policy(true)
            .is_err()
    );
    assert!(local_path_style.validate_with_policy(false).is_ok());
}

#[tokio::test]
async fn files_handler_blocks_utf8_timestamp_panic_body_dos_and_xss_headers() {
    let (endpoint, mock) = start_mock_s3().await;
    mock.objects.lock().unwrap().insert(
        "evil.html".to_owned(),
        b"<script>alert(1)</script>".to_vec(),
    );
    mock.objects
        .lock()
        .unwrap()
        .insert("icon.svg".to_owned(), b"<svg onload=alert(1)/>".to_vec());
    mock.objects
        .lock()
        .unwrap()
        .insert("data.json".to_owned(), b"{\"ok\":true}".to_vec());

    let vault = Arc::new(Vault::new(
        SecretSealer::ephemeral().unwrap(),
        Arc::new(MemoryVaultStore::default()),
        default_http_client().unwrap(),
    ));
    vault
        .put_secret(
            "sec-s3",
            &json!({ "access_key_id": "AKIA", "secret_access_key": "SECRET" }),
        )
        .await
        .unwrap();

    let cfg = FilesSourceConfig {
        protocol: tacive_core::FileProtocol::S3,
        bucket: Some("demo-bucket".to_owned()),
        region: Some("us-east-1".to_owned()),
        endpoint: Some(endpoint),
        path_style: true,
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
        max_stream_bytes: DEFAULT_MAX_STREAM_BYTES,
        timeout_ms: 5_000,
        stream_timeout_ms: DEFAULT_STREAM_TIMEOUT_MS,
    };
    let handler = FilesHandler::new_with_policy(
        "sec-s3".to_owned(),
        cfg,
        default_http_client().unwrap(),
        vault,
        4,
        false,
    )
    .unwrap();

    let make_ctx = || {
        RequestCtx::new(
            "sec-s3".to_owned(),
            CallerIdentity {
                subject: Some("user:test".to_owned()),
                read_only: false,
                ..Default::default()
            },
            Arc::new(json!({})),
            Arc::new(AllowAllRuntime),
        )
    };

    // 1. Non-ASCII modified_since returns 400 invalid_timestamp without panicking
    for ts in ["2026-01-01T00:00:0é", "2026-01-01T00:00:00+éé"] {
        let req = http::Request::builder()
            .method("POST")
            .uri("/list")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(json!({ "modified_since": ts }).to_string()))
            .unwrap();
        let err = handler.handle(make_ctx(), req).await.unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
        assert_eq!(err.code, "invalid_timestamp");
    }

    // 2. Metadata endpoints reject > 64 KiB JSON bodies with 413 payload_too_large
    let huge = vec![b' '; 70 * 1024];
    for ep in ["/list", "/stat"] {
        let req = http::Request::builder()
            .method("POST")
            .uri(ep)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(huge.clone()))
            .unwrap();
        let err = handler.handle(make_ctx(), req).await.unwrap_err();
        assert_eq!(err.status, StatusCode::PAYLOAD_TOO_LARGE, "endpoint {ep}");
    }

    // 3. Read-only /write rejects immediately before buffering
    let req = http::Request::builder()
        .method("POST")
        .uri("/write")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(vec![b'x'; 2 * 1024 * 1024]))
        .unwrap();
    let err = handler.handle(make_ctx(), req).await.unwrap_err();
    assert_eq!(err.status, StatusCode::FORBIDDEN);
    assert_eq!(err.code, "read_only_source");

    // 4. GET /object sets nosniff, CSP sandbox, and attachment for HTML/SVG (but not JSON)
    for (path, expect_attachment) in [
        ("/object/evil.html", true),
        ("/object/icon.svg", true),
        ("/object/data.json", false),
    ] {
        let req = http::Request::builder()
            .method("GET")
            .uri(path)
            .body(Body::empty())
            .unwrap();
        let resp = handler.handle(make_ctx(), req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get(header::X_CONTENT_TYPE_OPTIONS)
                .and_then(|v| v.to_str().ok()),
            Some("nosniff")
        );
        assert_eq!(
            resp.headers()
                .get(header::CONTENT_SECURITY_POLICY)
                .and_then(|v| v.to_str().ok()),
            Some("sandbox")
        );
        assert_eq!(
            resp.headers()
                .get(header::CONTENT_DISPOSITION)
                .and_then(|v| v.to_str().ok()),
            if expect_attachment {
                Some("attachment")
            } else {
                None
            },
            "path={path}"
        );
    }
}

#[tokio::test]
async fn put_object_enforces_file_bytes_policy_content_length_and_s3_complete_if_none_match() {
    let (endpoint, mock) = start_mock_s3().await;
    let vault = Arc::new(Vault::new(
        SecretSealer::ephemeral().unwrap(),
        Arc::new(MemoryVaultStore::default()),
        default_http_client().unwrap(),
    ));
    vault
        .put_secret(
            "mp-sec-s3",
            &json!({ "access_key_id": "AKIA", "secret_access_key": "SECRET" }),
        )
        .await
        .unwrap();

    let cfg = FilesSourceConfig {
        protocol: tacive_core::FileProtocol::S3,
        bucket: Some("demo-bucket".to_owned()),
        region: Some("us-east-1".to_owned()),
        endpoint: Some(endpoint),
        path_style: true,
        access_key_id: None,
        host: None,
        port: 22,
        username: None,
        host_key_fingerprint: None,
        verify_host_key: true,
        max_connections: None,
        root_prefix: None,
        read_only: false,
        max_list_entries: 100,
        max_read_bytes: 1024 * 1024,
        max_write_bytes: 1024 * 1024,
        max_stream_bytes: 16 * 1024,
        timeout_ms: 5_000,
        stream_timeout_ms: DEFAULT_STREAM_TIMEOUT_MS,
    };
    let handler = FilesHandler::new_with_policy(
        "mp-sec-s3".to_owned(),
        cfg,
        default_http_client().unwrap(),
        vault,
        4,
        false,
    )
    .unwrap()
    .with_s3_multipart_thresholds(
        Arc::new(tacive_core::ReqwestOutboundTransport::new(
            default_http_client().unwrap(),
        )),
        1024,
        2048,
    )
    .unwrap();

    struct PolicyRuntime {
        caller: CallerIdentity,
        policy: Arc<tacive_core::CompiledPolicy>,
    }

    #[async_trait::async_trait]
    impl tacive_sdk::RuntimeHandle for PolicyRuntime {
        async fn admit(
            &self,
            _token_id: Option<&str>,
            _opts: tacive_sdk::AdmitOptions,
        ) -> Result<tacive_sdk::SlotGuard, tacive_sdk::HandlerError> {
            Ok(tacive_sdk::SlotGuard::new(
                uuid::Uuid::new_v4(),
                0,
                tokio::time::Instant::now() + std::time::Duration::from_secs(30),
                tacive_sdk::GovernorStats {
                    remaining_slots: 4,
                    queue_depth: 0,
                    effective_limit: 4,
                    effective_rpm: None,
                    remaining_rpm: None,
                    retry_after_ms: None,
                },
                Arc::new(NoopReleaser),
                None,
            ))
        }

        async fn secret_raw(&self) -> Result<Option<Value>, tacive_sdk::HandlerError> {
            Ok(None)
        }

        async fn oauth2_token(
            &self,
            _subject: Option<&str>,
        ) -> Result<String, tacive_sdk::HandlerError> {
            Err(tacive_sdk::HandlerError::unsupported("no oauth2"))
        }

        async fn invalidate_oauth2_token(&self, _subject: Option<&str>) -> bool {
            false
        }

        fn policy_needs_attr_prefix(&self, prefix: &str) -> bool {
            self.policy.needs_attr_prefix(prefix)
        }

        fn evaluate_policy(
            &self,
            input: &tacive_sdk::PolicyInput,
            deferred_attr_prefix: Option<&str>,
        ) -> tacive_sdk::PolicyDecision {
            self.policy
                .evaluate_with_deferred(&self.caller, input, deferred_attr_prefix)
        }

        fn check_policy(
            &self,
            input: &tacive_sdk::PolicyInput,
        ) -> Result<tacive_sdk::PolicyDecision, tacive_sdk::HandlerError> {
            let decision = self.policy.evaluate(&self.caller, input);
            if decision.allowed {
                Ok(decision)
            } else {
                Err(tacive_sdk::HandlerError::new(
                    StatusCode::FORBIDDEN,
                    "policy_denied",
                    "denied by policy",
                ))
            }
        }

        fn record_log_attr(&self, _key: &'static str, _value: Value) {}

        fn cache_max_ttl_secs(&self) -> u64 {
            0
        }

        async fn cache_get(&self, _key: &str) -> Option<tacive_sdk::CachedResponse> {
            None
        }

        async fn cache_put(&self, _key: &str, _entry: tacive_sdk::CachedResponse) {}

        async fn forward_cancel(
            &self,
            _caller_owner: &str,
            _query_id: &str,
        ) -> Result<bool, tacive_sdk::HandlerError> {
            Ok(false)
        }
    }

    let policy_with_deny_size = SourcePolicy {
        statements: vec![
            PolicyStatement {
                id: None,
                description: None,
                effect: PolicyEffect::Allow,
                actions: vec!["file:write".into()],
                resources: vec!["/**".into()],
                when: BTreeMap::new(),
            },
            PolicyStatement {
                id: None,
                description: None,
                effect: PolicyEffect::Deny,
                actions: vec!["file:write".into()],
                resources: vec!["/**".into()],
                when: BTreeMap::from([(
                    "file.bytes".to_owned(),
                    tacive_sdk::ConditionOp::Gt(5000.0),
                )]),
            },
        ],
        ..Default::default()
    };
    let compiled = Arc::new(tacive_core::CompiledPolicy::compile(&policy_with_deny_size).unwrap());
    let make_ctx = || {
        let caller = CallerIdentity {
            subject: Some("user:test".to_owned()),
            read_only: false,
            ..Default::default()
        };
        RequestCtx::new(
            "mp-sec-s3".to_owned(),
            caller.clone(),
            Arc::new(json!({})),
            Arc::new(PolicyRuntime {
                caller,
                policy: Arc::clone(&compiled),
            }),
        )
    };

    // 1. Missing Content-Length rejected with 411 when policy inspects file.bytes
    let req_chunked = http::Request::builder()
        .method("PUT")
        .uri("/object/test.bin")
        .body(Body::from(vec![b'Z'; 100]))
        .unwrap();
    let err = handler.handle(make_ctx(), req_chunked).await.unwrap_err();
    assert_eq!(err.status, StatusCode::LENGTH_REQUIRED);

    // 2. Body larger than declared Content-Length fails with 413 payload_too_large
    let req_overrun = http::Request::builder()
        .method("PUT")
        .uri("/object/overrun.bin")
        .header(header::CONTENT_LENGTH, "100")
        .body(Body::from(vec![b'Z'; 500]))
        .unwrap();
    let err = handler.handle(make_ctx(), req_overrun).await.unwrap_err();
    assert_eq!(err.status, StatusCode::PAYLOAD_TOO_LARGE);

    // 3. CompleteMultipartUpload sends If-None-Match: * and aborts on 412 -> 409 already_exists
    mock.simulate_complete_conflict
        .store(true, Ordering::SeqCst);
    let req_mp = http::Request::builder()
        .method("PUT")
        .uri("/object/race.bin")
        .header(header::CONTENT_LENGTH, "2500")
        .header(header::IF_NONE_MATCH, "*")
        .body(Body::from(vec![b'R'; 2500]))
        .unwrap();
    let err = handler.handle(make_ctx(), req_mp).await.unwrap_err();
    assert_eq!(err.status, StatusCode::CONFLICT);
    assert_eq!(err.code, "already_exists");
    assert_eq!(
        mock.last_complete_if_none_match.lock().unwrap().as_deref(),
        Some("*")
    );
    assert_eq!(mock.multipart_aborted.load(Ordering::SeqCst), 1);
}

#[test]
fn files_source_config_from_json_value_parses_defaults_and_rejects_bad_types() {
    use tacive_core::FileProtocol;
    use tacive_core::handlers::files::{
        DEFAULT_FILE_TIMEOUT_MS, DEFAULT_MAX_LIST_ENTRIES, DEFAULT_MAX_READ_BYTES,
        DEFAULT_MAX_STREAM_BYTES, DEFAULT_MAX_WRITE_BYTES, DEFAULT_STREAM_TIMEOUT_MS,
    };

    // 1. S3 full config
    let s3 = FilesSourceConfig::from_json_value(
        &json!({
            "protocol": "s3",
            "bucket": "my-bucket",
            "region": "us-west-2",
            "endpoint": "https://s3.example.com",
            "path_style": true,
            "access_key_id": "AKIA",
            "root_prefix": "/tenant",
            "read_only": false,
            "max_list_entries": 250,
            "max_read_bytes": 1024,
            "max_write_bytes": 2048,
            "max_stream_bytes": 4096,
            "timeout_ms": 5000,
            "stream_timeout_ms": 60000
        }),
        None,
    )
    .unwrap();
    assert_eq!(s3.protocol, FileProtocol::S3);
    assert_eq!(s3.bucket.as_deref(), Some("my-bucket"));
    assert_eq!(s3.region.as_deref(), Some("us-west-2"));
    assert!(s3.path_style);
    assert!(!s3.read_only);
    assert_eq!(s3.max_list_entries, 250);
    assert_eq!(s3.max_read_bytes, 1024);
    assert_eq!(s3.max_write_bytes, 2048);
    assert_eq!(s3.max_stream_bytes, 4096);
    assert_eq!(s3.timeout_ms, 5000);
    assert_eq!(s3.stream_timeout_ms, 60000);

    // 2. SFTP with defaults and default_protocol fallback
    let sftp = FilesSourceConfig::from_json_value(
        &json!({
            "host": "sftp.example.com",
            "username": "alice",
            "max_connections": null
        }),
        Some(FileProtocol::Sftp),
    )
    .unwrap();
    assert_eq!(sftp.protocol, FileProtocol::Sftp);
    assert_eq!(sftp.host.as_deref(), Some("sftp.example.com"));
    assert_eq!(sftp.port, 22);
    assert!(sftp.verify_host_key);
    assert!(sftp.read_only);
    assert_eq!(sftp.max_connections, None);
    assert_eq!(sftp.max_list_entries, DEFAULT_MAX_LIST_ENTRIES);
    assert_eq!(sftp.max_read_bytes, DEFAULT_MAX_READ_BYTES);
    assert_eq!(sftp.max_write_bytes, DEFAULT_MAX_WRITE_BYTES);
    assert_eq!(sftp.max_stream_bytes, DEFAULT_MAX_STREAM_BYTES);
    assert_eq!(sftp.timeout_ms, DEFAULT_FILE_TIMEOUT_MS);
    assert_eq!(sftp.stream_timeout_ms, DEFAULT_STREAM_TIMEOUT_MS);

    // 3. Rejects non-object, missing/invalid protocol, and wrong field types
    assert!(FilesSourceConfig::from_json_value(&json!(["bad"]), Some(FileProtocol::S3)).is_err());
    assert!(FilesSourceConfig::from_json_value(&json!({}), None).is_err());
    assert!(FilesSourceConfig::from_json_value(&json!({ "protocol": "ftp" }), None).is_err());
    assert!(
        FilesSourceConfig::from_json_value(&json!({ "protocol": "sftp", "port": "22" }), None)
            .is_err()
    );
    assert!(
        FilesSourceConfig::from_json_value(
            &json!({ "protocol": "s3", "max_write_bytes": -1 }),
            None
        )
        .is_err()
    );
    assert!(
        FilesSourceConfig::from_json_value(&json!({ "protocol": "s3", "read_only": "yes" }), None)
            .is_err()
    );
    assert!(
        FilesSourceConfig::from_json_value(&json!({ "protocol": "s3", "bucket": 123 }), None)
            .is_err()
    );
}
