//! S3-compatible object storage backend (AWS S3, Cloudflare R2, MinIO, Wasabi, GCS HMAC)
//! reusing `tacive-core`'s SigV4 signer and `OutboundHttpTransport`.

use std::sync::Arc;

use async_trait::async_trait;
use bytes::{Bytes, BytesMut};
use futures_util::StreamExt as _;
use http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use quick_xml::Reader;
use quick_xml::events::Event;
use serde::Deserialize;
use serde_json::json;
use tacive_sdk::{HandlerError, OutboundHttp};
use tokio::time::Instant;

use super::{
    BackendListParams, BackendListResult, BackendReadResult, BackendStreamReadResult,
    DeleteFileResponse, FileBackend, FileEntry, FilesSourceConfig, MoveFileResponse, MoveOptions,
    StreamReadOptions, WriteFileResponse, WriteOptions, filename_glob_matches,
    parse_rfc3339_epoch_secs,
};
use crate::http_auth::{aws_uri_encode, now_utc_stamps, sign_aws_sigv4_at};
use crate::tunnel::{
    OutboundByteStream, OutboundHttpRequest, OutboundHttpTransport, OutboundRequestBody,
    read_stream_bytes_limited,
};
use crate::vault::Vault;

const MAX_XML_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
const MAX_ERROR_BODY_BYTES: usize = 64 * 1024;
const DEFAULT_MULTIPART_PART_SIZE: usize = 8 * 1024 * 1024;
const DEFAULT_MULTIPART_COPY_THRESHOLD: u64 = 5 * 1024 * 1024 * 1024 - 1;
const MAX_MULTIPART_PARTS: u32 = 10_000;
const MULTIPART_COPY_CONCURRENCY: usize = 4;
const MAX_FILTER_LIST_PAGES: usize = 5;

#[derive(Default, Deserialize)]
struct S3Secret {
    access_key_id: Option<String>,
    secret_access_key: Option<String>,
    session_token: Option<String>,
}

struct S3Credentials {
    access_key_id: String,
    secret_access_key: String,
    session_token: Option<String>,
}

pub struct S3Backend {
    config: FilesSourceConfig,
    bucket: String,
    region: String,
    root_prefix: String,
    base_url: String,
    path_style: bool,
    multipart_part_size: usize,
    multipart_copy_threshold: u64,
    transport: Arc<dyn OutboundHttpTransport>,
}

impl S3Backend {
    pub fn new(
        config: FilesSourceConfig,
        transport: Arc<dyn OutboundHttpTransport>,
    ) -> Result<Self, String> {
        Self::new_with_policy(config, transport, false)
    }

    pub fn new_with_policy(
        config: FilesSourceConfig,
        transport: Arc<dyn OutboundHttpTransport>,
        block_private_upstreams: bool,
    ) -> Result<Self, String> {
        let bucket = config
            .bucket
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "S3 file source requires a `bucket`".to_owned())?
            .to_owned();
        let region = config
            .region
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("us-east-1")
            .to_owned();
        let root_prefix = config.normalized_root_prefix();
        let (base_url, path_style) = config.s3_base_url()?;
        crate::net_guard::validate_outbound_url(&base_url, false, block_private_upstreams)?;

        Ok(Self {
            config,
            bucket,
            region,
            root_prefix,
            base_url,
            path_style,
            multipart_part_size: DEFAULT_MULTIPART_PART_SIZE,
            multipart_copy_threshold: DEFAULT_MULTIPART_COPY_THRESHOLD,
            transport,
        })
    }

    pub fn with_multipart_part_size(mut self, part_size: usize) -> Self {
        self.multipart_part_size = part_size.max(1024);
        self
    }

    pub fn with_multipart_copy_threshold(mut self, threshold: u64) -> Self {
        self.multipart_copy_threshold = threshold;
        self
    }

    async fn resolve_creds(
        &self,
        source_id: &str,
        vault: &Vault,
    ) -> Result<S3Credentials, HandlerError> {
        let secret: Option<S3Secret> = match vault.get_secret(source_id).await? {
            Some(raw) => Some(serde_json::from_value(raw).map_err(|e| {
                eprintln!("warning: failed decoding S3 credentials for source `{source_id}`: {e}");
                HandlerError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "invalid_credential",
                    "failed decoding object storage credentials",
                )
            })?),
            None => None,
        };
        let access_key_id = secret
            .as_ref()
            .and_then(|s| s.access_key_id.as_deref())
            .or(self.config.access_key_id.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                HandlerError::new(
                    StatusCode::BAD_GATEWAY,
                    "credential_missing",
                    "S3 source is missing an access key ID",
                )
            })?
            .to_owned();
        let secret_access_key = secret
            .as_ref()
            .and_then(|s| s.secret_access_key.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                HandlerError::new(
                    StatusCode::BAD_GATEWAY,
                    "credential_missing",
                    "S3 source is missing a secret access key",
                )
            })?
            .to_owned();
        let session_token = secret
            .and_then(|s| s.session_token)
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        Ok(S3Credentials {
            access_key_id,
            secret_access_key,
            session_token,
        })
    }

    fn full_key(&self, virtual_path: &str) -> String {
        let rel = virtual_path.trim_start_matches('/');
        if self.root_prefix.is_empty() {
            rel.to_owned()
        } else if rel.is_empty() {
            self.root_prefix.clone()
        } else {
            format!("{}/{rel}", self.root_prefix)
        }
    }

    fn list_prefix(&self, virtual_prefix: &str) -> String {
        let rel = virtual_prefix.trim_matches('/');
        if self.root_prefix.is_empty() {
            if rel.is_empty() {
                String::new()
            } else {
                format!("{rel}/")
            }
        } else if rel.is_empty() {
            format!("{}/", self.root_prefix)
        } else {
            format!("{}/{rel}/", self.root_prefix)
        }
    }

    fn strip_root_prefix(&self, raw_key: &str) -> Option<String> {
        let key = raw_key.trim_start_matches('/');
        if self.root_prefix.is_empty() {
            return Some(format!("/{key}"));
        }
        let prefix = format!("{}/", self.root_prefix);
        key.strip_prefix(&prefix).map(|rel| format!("/{rel}"))
    }

    fn object_url(&self, key: &str) -> String {
        if key.is_empty() {
            return format!("{}/", self.base_url);
        }
        let encoded = key
            .split('/')
            .map(aws_uri_encode)
            .collect::<Vec<_>>()
            .join("/");
        format!("{}/{encoded}", self.base_url)
    }

    fn copy_source_header(&self, key: &str) -> String {
        let encoded_key = key
            .split('/')
            .map(aws_uri_encode)
            .collect::<Vec<_>>()
            .join("/");
        format!("/{}/{encoded_key}", aws_uri_encode(&self.bucket))
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_signed(
        &self,
        source_id: &str,
        vault: &Vault,
        method: Method,
        url: String,
        headers: HeaderMap,
        body: Option<Bytes>,
        max_response_bytes: usize,
    ) -> Result<(StatusCode, HeaderMap, Vec<u8>), HandlerError> {
        let creds = self.resolve_creds(source_id, vault).await?;
        self.send_signed_with_creds(&creds, method, url, headers, body, max_response_bytes)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_signed_with_creds(
        &self,
        creds: &S3Credentials,
        method: Method,
        url: String,
        headers: HeaderMap,
        body: Option<Bytes>,
        max_response_bytes: usize,
    ) -> Result<(StatusCode, HeaderMap, Vec<u8>), HandlerError> {
        let deadline = Instant::now() + self.config.timeout();
        let (status, resp_headers, stream) = self
            .send_signed_raw_with_creds(
                creds,
                method,
                url,
                headers,
                body,
                deadline,
                Some(max_response_bytes),
            )
            .await?;
        let bytes = read_stream_bytes_limited(stream, max_response_bytes, deadline).await?;
        Ok((status, resp_headers, bytes))
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_signed_raw(
        &self,
        source_id: &str,
        vault: &Vault,
        method: Method,
        url: String,
        headers: HeaderMap,
        body: Option<Bytes>,
        deadline: Instant,
        max_body_bytes: Option<usize>,
    ) -> Result<(StatusCode, HeaderMap, OutboundByteStream), HandlerError> {
        let creds = self.resolve_creds(source_id, vault).await?;
        self.send_signed_raw_with_creds(
            &creds,
            method,
            url,
            headers,
            body,
            deadline,
            max_body_bytes,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_signed_raw_with_creds(
        &self,
        creds: &S3Credentials,
        method: Method,
        url: String,
        headers: HeaderMap,
        body: Option<Bytes>,
        deadline: Instant,
        max_body_bytes: Option<usize>,
    ) -> Result<(StatusCode, HeaderMap, OutboundByteStream), HandlerError> {
        let mut outbound = OutboundHttp {
            method,
            url,
            headers,
            body,
        };
        let (date_stamp, amz_date) = now_utc_stamps();
        sign_aws_sigv4_at(
            &mut outbound,
            &creds.access_key_id,
            &creds.secret_access_key,
            creds.session_token.as_deref(),
            &self.region,
            "s3",
            false,
            &date_stamp,
            &amz_date,
        )?;

        let req_body = match outbound.body {
            Some(b) if !b.is_empty() => OutboundRequestBody::Bytes(b),
            _ => OutboundRequestBody::Empty,
        };
        let resp = self
            .transport
            .send(OutboundHttpRequest {
                method: outbound.method,
                url: outbound.url,
                headers: outbound.headers,
                body: req_body,
                deadline,
                timeout_err_code: "storage_timeout",
                timeout_err_msg: "storage request timed out".to_owned(),
                unreachable_err_prefix: "could not reach storage endpoint: ".to_owned(),
                max_body_bytes,
            })
            .await?;

        Ok((resp.status, resp.headers, resp.body))
    }

    async fn create_multipart_upload(
        &self,
        creds: &S3Credentials,
        key: &str,
        content_type: Option<&str>,
        deadline: Instant,
    ) -> Result<String, HandlerError> {
        let url = format!("{}?uploads", self.object_url(key));
        let mut headers = HeaderMap::new();
        if let Some(ct) = content_type.map(str::trim).filter(|s| !s.is_empty())
            && let Ok(val) = HeaderValue::from_str(ct)
        {
            headers.insert(header::CONTENT_TYPE, val);
        }
        let (status, _, stream) = self
            .send_signed_raw_with_creds(
                creds,
                Method::POST,
                url,
                headers,
                None,
                deadline,
                Some(MAX_XML_RESPONSE_BYTES),
            )
            .await?;
        let body = read_stream_bytes_limited(stream, MAX_XML_RESPONSE_BYTES, deadline).await?;
        if !status.is_success() {
            return Err(map_s3_error(status, &body));
        }
        let xml = String::from_utf8_lossy(&body);
        extract_xml_tag(&xml, "UploadId").ok_or_else(|| {
            HandlerError::new(
                StatusCode::BAD_GATEWAY,
                "invalid_storage_response",
                "multipart upload response did not include an UploadId",
            )
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn upload_part(
        &self,
        creds: &S3Credentials,
        key: &str,
        upload_id: &str,
        part_number: u32,
        data: Bytes,
        deadline: Instant,
    ) -> Result<String, HandlerError> {
        let url = format!(
            "{}?partNumber={part_number}&uploadId={}",
            self.object_url(key),
            aws_uri_encode(upload_id)
        );
        let (status, resp_headers, stream) = self
            .send_signed_raw_with_creds(
                creds,
                Method::PUT,
                url,
                HeaderMap::new(),
                Some(data),
                deadline,
                Some(MAX_ERROR_BODY_BYTES),
            )
            .await?;
        let body = read_stream_bytes_limited(stream, MAX_ERROR_BODY_BYTES, deadline).await?;
        if !status.is_success() {
            return Err(map_s3_error(status, &body));
        }
        header_string(&resp_headers, header::ETAG)
            .map(|s| s.trim_matches('"').to_owned())
            .ok_or_else(|| {
                HandlerError::new(
                    StatusCode::BAD_GATEWAY,
                    "invalid_storage_response",
                    format!("multipart upload part {part_number} did not return an ETag"),
                )
            })
    }

    #[allow(clippy::too_many_arguments)]
    async fn upload_part_copy(
        &self,
        creds: &S3Credentials,
        dest_key: &str,
        copy_source: &str,
        upload_id: &str,
        part_number: u32,
        start: u64,
        end: u64,
        deadline: Instant,
    ) -> Result<String, HandlerError> {
        let url = format!(
            "{}?partNumber={part_number}&uploadId={}",
            self.object_url(dest_key),
            aws_uri_encode(upload_id)
        );
        let mut headers = HeaderMap::new();
        let src_val = HeaderValue::from_str(copy_source).map_err(|_| {
            HandlerError::new(
                StatusCode::BAD_REQUEST,
                "invalid_path",
                "source path cannot be encoded for copy",
            )
        })?;
        headers.insert("x-amz-copy-source", src_val);
        if let Ok(range_val) = HeaderValue::from_str(&format!("bytes={start}-{end}")) {
            headers.insert("x-amz-copy-source-range", range_val);
        }
        let (status, _, stream) = self
            .send_signed_raw_with_creds(
                creds,
                Method::PUT,
                url,
                headers,
                None,
                deadline,
                Some(MAX_XML_RESPONSE_BYTES),
            )
            .await?;
        let body = read_stream_bytes_limited(stream, MAX_XML_RESPONSE_BYTES, deadline).await?;
        if !status.is_success() {
            return Err(map_s3_error(status, &body));
        }
        let xml = String::from_utf8_lossy(&body);
        if xml.contains("<Error>") {
            return Err(map_s3_error(StatusCode::BAD_GATEWAY, &body));
        }
        extract_xml_tag(&xml, "ETag")
            .map(|s| s.trim_matches('"').to_owned())
            .ok_or_else(|| {
                HandlerError::new(
                    StatusCode::BAD_GATEWAY,
                    "invalid_storage_response",
                    format!("multipart copy part {part_number} did not return an ETag"),
                )
            })
    }

    #[allow(clippy::too_many_arguments)]
    async fn complete_multipart_upload(
        &self,
        creds: &S3Credentials,
        key: &str,
        upload_id: &str,
        parts: &[(u32, String)],
        if_not_exists: bool,
        deadline: Instant,
    ) -> Result<Option<String>, HandlerError> {
        let mut xml_body = String::from("<CompleteMultipartUpload>");
        for (part_num, etag) in parts {
            let escaped = xml_escape(&format!("\"{}\"", etag.trim_matches('"')));
            xml_body.push_str(&format!(
                "<Part><PartNumber>{part_num}</PartNumber><ETag>{escaped}</ETag></Part>"
            ));
        }
        xml_body.push_str("</CompleteMultipartUpload>");

        let url = format!(
            "{}?uploadId={}",
            self.object_url(key),
            aws_uri_encode(upload_id)
        );
        let mut headers = HeaderMap::new();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/xml"),
        );
        if if_not_exists {
            headers.insert(header::IF_NONE_MATCH, HeaderValue::from_static("*"));
        }
        let (status, resp_headers, stream) = self
            .send_signed_raw_with_creds(
                creds,
                Method::POST,
                url,
                headers,
                Some(Bytes::from(xml_body)),
                deadline,
                Some(MAX_XML_RESPONSE_BYTES),
            )
            .await?;
        let body = read_stream_bytes_limited(stream, MAX_XML_RESPONSE_BYTES, deadline).await?;
        if status == StatusCode::PRECONDITION_FAILED && if_not_exists {
            return Err(HandlerError::new(
                StatusCode::CONFLICT,
                "already_exists",
                "a file already exists at the destination path",
            ));
        }
        if !status.is_success() {
            return Err(map_s3_error(status, &body));
        }
        let xml = String::from_utf8_lossy(&body);
        if xml.contains("<Error>") {
            return Err(map_s3_error(StatusCode::BAD_GATEWAY, &body));
        }
        Ok(extract_xml_tag(&xml, "ETag")
            .or_else(|| header_string(&resp_headers, header::ETAG))
            .map(|s| s.trim_matches('"').to_owned()))
    }

    async fn abort_multipart_upload(&self, creds: &S3Credentials, key: &str, upload_id: &str) {
        let url = format!(
            "{}?uploadId={}",
            self.object_url(key),
            aws_uri_encode(upload_id)
        );
        let deadline = Instant::now() + self.config.timeout();
        if let Ok((_, _, stream)) = self
            .send_signed_raw_with_creds(
                creds,
                Method::DELETE,
                url,
                HeaderMap::new(),
                None,
                deadline,
                Some(MAX_ERROR_BODY_BYTES),
            )
            .await
        {
            let _ = read_stream_bytes_limited(stream, MAX_ERROR_BODY_BYTES, deadline).await;
        }
    }

    async fn stat_with_creds(
        &self,
        creds: &S3Credentials,
        path: &str,
    ) -> Result<FileEntry, HandlerError> {
        let key = self.full_key(path);
        let url = self.object_url(&key);
        let (status, headers, body) = self
            .send_signed_with_creds(
                creds,
                Method::HEAD,
                url,
                HeaderMap::new(),
                None,
                MAX_ERROR_BODY_BYTES,
            )
            .await?;

        if !status.is_success() {
            return Err(map_s3_error(status, &body));
        }

        let size = header_u64(&headers, header::CONTENT_LENGTH).unwrap_or(0);
        let modified_at = header_string(&headers, header::LAST_MODIFIED);
        let etag = header_string(&headers, header::ETAG).map(|s| s.trim_matches('"').to_owned());
        let content_type = header_string(&headers, header::CONTENT_TYPE);
        let name = path.rsplit('/').next().unwrap_or("").to_owned();

        Ok(FileEntry {
            path: path.to_owned(),
            name,
            is_dir: false,
            size,
            modified_at,
            etag,
            content_type,
        })
    }

    async fn put_single_with_creds(
        &self,
        creds: &S3Credentials,
        path: &str,
        data: Bytes,
        opts: WriteOptions<'_>,
    ) -> Result<WriteFileResponse, HandlerError> {
        let key = self.full_key(path);
        let url = self.object_url(&key);
        let mut headers = HeaderMap::new();
        if let Some(ct) = opts.content_type.map(str::trim).filter(|s| !s.is_empty())
            && let Ok(val) = HeaderValue::from_str(ct)
        {
            headers.insert(header::CONTENT_TYPE, val);
        }
        if opts.if_not_exists {
            headers.insert(header::IF_NONE_MATCH, HeaderValue::from_static("*"));
        }

        let bytes_written = data.len();
        let (status, resp_headers, resp_body) = self
            .send_signed_with_creds(
                creds,
                Method::PUT,
                url,
                headers,
                Some(data),
                MAX_ERROR_BODY_BYTES,
            )
            .await?;

        if status == StatusCode::PRECONDITION_FAILED && opts.if_not_exists {
            return Err(HandlerError::new(
                StatusCode::CONFLICT,
                "already_exists",
                "a file already exists at the destination path",
            ));
        }
        if !status.is_success() {
            return Err(map_s3_error(status, &resp_body));
        }

        Ok(WriteFileResponse {
            path: path.to_owned(),
            bytes_written,
            etag: header_string(&resp_headers, header::ETAG)
                .map(|s| s.trim_matches('"').to_owned()),
        })
    }

    async fn delete_with_creds(
        &self,
        creds: &S3Credentials,
        path: &str,
    ) -> Result<DeleteFileResponse, HandlerError> {
        let key = self.full_key(path);
        let (status, _, body) = self
            .send_signed_with_creds(
                creds,
                Method::DELETE,
                self.object_url(&key),
                HeaderMap::new(),
                None,
                MAX_ERROR_BODY_BYTES,
            )
            .await?;

        if !status.is_success() {
            return Err(map_s3_error(status, &body));
        }
        Ok(DeleteFileResponse {
            path: path.to_owned(),
            deleted: true,
        })
    }

    pub fn is_path_style(&self) -> bool {
        self.path_style
    }
}

#[async_trait]
impl FileBackend for S3Backend {
    async fn list(
        &self,
        source_id: &str,
        vault: &Vault,
        params: BackendListParams,
    ) -> Result<BackendListResult, HandlerError> {
        let creds = self.resolve_creds(source_id, vault).await?;
        let s3_prefix = self.list_prefix(&params.prefix);
        let has_filters = params.glob.is_some() || params.modified_since.is_some();
        let max_pages = if has_filters {
            MAX_FILTER_LIST_PAGES
        } else {
            1
        };
        let mut cursor = params.cursor.clone();
        let mut entries = Vec::new();
        let mut truncated = false;
        let mut next_cursor = None;

        for _page in 0..max_pages {
            let remaining = params.limit.saturating_sub(entries.len());
            if remaining == 0 {
                break;
            }
            let page_keys = if has_filters {
                params.limit.min(1_000)
            } else {
                remaining.min(1_000)
            };
            let mut query_parts = vec!["list-type=2".to_owned(), format!("max-keys={page_keys}")];
            if !s3_prefix.is_empty() {
                query_parts.push(format!("prefix={}", aws_uri_encode(&s3_prefix)));
            }
            if !params.recursive {
                query_parts.push("delimiter=%2F".to_owned());
            }
            if let Some(tok) = cursor.as_deref() {
                query_parts.push(format!("continuation-token={}", aws_uri_encode(tok)));
            }
            let url = format!("{}/?{}", self.base_url, query_parts.join("&"));

            let (status, _headers, body) = self
                .send_signed_with_creds(
                    &creds,
                    Method::GET,
                    url,
                    HeaderMap::new(),
                    None,
                    MAX_XML_RESPONSE_BYTES,
                )
                .await?;

            if !status.is_success() {
                return Err(map_s3_error(status, &body));
            }

            let xml = String::from_utf8_lossy(&body);
            let parsed = parse_list_objects_v2(&xml)?;

            if !params.recursive {
                for cp in parsed.common_prefixes {
                    let trimmed = cp.trim_end_matches('/');
                    if trimmed.is_empty() || cp == s3_prefix {
                        continue;
                    }
                    let Some(virtual_path) = self.strip_root_prefix(trimmed) else {
                        continue;
                    };
                    let name = virtual_path.rsplit('/').next().unwrap_or("").to_owned();
                    if name.is_empty() {
                        continue;
                    }
                    if let Some(glob) = params.glob.as_deref()
                        && !filename_glob_matches(glob, &name)
                    {
                        continue;
                    }
                    if params.modified_since.is_some() {
                        continue;
                    }
                    entries.push(FileEntry {
                        path: virtual_path,
                        name,
                        is_dir: true,
                        size: 0,
                        modified_at: None,
                        etag: None,
                        content_type: None,
                    });
                }
            }

            for obj in parsed.contents {
                if obj.key.ends_with('/') {
                    continue;
                }
                let Some(virtual_path) = self.strip_root_prefix(&obj.key) else {
                    continue;
                };
                let name = virtual_path.rsplit('/').next().unwrap_or("").to_owned();
                if let Some(glob) = params.glob.as_deref()
                    && !filename_glob_matches(glob, &name)
                {
                    continue;
                }
                if let Some(min_epoch) = params.modified_since {
                    let obj_epoch = obj
                        .last_modified
                        .as_deref()
                        .and_then(|s| parse_rfc3339_epoch_secs(s).ok())
                        .unwrap_or(0);
                    if obj_epoch < min_epoch {
                        continue;
                    }
                }
                entries.push(FileEntry {
                    path: virtual_path,
                    name,
                    is_dir: false,
                    size: obj.size,
                    modified_at: obj.last_modified,
                    etag: obj.etag,
                    content_type: None,
                });
            }

            truncated = parsed.is_truncated;
            next_cursor = parsed.next_continuation_token;
            if entries.len() >= params.limit || !truncated || next_cursor.is_none() {
                break;
            }
            cursor = next_cursor.clone();
        }

        if entries.len() > params.limit {
            entries.truncate(params.limit);
            truncated = true;
        }

        Ok(BackendListResult {
            entries,
            truncated,
            next_cursor,
        })
    }

    async fn stat(
        &self,
        source_id: &str,
        vault: &Vault,
        path: &str,
    ) -> Result<FileEntry, HandlerError> {
        let creds = self.resolve_creds(source_id, vault).await?;
        self.stat_with_creds(&creds, path).await
    }

    async fn read(
        &self,
        source_id: &str,
        vault: &Vault,
        path: &str,
        offset: u64,
        max_bytes: usize,
    ) -> Result<BackendReadResult, HandlerError> {
        let key = self.full_key(path);
        let url = self.object_url(&key);
        let mut headers = HeaderMap::new();
        // Ask for one extra byte so we can accurately report `truncated` without an extra HEAD.
        let end = offset.saturating_add(max_bytes as u64);
        if let Ok(val) = HeaderValue::from_str(&format!("bytes={offset}-{end}")) {
            headers.insert(header::RANGE, val);
        }

        let deadline = Instant::now() + self.config.timeout();
        let (status, resp_headers, stream) = self
            .send_signed_raw(
                source_id,
                vault,
                Method::GET,
                url,
                headers,
                None,
                deadline,
                Some(max_bytes.saturating_add(1).max(MAX_ERROR_BODY_BYTES)),
            )
            .await?;

        if status == StatusCode::RANGE_NOT_SATISFIABLE {
            let total_size = parse_content_range_total(&resp_headers);
            return Ok(BackendReadResult {
                data: Vec::new(),
                total_size,
                etag: header_string(&resp_headers, header::ETAG)
                    .map(|s| s.trim_matches('"').to_owned()),
                content_type: header_string(&resp_headers, header::CONTENT_TYPE),
                modified_at: header_string(&resp_headers, header::LAST_MODIFIED),
                truncated: false,
            });
        }

        if !status.is_success() {
            let err_body =
                read_stream_bytes_limited(stream, MAX_ERROR_BODY_BYTES, deadline).await?;
            return Err(map_s3_error(status, &err_body));
        }

        let skip_bytes = if status == StatusCode::OK && offset > 0 {
            let max_skip = (max_bytes as u64).saturating_mul(4).max(16 * 1024 * 1024);
            if offset > max_skip {
                return Err(HandlerError::new(
                    StatusCode::RANGE_NOT_SATISFIABLE,
                    "range_not_supported",
                    "storage server ignored byte range request for a large offset",
                ));
            }
            offset
        } else {
            0
        };

        let (mut data, hit_more) =
            read_prefix_bytes(stream, skip_bytes, max_bytes, deadline).await?;
        let total_size = parse_content_range_total(&resp_headers)
            .or_else(|| header_u64(&resp_headers, header::CONTENT_LENGTH));
        let truncated = if hit_more || data.len() > max_bytes {
            data.truncate(max_bytes);
            true
        } else {
            total_size.is_some_and(|total| offset.saturating_add(data.len() as u64) < total)
        };

        Ok(BackendReadResult {
            data,
            total_size,
            etag: header_string(&resp_headers, header::ETAG)
                .map(|s| s.trim_matches('"').to_owned()),
            content_type: header_string(&resp_headers, header::CONTENT_TYPE),
            modified_at: header_string(&resp_headers, header::LAST_MODIFIED),
            truncated,
        })
    }

    async fn open_read_stream(
        &self,
        source_id: &str,
        vault: &Vault,
        path: &str,
        opts: StreamReadOptions,
    ) -> Result<BackendStreamReadResult, HandlerError> {
        let key = self.full_key(path);
        let url = self.object_url(&key);
        let mut headers = HeaderMap::new();
        if let Some(range) = opts
            .range
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && let Ok(val) = HeaderValue::from_str(range)
        {
            headers.insert(header::RANGE, val);
        }
        if let Some(inm) = opts
            .if_none_match
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && let Ok(val) = HeaderValue::from_str(inm)
        {
            headers.insert(header::IF_NONE_MATCH, val);
        }

        let deadline = Instant::now() + self.config.stream_timeout();
        let (status, resp_headers, stream) = self
            .send_signed_raw(
                source_id,
                vault,
                Method::GET,
                url,
                headers,
                None,
                deadline,
                None,
            )
            .await?;

        if status == StatusCode::NOT_MODIFIED {
            return Ok(BackendStreamReadResult {
                status,
                content_length: None,
                content_range: None,
                content_type: None,
                etag: header_string(&resp_headers, header::ETAG)
                    .map(|s| s.trim_matches('"').to_owned()),
                last_modified: header_string(&resp_headers, header::LAST_MODIFIED),
                stream: Box::pin(futures_util::stream::empty()),
            });
        }

        if !status.is_success() {
            let err_body =
                read_stream_bytes_limited(stream, MAX_ERROR_BODY_BYTES, deadline).await?;
            return Err(map_s3_error(status, &err_body));
        }

        Ok(BackendStreamReadResult {
            status,
            content_length: header_u64(&resp_headers, header::CONTENT_LENGTH),
            content_range: header_string(&resp_headers, header::CONTENT_RANGE),
            content_type: header_string(&resp_headers, header::CONTENT_TYPE),
            etag: header_string(&resp_headers, header::ETAG)
                .map(|s| s.trim_matches('"').to_owned()),
            last_modified: header_string(&resp_headers, header::LAST_MODIFIED),
            stream,
        })
    }

    async fn write(
        &self,
        source_id: &str,
        vault: &Vault,
        path: &str,
        data: Vec<u8>,
        opts: WriteOptions<'_>,
    ) -> Result<WriteFileResponse, HandlerError> {
        let creds = self.resolve_creds(source_id, vault).await?;
        self.put_single_with_creds(&creds, path, Bytes::from(data), opts)
            .await
    }

    async fn write_stream(
        &self,
        source_id: &str,
        vault: &Vault,
        path: &str,
        mut body: OutboundByteStream,
        content_length: Option<u64>,
        max_bytes: u64,
        opts: WriteOptions<'_>,
    ) -> Result<WriteFileResponse, HandlerError> {
        let creds = self.resolve_creds(source_id, vault).await?;
        let part_size = self.multipart_part_size;
        let effective_max = content_length.map_or(max_bytes, |cl| cl.min(max_bytes));
        let deadline = Instant::now() + self.config.stream_timeout();
        let initial_cap =
            content_length.map_or(part_size.min(256 * 1024), |cl| (cl as usize).min(part_size));
        let mut total_bytes: u64 = 0;
        let mut buf = BytesMut::with_capacity(initial_cap);
        let mut upload_id: Option<String> = None;
        let mut parts: Vec<(u32, String)> = Vec::new();
        let mut next_part_num: u32 = 1;
        let key = self.full_key(path);

        let stream_res: Result<WriteFileResponse, HandlerError> = async {
            while let Some(chunk_res) = tokio::time::timeout_at(deadline, body.next())
                .await
                .map_err(|_| {
                    HandlerError::new(
                        StatusCode::GATEWAY_TIMEOUT,
                        "storage_timeout",
                        "upload stream timed out",
                    )
                })?
            {
                let chunk = chunk_res.map_err(|e| {
                    eprintln!("warning: failed reading S3 upload stream: {e}");
                    HandlerError::new(
                        StatusCode::BAD_REQUEST,
                        "invalid_stream",
                        "failed reading upload stream",
                    )
                })?;
                if chunk.is_empty() {
                    continue;
                }
                total_bytes = total_bytes.saturating_add(chunk.len() as u64);
                if total_bytes > effective_max {
                    return Err(HandlerError::new(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "write_limit_exceeded",
                        format!("upload exceeded allowed size ({effective_max} bytes)"),
                    ));
                }
                buf.extend_from_slice(&chunk);

                while buf.len() > part_size {
                    let uid = if let Some(ref existing) = upload_id {
                        existing.clone()
                    } else {
                        if opts.if_not_exists {
                            match self.stat_with_creds(&creds, path).await {
                                Ok(_) => {
                                    return Err(HandlerError::new(
                                        StatusCode::CONFLICT,
                                        "already_exists",
                                        "a file already exists at the destination path",
                                    ));
                                }
                                Err(e) if e.status == StatusCode::NOT_FOUND => {}
                                Err(e) => return Err(e),
                            }
                        }
                        let created = self
                            .create_multipart_upload(&creds, &key, opts.content_type, deadline)
                            .await?;
                        upload_id = Some(created.clone());
                        created
                    };

                    if next_part_num > MAX_MULTIPART_PARTS {
                        return Err(HandlerError::new(
                            StatusCode::PAYLOAD_TOO_LARGE,
                            "too_many_parts",
                            "upload exceeded maximum multipart part count",
                        ));
                    }
                    let part_bytes: Bytes = buf.split_to(part_size).freeze();
                    let etag = self
                        .upload_part(&creds, &key, &uid, next_part_num, part_bytes, deadline)
                        .await?;
                    parts.push((next_part_num, etag));
                    next_part_num += 1;
                }
            }

            if let Some(ref uid) = upload_id {
                if !buf.is_empty() {
                    if next_part_num > MAX_MULTIPART_PARTS {
                        return Err(HandlerError::new(
                            StatusCode::PAYLOAD_TOO_LARGE,
                            "too_many_parts",
                            "upload exceeded maximum multipart part count",
                        ));
                    }
                    let part_bytes: Bytes = buf.split().freeze();
                    let etag = self
                        .upload_part(&creds, &key, uid, next_part_num, part_bytes, deadline)
                        .await?;
                    parts.push((next_part_num, etag));
                }
                let etag = self
                    .complete_multipart_upload(
                        &creds,
                        &key,
                        uid,
                        &parts,
                        opts.if_not_exists,
                        deadline,
                    )
                    .await?;
                upload_id = None;
                Ok(WriteFileResponse {
                    path: path.to_owned(),
                    bytes_written: usize::try_from(total_bytes).unwrap_or(usize::MAX),
                    etag,
                })
            } else {
                self.put_single_with_creds(&creds, path, buf.freeze(), opts)
                    .await
            }
        }
        .await;

        if let Err(err) = stream_res {
            if let Some(uid) = upload_id {
                self.abort_multipart_upload(&creds, &key, &uid).await;
            }
            return Err(err);
        }
        stream_res
    }

    async fn move_file(
        &self,
        source_id: &str,
        vault: &Vault,
        from: &str,
        to: &str,
        opts: MoveOptions,
    ) -> Result<MoveFileResponse, HandlerError> {
        let creds = self.resolve_creds(source_id, vault).await?;
        if !opts.overwrite {
            match self.stat_with_creds(&creds, to).await {
                Ok(_) => {
                    return Err(HandlerError::new(
                        StatusCode::CONFLICT,
                        "already_exists",
                        "destination file already exists",
                    ));
                }
                Err(e) if e.status == StatusCode::NOT_FOUND => {}
                Err(e) => return Err(e),
            }
        }

        let src_meta = self.stat_with_creds(&creds, from).await?;
        let from_key = self.full_key(from);
        let to_key = self.full_key(to);
        let copy_src = self.copy_source_header(&from_key);

        if src_meta.size > self.multipart_copy_threshold {
            let deadline = Instant::now() + self.config.stream_timeout();
            let part_size = (self.multipart_part_size as u64).max(1024);
            let uid = self
                .create_multipart_upload(
                    &creds,
                    &to_key,
                    src_meta.content_type.as_deref(),
                    deadline,
                )
                .await?;
            let copy_res: Result<(), HandlerError> = async {
                let mut ranges = Vec::new();
                let mut part_num: u32 = 1;
                let mut start: u64 = 0;
                while start < src_meta.size {
                    if part_num > MAX_MULTIPART_PARTS {
                        return Err(HandlerError::new(
                            StatusCode::PAYLOAD_TOO_LARGE,
                            "too_many_parts",
                            "multipart copy exceeded maximum part count",
                        ));
                    }
                    let end = (start + part_size - 1).min(src_meta.size - 1);
                    ranges.push((part_num, start, end));
                    start = end + 1;
                    part_num += 1;
                }

                let mut part_results = futures_util::stream::iter(ranges)
                    .map(|(pnum, pstart, pend)| {
                        let creds_ref = &creds;
                        let to_key_ref = &to_key;
                        let copy_src_ref = &copy_src;
                        let uid_ref = &uid;
                        async move {
                            let etag = self
                                .upload_part_copy(
                                    creds_ref,
                                    to_key_ref,
                                    copy_src_ref,
                                    uid_ref,
                                    pnum,
                                    pstart,
                                    pend,
                                    deadline,
                                )
                                .await?;
                            Ok::<(u32, String), HandlerError>((pnum, etag))
                        }
                    })
                    .buffer_unordered(MULTIPART_COPY_CONCURRENCY);

                let mut parts = Vec::new();
                while let Some(res) = part_results.next().await {
                    parts.push(res?);
                }
                parts.sort_unstable_by_key(|(pnum, _)| *pnum);

                let _ = self
                    .complete_multipart_upload(
                        &creds,
                        &to_key,
                        &uid,
                        &parts,
                        !opts.overwrite,
                        deadline,
                    )
                    .await?;
                Ok(())
            }
            .await;

            if let Err(err) = copy_res {
                self.abort_multipart_upload(&creds, &to_key, &uid).await;
                return Err(err);
            }
        } else {
            let mut copy_headers = HeaderMap::new();
            let val = HeaderValue::from_str(&copy_src).map_err(|_| {
                HandlerError::new(
                    StatusCode::BAD_REQUEST,
                    "invalid_path",
                    "source path cannot be encoded for copy",
                )
            })?;
            copy_headers.insert("x-amz-copy-source", val);
            if !opts.overwrite {
                copy_headers.insert(header::IF_NONE_MATCH, HeaderValue::from_static("*"));
            }

            let (copy_status, _, copy_body) = self
                .send_signed_with_creds(
                    &creds,
                    Method::PUT,
                    self.object_url(&to_key),
                    copy_headers,
                    None,
                    MAX_XML_RESPONSE_BYTES,
                )
                .await?;

            if copy_status == StatusCode::PRECONDITION_FAILED && !opts.overwrite {
                return Err(HandlerError::new(
                    StatusCode::CONFLICT,
                    "already_exists",
                    "destination file already exists",
                ));
            }
            if !copy_status.is_success() {
                return Err(map_s3_error(copy_status, &copy_body));
            }
            let copy_xml = String::from_utf8_lossy(&copy_body);
            if copy_xml.contains("<Error>") {
                return Err(map_s3_error(StatusCode::BAD_GATEWAY, &copy_body));
            }
        }

        if self.delete_with_creds(&creds, from).await.is_err() {
            return Err(HandlerError::new(
                StatusCode::BAD_GATEWAY,
                "partial_move",
                "destination file was written, but deleting the source file failed",
            ));
        }
        Ok(MoveFileResponse {
            from: from.to_owned(),
            to: to.to_owned(),
            moved: true,
        })
    }

    async fn delete(
        &self,
        source_id: &str,
        vault: &Vault,
        path: &str,
    ) -> Result<DeleteFileResponse, HandlerError> {
        let creds = self.resolve_creds(source_id, vault).await?;
        self.delete_with_creds(&creds, path).await
    }

    async fn preflight(
        &self,
        source_id: &str,
        vault: &Vault,
    ) -> Result<serde_json::Value, HandlerError> {
        let s3_prefix = self.list_prefix("/");
        let mut query_parts = vec!["list-type=2".to_owned(), "max-keys=1".to_owned()];
        if !s3_prefix.is_empty() {
            query_parts.push(format!("prefix={}", aws_uri_encode(&s3_prefix)));
        }
        let url = format!("{}/?{}", self.base_url, query_parts.join("&"));

        let (status, _, body) = self
            .send_signed(
                source_id,
                vault,
                Method::GET,
                url,
                HeaderMap::new(),
                None,
                MAX_XML_RESPONSE_BYTES,
            )
            .await?;
        if !status.is_success() {
            return Err(map_s3_error(status, &body));
        }
        let summary = if self.root_prefix.is_empty() {
            format!("Connected to bucket `{}`.", self.bucket)
        } else {
            format!(
                "Connected to bucket `{}` under `/{}`.",
                self.bucket, self.root_prefix
            )
        };
        Ok(json!({
            "ok": true,
            "protocol": "s3",
            "summary": summary,
        }))
    }
}

struct ParsedListResult {
    contents: Vec<ParsedS3Object>,
    common_prefixes: Vec<String>,
    is_truncated: bool,
    next_continuation_token: Option<String>,
}

struct ParsedS3Object {
    key: String,
    size: u64,
    last_modified: Option<String>,
    etag: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ListTag {
    Key,
    Size,
    LastModified,
    ETag,
    Prefix,
    IsTruncated,
    NextContinuationToken,
}

impl ListTag {
    fn from_local_name(name: &str) -> Option<Self> {
        match name {
            "Key" => Some(Self::Key),
            "Size" => Some(Self::Size),
            "LastModified" => Some(Self::LastModified),
            "ETag" => Some(Self::ETag),
            "Prefix" => Some(Self::Prefix),
            "IsTruncated" => Some(Self::IsTruncated),
            "NextContinuationToken" => Some(Self::NextContinuationToken),
            _ => None,
        }
    }
}

fn parse_list_objects_v2(xml: &str) -> Result<ParsedListResult, HandlerError> {
    let mut reader = Reader::from_str(xml);
    let mut in_contents = false;
    let mut in_common_prefixes = false;
    let mut current_tag: Option<ListTag> = None;
    let mut current_text = String::new();
    let mut cur_obj: Option<ParsedS3Object> = None;
    let mut contents = Vec::new();
    let mut common_prefixes = Vec::new();
    let mut is_truncated = false;
    let mut next_continuation_token = None;

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let local = e.local_name();
                let name = local.as_ref();
                if name == "Contents" {
                    in_contents = true;
                    cur_obj = Some(ParsedS3Object {
                        key: String::new(),
                        size: 0,
                        last_modified: None,
                        etag: None,
                    });
                } else if name == "CommonPrefixes" {
                    in_common_prefixes = true;
                } else if let Some(tag) = ListTag::from_local_name(name) {
                    current_tag = Some(tag);
                    current_text.clear();
                } else {
                    current_tag = None;
                }
            }
            Ok(Event::Text(t)) => {
                if current_tag.is_some() {
                    current_text.push_str(&t.xml10_content());
                }
            }
            Ok(Event::GeneralRef(ref_ev)) => {
                if current_tag.is_some() {
                    match ref_ev.as_ref() {
                        "amp" => current_text.push('&'),
                        "lt" => current_text.push('<'),
                        "gt" => current_text.push('>'),
                        "quot" => current_text.push('"'),
                        "apos" => current_text.push('\''),
                        _ => {}
                    }
                }
            }
            Ok(Event::End(e)) => {
                let local = e.local_name();
                let name = local.as_ref();
                if name == "Contents" {
                    in_contents = false;
                    if let Some(obj) = cur_obj.take()
                        && !obj.key.is_empty()
                    {
                        contents.push(obj);
                    }
                } else if name == "CommonPrefixes" {
                    in_common_prefixes = false;
                } else if let Some(tag) = current_tag
                    && ListTag::from_local_name(name) == Some(tag)
                {
                    let trimmed = current_text.trim();
                    if in_contents {
                        if let Some(obj) = cur_obj.as_mut() {
                            match tag {
                                ListTag::Key => obj.key = trimmed.to_owned(),
                                ListTag::Size => obj.size = trimmed.parse::<u64>().unwrap_or(0),
                                ListTag::LastModified if !trimmed.is_empty() => {
                                    obj.last_modified = Some(trimmed.to_owned())
                                }
                                ListTag::ETag if !trimmed.is_empty() => {
                                    obj.etag = Some(trimmed.trim_matches('"').to_owned())
                                }
                                _ => {}
                            }
                        }
                    } else if in_common_prefixes {
                        if tag == ListTag::Prefix && !trimmed.is_empty() {
                            common_prefixes.push(trimmed.to_owned());
                        }
                    } else {
                        match tag {
                            ListTag::IsTruncated => {
                                is_truncated = trimmed.eq_ignore_ascii_case("true")
                            }
                            ListTag::NextContinuationToken if !trimmed.is_empty() => {
                                next_continuation_token = Some(trimmed.to_owned())
                            }
                            _ => {}
                        }
                    }
                    current_tag = None;
                    current_text.clear();
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => {
                eprintln!("warning: failed parsing S3 ListObjectsV2 XML: {e}");
                return Err(HandlerError::new(
                    StatusCode::BAD_GATEWAY,
                    "invalid_storage_response",
                    "failed parsing object storage listing response",
                ));
            }
            _ => {}
        }
    }

    Ok(ParsedListResult {
        contents,
        common_prefixes,
        is_truncated,
        next_continuation_token,
    })
}

async fn read_prefix_bytes(
    mut stream: OutboundByteStream,
    mut skip_bytes: u64,
    max_bytes: usize,
    deadline: Instant,
) -> Result<(Vec<u8>, bool), HandlerError> {
    let target = max_bytes.saturating_add(1);
    let mut out = Vec::with_capacity(target.min(64 * 1024));
    while let Some(chunk_res) = tokio::time::timeout_at(deadline, stream.next())
        .await
        .map_err(|_| {
            HandlerError::new(
                StatusCode::GATEWAY_TIMEOUT,
                "storage_timeout",
                "storage response timed out before completion",
            )
        })?
    {
        let chunk = chunk_res.map_err(|e| {
            eprintln!("warning: error reading S3 response stream: {e}");
            HandlerError::new(
                StatusCode::BAD_GATEWAY,
                "storage_error",
                "error reading storage response stream",
            )
        })?;
        if chunk.is_empty() {
            continue;
        }
        let slice = if skip_bytes > 0 {
            let chunk_len = chunk.len() as u64;
            if skip_bytes >= chunk_len {
                skip_bytes -= chunk_len;
                continue;
            }
            let start = skip_bytes as usize;
            skip_bytes = 0;
            &chunk[start..]
        } else {
            &chunk[..]
        };
        let remaining = target.saturating_sub(out.len());
        if slice.len() >= remaining {
            out.extend_from_slice(&slice[..remaining]);
            let hit_more = out.len() > max_bytes;
            return Ok((out, hit_more));
        }
        out.extend_from_slice(slice);
    }
    let hit_more = out.len() > max_bytes;
    Ok((out, hit_more))
}

fn extract_xml_tag(xml: &str, target_tag: &str) -> Option<String> {
    let mut reader = Reader::from_str(xml);
    let mut active = false;
    let mut text = String::new();
    while let Ok(ev) = reader.read_event() {
        match ev {
            Event::Start(e) => {
                if e.local_name().as_ref() == target_tag {
                    active = true;
                    text.clear();
                }
            }
            Event::Text(t) if active => {
                text.push_str(&t.xml10_content());
            }
            Event::GeneralRef(ref_ev) if active => match ref_ev.as_ref() {
                "amp" => text.push('&'),
                "lt" => text.push('<'),
                "gt" => text.push('>'),
                "quot" => text.push('"'),
                "apos" => text.push('\''),
                _ => {}
            },
            Event::End(e) if active && e.local_name().as_ref() == target_tag => {
                let trimmed = text.trim();
                return (!trimmed.is_empty()).then(|| trimmed.to_owned());
            }
            Event::Eof => break,
            _ => {}
        }
    }
    None
}

fn xml_escape(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ErrorTag {
    Code,
    Message,
}

impl ErrorTag {
    fn from_local_name(name: &str) -> Option<Self> {
        match name {
            "Code" => Some(Self::Code),
            "Message" => Some(Self::Message),
            _ => None,
        }
    }
}

fn map_s3_error(status: StatusCode, body: &[u8]) -> HandlerError {
    let xml = String::from_utf8_lossy(body);
    let mut code = None::<String>;
    let mut message = None::<String>;
    let mut reader = Reader::from_str(&xml);
    let mut tag: Option<ErrorTag> = None;
    let mut text = String::new();
    while let Ok(ev) = reader.read_event() {
        match ev {
            Event::Start(e) => {
                tag = ErrorTag::from_local_name(e.local_name().as_ref());
                text.clear();
            }
            Event::Text(t) if tag.is_some() => {
                text.push_str(&t.xml10_content());
            }
            Event::End(e) => {
                if let Some(active) = tag
                    && ErrorTag::from_local_name(e.local_name().as_ref()) == Some(active)
                {
                    let trimmed = text.trim();
                    if !trimmed.is_empty() {
                        match active {
                            ErrorTag::Code => code = Some(trimmed.to_owned()),
                            ErrorTag::Message => message = Some(trimmed.to_owned()),
                        }
                    }
                    tag = None;
                }
            }
            Event::Eof => break,
            _ => {}
        }
    }

    eprintln!(
        "warning: object storage returned HTTP {} (code={}, message={})",
        status.as_u16(),
        code.as_deref().unwrap_or(""),
        message.as_deref().unwrap_or("")
    );

    let (mapped_status, err_code, safe_msg) = match code.as_deref() {
        Some("NoSuchKey") | Some("NoSuchBucket") | Some("NotFound") => (
            StatusCode::NOT_FOUND,
            "file_not_found",
            "file or bucket not found",
        ),
        Some("AccessDenied") | Some("InvalidAccessKeyId") | Some("SignatureDoesNotMatch") => (
            StatusCode::FORBIDDEN,
            "storage_access_denied",
            "access denied by object storage",
        ),
        Some("PreconditionFailed") => (
            StatusCode::CONFLICT,
            "already_exists",
            "a file already exists at the destination path",
        ),
        _ => match status {
            StatusCode::NOT_FOUND => (
                StatusCode::NOT_FOUND,
                "file_not_found",
                "file or bucket not found",
            ),
            StatusCode::FORBIDDEN | StatusCode::UNAUTHORIZED => (
                StatusCode::FORBIDDEN,
                "storage_access_denied",
                "access denied by object storage",
            ),
            StatusCode::PRECONDITION_FAILED => (
                StatusCode::CONFLICT,
                "already_exists",
                "precondition failed on object storage",
            ),
            _ => (
                StatusCode::BAD_GATEWAY,
                "storage_error",
                "object storage request failed",
            ),
        },
    };
    HandlerError::new(mapped_status, err_code, safe_msg)
}

fn header_string(headers: &HeaderMap, name: header::HeaderName) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn header_u64(headers: &HeaderMap, name: header::HeaderName) -> Option<u64> {
    header_string(headers, name).and_then(|s| s.parse::<u64>().ok())
}

fn parse_content_range_total(headers: &HeaderMap) -> Option<u64> {
    let raw = header_string(headers, header::CONTENT_RANGE)?;
    let total = raw.rsplit('/').next()?;
    if total == "*" {
        None
    } else {
        total.parse::<u64>().ok()
    }
}
