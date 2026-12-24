//! Governed File & Transfer handler (`handler = "files"`) supporting
//! S3-compatible object storage and SFTP behind unified path-prefix Mini-IAM
//! policies (`file:list`, `file:stat`, `file:read`, `file:write`, `file:move`,
//! `file:delete`), bounded concurrency/byte limits, and full audit trails.

pub mod s3;
pub mod sftp;

use std::collections::BTreeMap;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use axum::body::{Body, to_bytes};
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use bytes::Bytes;
use futures_util::{Stream, StreamExt as _};
use http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tacive_sdk::{
    ControlCtx, Handler, HandlerError, HandlerManifest, PolicyInput, RequestCtx, SlotGuard,
    SourceCapability,
};

use crate::handlers::http::acquire_options_from_headers;
use crate::tunnel::{OutboundByteStream, OutboundHttpTransport};
use crate::vault::Vault;

pub const DEFAULT_MAX_LIST_ENTRIES: usize = 500;
pub const MAX_LIST_ENTRIES_LIMIT: usize = 2_000;
pub const DEFAULT_MAX_READ_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_READ_BYTES_LIMIT: usize = 16 * 1024 * 1024;
pub const DEFAULT_MAX_WRITE_BYTES: usize = 5 * 1024 * 1024;
pub const MAX_WRITE_BYTES_LIMIT: usize = 32 * 1024 * 1024;
pub const DEFAULT_MAX_STREAM_BYTES: u64 = 512 * 1024 * 1024;
pub const MAX_STREAM_BYTES_LIMIT: u64 = 5 * 1024 * 1024 * 1024;
pub const DEFAULT_FILE_TIMEOUT_MS: u64 = 30_000;
pub const MAX_FILE_TIMEOUT_MS: u64 = 120_000;
pub const DEFAULT_STREAM_TIMEOUT_MS: u64 = 300_000;
pub const MAX_STREAM_TIMEOUT_MS: u64 = 1_800_000;
/// Sized to cover base64-encoded `MAX_WRITE_BYTES_LIMIT` payloads plus JSON envelope overhead.
pub const MAX_REQUEST_BODY_BYTES: usize = (MAX_WRITE_BYTES_LIMIT * 4 / 3) + 2 * 1024 * 1024;
/// Maximum JSON body size accepted by metadata/non-write file operations (`/list`, `/stat`, `/read`, `/move`, `/delete`).
pub const MAX_METADATA_REQUEST_BODY_BYTES: usize = 64 * 1024;
const MAX_LIST_GLOB_LEN: usize = 256;
const DEFAULT_PREVIEW_LINES: usize = 50;
const MAX_PREVIEW_LINES: usize = 500;

/// Optional async host resolver for SFTP connections (used by `tacive-tunnel` to
/// enforce tunnel allowlists and prevent DNS rebinding TOCTOU).
pub type SftpHostResolver = Arc<
    dyn Fn(String, u16) -> Pin<Box<dyn Future<Output = Result<SocketAddr, String>> + Send>>
        + Send
        + Sync,
>;

fn default_true() -> bool {
    true
}

fn default_sftp_port() -> u16 {
    22
}

fn default_max_list_entries() -> usize {
    DEFAULT_MAX_LIST_ENTRIES
}

fn default_max_read_bytes() -> usize {
    DEFAULT_MAX_READ_BYTES
}

fn default_max_write_bytes() -> usize {
    DEFAULT_MAX_WRITE_BYTES
}

fn default_max_stream_bytes() -> u64 {
    DEFAULT_MAX_STREAM_BYTES
}

fn default_timeout_ms() -> u64 {
    DEFAULT_FILE_TIMEOUT_MS
}

fn default_stream_timeout_ms() -> u64 {
    DEFAULT_STREAM_TIMEOUT_MS
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileProtocol {
    S3,
    Sftp,
}

impl FileProtocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::S3 => "s3",
            Self::Sftp => "sftp",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FilesSourceConfig {
    pub protocol: FileProtocol,
    // S3-compatible fields
    #[serde(default)]
    pub bucket: Option<String>,
    #[serde(default)]
    pub region: Option<String>,
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default)]
    pub path_style: bool,
    #[serde(default)]
    pub access_key_id: Option<String>,
    // SFTP fields
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default = "default_sftp_port")]
    pub port: u16,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub host_key_fingerprint: Option<String>,
    #[serde(default = "default_true")]
    pub verify_host_key: bool,
    #[serde(default)]
    pub max_connections: Option<usize>,
    // Common fields
    #[serde(default)]
    pub root_prefix: Option<String>,
    #[serde(default = "default_true")]
    pub read_only: bool,
    #[serde(default = "default_max_list_entries")]
    pub max_list_entries: usize,
    #[serde(default = "default_max_read_bytes")]
    pub max_read_bytes: usize,
    #[serde(default = "default_max_write_bytes")]
    pub max_write_bytes: usize,
    #[serde(default = "default_max_stream_bytes")]
    pub max_stream_bytes: u64,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default = "default_stream_timeout_ms")]
    pub stream_timeout_ms: u64,
}

impl FilesSourceConfig {
    /// Parse a `FilesSourceConfig` explicitly from a JSON object without generic serde
    /// deserialization, rejecting unknown-typed fields and bounding numeric conversions.
    pub fn from_json_value(
        value: &Value,
        default_protocol: Option<FileProtocol>,
    ) -> Result<Self, String> {
        let empty = serde_json::Map::new();
        let map = match value {
            Value::Object(obj) => obj,
            Value::Null => &empty,
            _ => return Err("files config must be a JSON object".to_owned()),
        };

        let opt_string = |key: &str| -> Result<Option<String>, String> {
            match map.get(key) {
                None | Some(Value::Null) => Ok(None),
                Some(Value::String(s)) => Ok(Some(s.clone())),
                Some(_) => Err(format!("field `{key}` must be a string")),
            }
        };
        let bool_or = |key: &str, default: bool| -> Result<bool, String> {
            match map.get(key) {
                None | Some(Value::Null) => Ok(default),
                Some(Value::Bool(b)) => Ok(*b),
                Some(_) => Err(format!("field `{key}` must be a boolean")),
            }
        };
        let u64_or = |key: &str, default: u64| -> Result<u64, String> {
            match map.get(key) {
                None | Some(Value::Null) => Ok(default),
                Some(Value::Number(n)) => n
                    .as_u64()
                    .ok_or_else(|| format!("field `{key}` must be a non-negative integer")),
                Some(_) => Err(format!("field `{key}` must be a non-negative integer")),
            }
        };
        let u16_or = |key: &str, default: u16| -> Result<u16, String> {
            let n = u64_or(key, u64::from(default))?;
            u16::try_from(n).map_err(|_| format!("field `{key}` must be between 0 and 65535"))
        };
        let usize_or = |key: &str, default: usize| -> Result<usize, String> {
            let n = u64_or(key, default as u64)?;
            usize::try_from(n).map_err(|_| format!("field `{key}` is out of range"))
        };
        let opt_usize = |key: &str| -> Result<Option<usize>, String> {
            match map.get(key) {
                None | Some(Value::Null) => Ok(None),
                Some(Value::Number(n)) => {
                    let raw = n
                        .as_u64()
                        .ok_or_else(|| format!("field `{key}` must be a non-negative integer"))?;
                    usize::try_from(raw)
                        .map(Some)
                        .map_err(|_| format!("field `{key}` is out of range"))
                }
                Some(_) => Err(format!("field `{key}` must be a non-negative integer")),
            }
        };

        let protocol = match map.get("protocol") {
            None | Some(Value::Null) => {
                default_protocol.ok_or_else(|| "missing required field `protocol`".to_owned())?
            }
            Some(Value::String(raw)) => match raw.as_str() {
                "s3" => FileProtocol::S3,
                "sftp" => FileProtocol::Sftp,
                other => {
                    return Err(format!(
                        "unsupported file protocol `{other}` (expected `s3` or `sftp`)"
                    ));
                }
            },
            Some(_) => return Err("field `protocol` must be a string (`s3` or `sftp`)".to_owned()),
        };

        Ok(Self {
            protocol,
            bucket: opt_string("bucket")?,
            region: opt_string("region")?,
            endpoint: opt_string("endpoint")?,
            path_style: bool_or("path_style", false)?,
            access_key_id: opt_string("access_key_id")?,
            host: opt_string("host")?,
            port: u16_or("port", default_sftp_port())?,
            username: opt_string("username")?,
            host_key_fingerprint: opt_string("host_key_fingerprint")?,
            verify_host_key: bool_or("verify_host_key", true)?,
            max_connections: opt_usize("max_connections")?,
            root_prefix: opt_string("root_prefix")?,
            read_only: bool_or("read_only", true)?,
            max_list_entries: usize_or("max_list_entries", DEFAULT_MAX_LIST_ENTRIES)?,
            max_read_bytes: usize_or("max_read_bytes", DEFAULT_MAX_READ_BYTES)?,
            max_write_bytes: usize_or("max_write_bytes", DEFAULT_MAX_WRITE_BYTES)?,
            max_stream_bytes: u64_or("max_stream_bytes", DEFAULT_MAX_STREAM_BYTES)?,
            timeout_ms: u64_or("timeout_ms", DEFAULT_FILE_TIMEOUT_MS)?,
            stream_timeout_ms: u64_or("stream_timeout_ms", DEFAULT_STREAM_TIMEOUT_MS)?,
        })
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.max_list_entries == 0 || self.max_list_entries > MAX_LIST_ENTRIES_LIMIT {
            return Err(format!(
                "max_list_entries must be between 1 and {MAX_LIST_ENTRIES_LIMIT}"
            ));
        }
        if self.max_read_bytes == 0 || self.max_read_bytes > MAX_READ_BYTES_LIMIT {
            return Err(format!(
                "max_read_bytes must be between 1 and {MAX_READ_BYTES_LIMIT}"
            ));
        }
        if self.max_write_bytes == 0 || self.max_write_bytes > MAX_WRITE_BYTES_LIMIT {
            return Err(format!(
                "max_write_bytes must be between 1 and {MAX_WRITE_BYTES_LIMIT}"
            ));
        }
        if self.max_stream_bytes == 0 || self.max_stream_bytes > MAX_STREAM_BYTES_LIMIT {
            return Err(format!(
                "max_stream_bytes must be between 1 and {MAX_STREAM_BYTES_LIMIT}"
            ));
        }
        if self.timeout_ms == 0 || self.timeout_ms > MAX_FILE_TIMEOUT_MS {
            return Err(format!(
                "timeout_ms must be between 1 and {MAX_FILE_TIMEOUT_MS}"
            ));
        }
        if self.stream_timeout_ms == 0 || self.stream_timeout_ms > MAX_STREAM_TIMEOUT_MS {
            return Err(format!(
                "stream_timeout_ms must be between 1 and {MAX_STREAM_TIMEOUT_MS}"
            ));
        }
        if let Some(root) = self.root_prefix.as_deref().map(str::trim)
            && !root.is_empty()
        {
            canonicalize_file_path(root, true).map_err(|e| e.message)?;
        }

        match self.protocol {
            FileProtocol::S3 => {
                let bucket = self
                    .bucket
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| "S3 file source requires a `bucket`".to_owned())?;
                validate_s3_bucket(bucket)?;
                if let Some(ep) = self
                    .endpoint
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let parsed =
                        url::Url::parse(ep).map_err(|e| format!("invalid S3 endpoint URL: {e}"))?;
                    if !matches!(parsed.scheme(), "http" | "https") {
                        return Err("S3 endpoint URL must use http or https".to_owned());
                    }
                    if parsed.host_str().is_none() {
                        return Err("S3 endpoint URL is missing a host".to_owned());
                    }
                    if !parsed.username().is_empty() || parsed.password().is_some() {
                        return Err(
                            "S3 endpoint URL must not include embedded credentials".to_owned()
                        );
                    }
                    if parsed.query().is_some() || parsed.fragment().is_some() {
                        return Err(
                            "S3 endpoint URL must not include query strings or fragments"
                                .to_owned(),
                        );
                    }
                }
                if self
                    .region
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .is_some_and(|r| {
                        !r.bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                    })
                {
                    return Err("S3 region contains invalid characters".to_owned());
                }
                let _ = self.s3_base_url()?;
            }
            FileProtocol::Sftp => {
                let host = self
                    .host
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| "SFTP file source requires a `host`".to_owned())?;
                if host.contains('/')
                    || host.contains("://")
                    || host.contains('@')
                    || host.contains('?')
                    || host.contains('#')
                    || host.chars().any(|c| c.is_whitespace() || c.is_control())
                {
                    return Err(
                        "SFTP host must be a hostname or IP without scheme, credentials, or path"
                            .to_owned(),
                    );
                }
                if self.port == 0 {
                    return Err("SFTP port must be between 1 and 65535".to_owned());
                }
                if let Some(fp) = self
                    .host_key_fingerprint
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    && !fp.starts_with("SHA256:")
                {
                    return Err(
                        "SFTP host_key_fingerprint must use OpenSSH SHA256:<base64> format"
                            .to_owned(),
                    );
                }
                if let Some(mc) = self.max_connections
                    && (mc == 0 || mc > 32)
                {
                    return Err("SFTP max_connections must be between 1 and 32".to_owned());
                }
            }
        }
        Ok(())
    }

    pub fn validate_with_policy(&self, block_private_upstreams: bool) -> Result<(), String> {
        self.validate()?;
        match self.protocol {
            FileProtocol::S3 => {
                let (base_url, _) = self.s3_base_url()?;
                crate::net_guard::validate_outbound_url(&base_url, false, block_private_upstreams)?;
            }
            FileProtocol::Sftp => {
                let host = self
                    .host
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| "SFTP file source requires a `host`".to_owned())?;
                crate::net_guard::validate_host_str(host, block_private_upstreams)?;
            }
        }
        Ok(())
    }

    /// Compute the canonical S3 base URL and whether path-style addressing is active.
    pub fn s3_base_url(&self) -> Result<(String, bool), String> {
        let bucket = self
            .bucket
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "S3 file source requires a `bucket`".to_owned())?;
        validate_s3_bucket(bucket)?;
        let region = self
            .region
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("us-east-1");
        let (base_url, path_style) = if let Some(ep) = self
            .endpoint
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let trimmed = ep.trim_end_matches('/');
            let parsed =
                url::Url::parse(trimmed).map_err(|e| format!("invalid S3 endpoint URL: {e}"))?;
            if !matches!(parsed.scheme(), "http" | "https") {
                return Err("S3 endpoint URL must use http or https".to_owned());
            }
            if !parsed.username().is_empty() || parsed.password().is_some() {
                return Err("S3 endpoint URL must not include embedded credentials".to_owned());
            }
            if parsed.query().is_some() || parsed.fragment().is_some() {
                return Err(
                    "S3 endpoint URL must not include query strings or fragments".to_owned(),
                );
            }
            if self.path_style {
                (format!("{trimmed}/{bucket}"), true)
            } else {
                let host = parsed
                    .host_str()
                    .ok_or_else(|| "S3 endpoint URL is missing a host".to_owned())?;
                let port_part = parsed.port().map(|p| format!(":{p}")).unwrap_or_default();
                let candidate = format!("{}://{bucket}.{host}{port_part}", parsed.scheme());
                let checked = url::Url::parse(&candidate)
                    .map_err(|e| format!("invalid virtual-hosted S3 URL: {e}"))?;
                let expected_host = format!("{bucket}.{host}");
                if checked.host_str() != Some(expected_host.as_str()) {
                    return Err("S3 bucket name produced an invalid endpoint host".to_owned());
                }
                (candidate, false)
            }
        } else if self.path_style {
            (format!("https://s3.{region}.amazonaws.com/{bucket}"), true)
        } else {
            (format!("https://{bucket}.s3.{region}.amazonaws.com"), false)
        };
        Ok((base_url, path_style))
    }

    pub fn normalized_root_prefix(&self) -> String {
        match self.root_prefix.as_deref().map(str::trim) {
            Some(r) if !r.is_empty() && r != "/" => {
                let trimmed = r.trim_matches('/');
                if trimmed.is_empty() {
                    String::new()
                } else {
                    trimmed.to_owned()
                }
            }
            _ => String::new(),
        }
    }

    pub fn timeout(&self) -> Duration {
        Duration::from_millis(self.timeout_ms.clamp(1, MAX_FILE_TIMEOUT_MS))
    }

    pub fn stream_timeout(&self) -> Duration {
        Duration::from_millis(self.stream_timeout_ms.clamp(1, MAX_STREAM_TIMEOUT_MS))
    }

    pub fn effective_sftp_max_connections(&self, source_max_concurrent: u32) -> usize {
        let cap = (source_max_concurrent as usize).clamp(1, 4);
        self.max_connections.unwrap_or(cap).clamp(1, 32)
    }
}

/// Canonicalize a virtual file path into `/a/b/c` (or `/` when `allow_root` is true).
/// Rejects null bytes, backslashes, ASCII control chars, `.`, `..`, and empty `//` segments.
pub fn canonicalize_file_path(raw: &str, allow_root: bool) -> Result<String, HandlerError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return if allow_root {
            Ok("/".to_owned())
        } else {
            Err(HandlerError::new(
                StatusCode::BAD_REQUEST,
                "invalid_path",
                "file path cannot be empty",
            ))
        };
    }
    if trimmed.contains(['\0', '\\']) || trimmed.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err(HandlerError::new(
            StatusCode::BAD_REQUEST,
            "invalid_path",
            "file path contains disallowed characters",
        ));
    }

    let without_leading = trimmed.strip_prefix('/').unwrap_or(trimmed);
    let without_trailing = without_leading.strip_suffix('/').unwrap_or(without_leading);
    if without_trailing.is_empty() {
        return if allow_root {
            Ok("/".to_owned())
        } else {
            Err(HandlerError::new(
                StatusCode::BAD_REQUEST,
                "invalid_path",
                "file path must point to a file, not the root directory",
            ))
        };
    }

    let mut segments = Vec::new();
    for seg in without_trailing.split('/') {
        if seg.is_empty() {
            return Err(HandlerError::new(
                StatusCode::BAD_REQUEST,
                "invalid_path",
                "file path cannot contain empty segments `//`",
            ));
        }
        if matches!(seg, "." | "..") {
            return Err(HandlerError::new(
                StatusCode::BAD_REQUEST,
                "invalid_path",
                "file path cannot contain `.` or `..` traversal segments",
            ));
        }
        segments.push(seg);
    }

    Ok(format!("/{}", segments.join("/")))
}

pub fn file_name_of(canonical_path: &str) -> &str {
    canonical_path
        .rsplit('/')
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or("")
}

pub fn file_ext_of(canonical_path: &str) -> Option<String> {
    let name = file_name_of(canonical_path);
    let (_, ext) = name.rsplit_once('.')?;
    if ext.is_empty() {
        None
    } else {
        Some(ext.to_ascii_lowercase())
    }
}

pub fn file_policy_attrs(canonical_path: &str) -> BTreeMap<String, Value> {
    let mut attrs = BTreeMap::new();
    attrs.insert(
        "file.path".to_owned(),
        Value::String(canonical_path.to_owned()),
    );
    attrs.insert(
        "file.name".to_owned(),
        Value::String(file_name_of(canonical_path).to_owned()),
    );
    if let Some(ext) = file_ext_of(canonical_path) {
        attrs.insert("file.ext".to_owned(), Value::String(ext));
    }
    attrs
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileEntry {
    pub path: String,
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub modified_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct ListFilesRequest {
    #[serde(default)]
    pub prefix: Option<String>,
    #[serde(default)]
    pub glob: Option<String>,
    #[serde(default)]
    pub modified_since: Option<String>,
    #[serde(default)]
    pub cursor: Option<String>,
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub recursive: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ListFilesResponse {
    pub prefix: String,
    pub entries: Vec<FileEntry>,
    pub truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct StatFileRequest {
    pub path: String,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FileEncoding {
    #[default]
    Utf8,
    Base64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FilePreviewMode {
    #[default]
    None,
    Lines,
    Csv,
    Json,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ReadFileRequest {
    pub path: String,
    #[serde(default)]
    pub offset: Option<u64>,
    #[serde(default)]
    pub max_bytes: Option<usize>,
    #[serde(default)]
    pub encoding: FileEncoding,
    #[serde(default)]
    pub preview: FilePreviewMode,
    #[serde(default)]
    pub max_lines: Option<usize>,
}

#[derive(Debug, Clone)]
pub struct BackendReadResult {
    pub data: Vec<u8>,
    pub total_size: Option<u64>,
    pub etag: Option<String>,
    pub content_type: Option<String>,
    pub modified_at: Option<String>,
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReadFileResponse {
    pub path: String,
    pub offset: u64,
    pub bytes_read: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_size: Option<u64>,
    pub truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_offset: Option<u64>,
    pub encoding: FileEncoding,
    pub content: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub modified_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preview: Option<Value>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct WriteFileRequest {
    pub path: String,
    pub content: String,
    #[serde(default)]
    pub encoding: FileEncoding,
    #[serde(default)]
    pub content_type: Option<String>,
    #[serde(default)]
    pub if_not_exists: bool,
    #[serde(default = "default_true")]
    pub create_parents: bool,
    #[serde(default)]
    pub atomic: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct WriteFileResponse {
    pub path: String,
    pub bytes_written: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct MoveFileRequest {
    pub from: String,
    pub to: String,
    #[serde(default)]
    pub overwrite: bool,
    #[serde(default = "default_true")]
    pub create_parents: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct MoveFileResponse {
    pub from: String,
    pub to: String,
    pub moved: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DeleteFileRequest {
    pub path: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DeleteFileResponse {
    pub path: String,
    pub deleted: bool,
}

#[derive(Debug, Clone, Default)]
pub struct WriteOptions<'a> {
    pub content_type: Option<&'a str>,
    pub if_not_exists: bool,
    pub create_parents: bool,
    pub atomic: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct MoveOptions {
    pub overwrite: bool,
    pub create_parents: bool,
}

impl Default for MoveOptions {
    fn default() -> Self {
        Self {
            overwrite: false,
            create_parents: true,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct StreamReadOptions {
    pub range: Option<String>,
    pub if_none_match: Option<String>,
}

pub struct BackendStreamReadResult {
    pub status: StatusCode,
    pub content_length: Option<u64>,
    pub content_range: Option<String>,
    pub content_type: Option<String>,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    pub stream: OutboundByteStream,
}

#[derive(Debug, Clone)]
pub struct BackendListParams {
    pub prefix: String,
    pub glob: Option<String>,
    pub modified_since: Option<i64>,
    pub cursor: Option<String>,
    pub limit: usize,
    pub recursive: bool,
}

#[derive(Debug, Clone)]
pub struct BackendListResult {
    pub entries: Vec<FileEntry>,
    pub truncated: bool,
    pub next_cursor: Option<String>,
}

#[async_trait]
pub trait FileBackend: Send + Sync + 'static {
    async fn list(
        &self,
        source_id: &str,
        vault: &Vault,
        params: BackendListParams,
    ) -> Result<BackendListResult, HandlerError>;

    async fn stat(
        &self,
        source_id: &str,
        vault: &Vault,
        path: &str,
    ) -> Result<FileEntry, HandlerError>;

    async fn read(
        &self,
        source_id: &str,
        vault: &Vault,
        path: &str,
        offset: u64,
        max_bytes: usize,
    ) -> Result<BackendReadResult, HandlerError>;

    async fn open_read_stream(
        &self,
        source_id: &str,
        vault: &Vault,
        path: &str,
        opts: StreamReadOptions,
    ) -> Result<BackendStreamReadResult, HandlerError>;

    async fn write(
        &self,
        source_id: &str,
        vault: &Vault,
        path: &str,
        data: Vec<u8>,
        opts: WriteOptions<'_>,
    ) -> Result<WriteFileResponse, HandlerError>;

    #[allow(clippy::too_many_arguments)]
    async fn write_stream(
        &self,
        source_id: &str,
        vault: &Vault,
        path: &str,
        body: OutboundByteStream,
        content_length: Option<u64>,
        max_bytes: u64,
        opts: WriteOptions<'_>,
    ) -> Result<WriteFileResponse, HandlerError>;

    async fn move_file(
        &self,
        source_id: &str,
        vault: &Vault,
        from: &str,
        to: &str,
        opts: MoveOptions,
    ) -> Result<MoveFileResponse, HandlerError>;

    async fn delete(
        &self,
        source_id: &str,
        vault: &Vault,
        path: &str,
    ) -> Result<DeleteFileResponse, HandlerError>;

    async fn preflight(&self, source_id: &str, vault: &Vault) -> Result<Value, HandlerError>;
}

/// Core protocol handler for file & object-storage sources.
pub struct FilesHandler {
    source_id: String,
    config: FilesSourceConfig,
    vault: Arc<Vault>,
    max_concurrent: u32,
    block_private_upstreams: bool,
    backend: Arc<dyn FileBackend>,
}

impl FilesHandler {
    pub fn new_with_policy(
        source_id: String,
        config: FilesSourceConfig,
        http_client: reqwest::Client,
        vault: Arc<Vault>,
        max_concurrent: u32,
        block_private_upstreams: bool,
    ) -> Result<Self, String> {
        config.validate_with_policy(block_private_upstreams)?;
        let backend: Arc<dyn FileBackend> = match config.protocol {
            FileProtocol::S3 => Arc::new(s3::S3Backend::new_with_policy(
                config.clone(),
                Arc::new(crate::tunnel::ReqwestOutboundTransport::new(http_client)),
                block_private_upstreams,
            )?),
            FileProtocol::Sftp => Arc::new(sftp::SftpBackend::new(
                config.clone(),
                max_concurrent,
                block_private_upstreams,
            )?),
        };
        Ok(Self {
            source_id,
            config,
            vault,
            max_concurrent,
            block_private_upstreams,
            backend,
        })
    }

    pub fn with_http_transport(
        mut self,
        transport: Arc<dyn OutboundHttpTransport>,
    ) -> Result<Self, String> {
        if self.config.protocol == FileProtocol::S3 {
            self.backend = Arc::new(s3::S3Backend::new_with_policy(
                self.config.clone(),
                transport,
                self.block_private_upstreams,
            )?);
        }
        Ok(self)
    }

    pub fn with_sftp_host_resolver(mut self, resolver: SftpHostResolver) -> Result<Self, String> {
        if self.config.protocol == FileProtocol::Sftp {
            self.backend = Arc::new(
                sftp::SftpBackend::new(
                    self.config.clone(),
                    self.max_concurrent,
                    self.block_private_upstreams,
                )?
                .with_host_resolver(resolver),
            );
        }
        Ok(self)
    }

    #[doc(hidden)]
    pub fn with_s3_multipart_thresholds(
        mut self,
        transport: Arc<dyn OutboundHttpTransport>,
        multipart_part_size: usize,
        multipart_copy_threshold: u64,
    ) -> Result<Self, String> {
        if self.config.protocol == FileProtocol::S3 {
            let backend = s3::S3Backend::new_with_policy(
                self.config.clone(),
                transport,
                self.block_private_upstreams,
            )?
            .with_multipart_part_size(multipart_part_size)
            .with_multipart_copy_threshold(multipart_copy_threshold);
            self.backend = Arc::new(backend);
        }
        Ok(self)
    }

    pub fn config(&self) -> &FilesSourceConfig {
        &self.config
    }

    fn ensure_writable(&self, ctx: &RequestCtx) -> Result<(), HandlerError> {
        if self.config.read_only || ctx.caller.read_only {
            return Err(HandlerError::new(
                StatusCode::FORBIDDEN,
                "read_only_source",
                "This file source is configured as read-only.",
            ));
        }
        Ok(())
    }

    async fn handle_object_stream(
        &self,
        ctx: RequestCtx,
        method: Method,
        target: String,
        req: http::Request<Body>,
    ) -> Result<Response<Body>, HandlerError> {
        let admit_opts = acquire_options_from_headers(req.headers());
        match method {
            Method::HEAD => {
                ctx.check_policy(&PolicyInput {
                    action: "file:stat".to_owned(),
                    resources: vec![target.clone()],
                    attrs: file_policy_attrs(&target),
                })?;
                ctx.log_attr("fileAction", "stat");
                ctx.log_attr("filePath", target.clone());

                let _slot = ctx.admit(admit_opts).await?;
                let entry = self
                    .backend
                    .stat(&self.source_id, &self.vault, &target)
                    .await?;
                ctx.log_attr("fileBytes", entry.size);

                let mut resp = Response::new(Body::empty());
                *resp.status_mut() = StatusCode::OK;
                let h = resp.headers_mut();
                h.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
                if let Ok(val) = HeaderValue::from_str(&entry.size.to_string()) {
                    h.insert(header::CONTENT_LENGTH, val);
                }
                if let Some(ref ct) = entry.content_type
                    && let Ok(val) = HeaderValue::from_str(ct)
                {
                    h.insert(header::CONTENT_TYPE, val);
                }
                if let Some(etag) = entry.etag
                    && let Ok(val) =
                        HeaderValue::from_str(&format!("\"{}\"", etag.trim_matches('"')))
                {
                    h.insert(header::ETAG, val);
                }
                if let Some(lm) = entry.modified_at
                    && let Ok(val) = HeaderValue::from_str(&lm)
                {
                    h.insert(header::LAST_MODIFIED, val);
                }
                apply_object_security_headers(h, entry.content_type.as_deref(), false);
                Ok(resp)
            }
            Method::GET => {
                ctx.check_policy(&PolicyInput {
                    action: "file:read".to_owned(),
                    resources: vec![target.clone()],
                    attrs: file_policy_attrs(&target),
                })?;
                ctx.log_attr("fileAction", "read");
                ctx.log_attr("filePath", target.clone());
                ctx.log_attr("fileStreaming", true);

                let range = header_str_value(req.headers(), header::RANGE);
                let if_none_match = header_str_value(req.headers(), header::IF_NONE_MATCH);
                let slot = ctx.admit(admit_opts).await?;
                let result = self
                    .backend
                    .open_read_stream(
                        &self.source_id,
                        &self.vault,
                        &target,
                        StreamReadOptions {
                            range,
                            if_none_match,
                        },
                    )
                    .await?;

                if let Some(len) = result.content_length {
                    ctx.log_attr("fileBytes", len);
                }
                let held = SlotHoldingStream {
                    inner: result.stream,
                    _slot: slot,
                };
                let mut resp = Response::new(Body::from_stream(held));
                *resp.status_mut() = result.status;
                let h = resp.headers_mut();
                h.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
                let effective_ct = if result.status != StatusCode::NOT_MODIFIED {
                    let ct = result
                        .content_type
                        .unwrap_or_else(|| "application/octet-stream".to_owned());
                    if let Ok(val) = HeaderValue::from_str(&ct) {
                        h.insert(header::CONTENT_TYPE, val);
                    }
                    if let Some(len) = result.content_length
                        && let Ok(val) = HeaderValue::from_str(&len.to_string())
                    {
                        h.insert(header::CONTENT_LENGTH, val);
                    }
                    Some(ct)
                } else {
                    None
                };
                if let Some(cr) = result.content_range
                    && let Ok(val) = HeaderValue::from_str(&cr)
                {
                    h.insert(header::CONTENT_RANGE, val);
                }
                if let Some(etag) = result.etag
                    && let Ok(val) =
                        HeaderValue::from_str(&format!("\"{}\"", etag.trim_matches('"')))
                {
                    h.insert(header::ETAG, val);
                }
                if let Some(lm) = result.last_modified
                    && let Ok(val) = HeaderValue::from_str(&lm)
                {
                    h.insert(header::LAST_MODIFIED, val);
                }
                apply_object_security_headers(
                    h,
                    effective_ct.as_deref(),
                    result.status != StatusCode::NOT_MODIFIED,
                );
                Ok(resp)
            }
            Method::PUT => {
                self.ensure_writable(&ctx)?;
                let content_type = header_str_value(req.headers(), header::CONTENT_TYPE);
                let content_length = header_str_value(req.headers(), header::CONTENT_LENGTH)
                    .and_then(|s| s.parse::<u64>().ok());
                if content_length.is_none() && ctx.policy_needs_attr_prefix("file.bytes") {
                    return Err(HandlerError::new(
                        StatusCode::LENGTH_REQUIRED,
                        "length_required",
                        "Content-Length header is required when file size policies are active",
                    ));
                }
                let if_not_exists = header_str_value(req.headers(), header::IF_NONE_MATCH)
                    .is_some_and(|v| v == "*");
                let atomic = req
                    .headers()
                    .get("x-tacive-atomic")
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|v| {
                        matches!(v.trim().to_ascii_lowercase().as_str(), "true" | "1")
                    });
                let create_parents = req
                    .headers()
                    .get("x-tacive-create-parents")
                    .and_then(|v| v.to_str().ok())
                    .is_none_or(|v| {
                        !matches!(v.trim().to_ascii_lowercase().as_str(), "false" | "0")
                    });

                if let Some(len) = content_length
                    && len > self.config.max_stream_bytes
                {
                    return Err(HandlerError::new(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "write_limit_exceeded",
                        format!(
                            "upload size ({len} bytes) exceeds max_stream_bytes ({})",
                            self.config.max_stream_bytes
                        ),
                    ));
                }

                let mut attrs = file_policy_attrs(&target);
                if let Some(len) = content_length {
                    attrs.insert("file.bytes".to_owned(), Value::from(len));
                }
                ctx.check_policy(&PolicyInput {
                    action: "file:write".to_owned(),
                    resources: vec![target.clone()],
                    attrs,
                })?;
                ctx.log_attr("fileAction", "write");
                ctx.log_attr("filePath", target.clone());
                ctx.log_attr("fileStreaming", true);

                let effective_max_bytes = content_length
                    .map_or(self.config.max_stream_bytes, |cl| {
                        cl.min(self.config.max_stream_bytes)
                    });
                let _slot = ctx.admit(admit_opts).await?;
                let body_stream: OutboundByteStream = Box::pin(
                    req.into_body()
                        .into_data_stream()
                        .map(|r| r.map_err(std::io::Error::other)),
                );
                let written = self
                    .backend
                    .write_stream(
                        &self.source_id,
                        &self.vault,
                        &target,
                        body_stream,
                        content_length,
                        effective_max_bytes,
                        WriteOptions {
                            content_type: content_type.as_deref(),
                            if_not_exists,
                            create_parents,
                            atomic,
                        },
                    )
                    .await?;
                ctx.log_attr("fileBytes", written.bytes_written as u64);
                Ok(axum::Json(written).into_response())
            }
            _ => Err(HandlerError::new(
                StatusCode::METHOD_NOT_ALLOWED,
                "method_not_allowed",
                "binary object routes support GET, HEAD, and PUT",
            )),
        }
    }
}

struct SlotHoldingStream {
    inner: OutboundByteStream,
    _slot: SlotGuard,
}

impl Stream for SlotHoldingStream {
    type Item = Result<Bytes, std::io::Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        Pin::new(&mut self.inner).poll_next(cx)
    }
}

fn validate_s3_bucket(bucket: &str) -> Result<(), String> {
    if bucket.is_empty() || bucket.len() > 63 {
        return Err("S3 bucket name must be between 1 and 63 characters".to_owned());
    }
    if bucket.starts_with('.')
        || bucket.ends_with('.')
        || bucket.starts_with('-')
        || bucket.ends_with('-')
        || bucket.contains("..")
    {
        return Err(
            "S3 bucket name contains invalid leading, trailing, or consecutive punctuation"
                .to_owned(),
        );
    }
    if !bucket
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err("S3 bucket name contains invalid characters".to_owned());
    }
    Ok(())
}

/// Apply MIME-sniffing and active-content XSS defense headers to object download/stat responses.
pub fn apply_object_security_headers(
    headers: &mut HeaderMap,
    content_type: Option<&str>,
    is_get: bool,
) {
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    if is_get {
        headers.insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("sandbox"),
        );
        let mime = content_type
            .and_then(|raw| raw.split(';').next())
            .map(|s| s.trim().to_ascii_lowercase());
        if matches!(
            mime.as_deref(),
            Some(
                "text/html"
                    | "application/xhtml+xml"
                    | "image/svg+xml"
                    | "text/javascript"
                    | "application/javascript"
                    | "application/x-javascript"
                    | "text/xml"
                    | "application/xml"
            )
        ) {
            headers.insert(
                header::CONTENT_DISPOSITION,
                HeaderValue::from_static("attachment"),
            );
        }
    }
}

fn header_str_value(headers: &HeaderMap, name: header::HeaderName) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

/// Extract and canonicalize a file path from an `/object/{*path}` route,
/// percent-decoding each path segment safely before rejecting traversal chars.
pub fn parse_object_route_path(uri_path: &str) -> Result<Option<String>, HandlerError> {
    let Some(rest) = uri_path.strip_prefix("/object/") else {
        if uri_path == "/object" {
            return Err(HandlerError::new(
                StatusCode::BAD_REQUEST,
                "invalid_path",
                "file path cannot be empty",
            ));
        }
        return Ok(None);
    };
    let decoded = percent_decode_path(rest)?;
    canonicalize_file_path(&decoded, false).map(Some)
}

fn percent_decode_path(raw: &str) -> Result<String, HandlerError> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(HandlerError::new(
                    StatusCode::BAD_REQUEST,
                    "invalid_path",
                    "invalid percent-encoding in file path",
                ));
            }
            let hi = hex_nibble(bytes[i + 1]).ok_or_else(|| {
                HandlerError::new(
                    StatusCode::BAD_REQUEST,
                    "invalid_path",
                    "invalid percent-encoding in file path",
                )
            })?;
            let lo = hex_nibble(bytes[i + 2]).ok_or_else(|| {
                HandlerError::new(
                    StatusCode::BAD_REQUEST,
                    "invalid_path",
                    "invalid percent-encoding in file path",
                )
            })?;
            let decoded_byte = (hi << 4) | lo;
            if decoded_byte == b'/' || decoded_byte == b'\\' || decoded_byte == 0 {
                return Err(HandlerError::new(
                    StatusCode::BAD_REQUEST,
                    "invalid_path",
                    "encoded slash, backslash, or null byte is not allowed in file paths",
                ));
            }
            out.push(decoded_byte);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| {
        HandlerError::new(
            StatusCode::BAD_REQUEST,
            "invalid_path",
            "file path must be valid UTF-8",
        )
    })
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Parse a single HTTP `Range: bytes=...` header against a known `total_size`,
/// returning inclusive `(start, end)` byte offsets.
pub fn parse_byte_range_header(raw: &str, total_size: u64) -> Result<(u64, u64), HandlerError> {
    let range_err = || {
        HandlerError::new(
            StatusCode::RANGE_NOT_SATISFIABLE,
            "range_not_satisfiable",
            "requested byte range is not satisfiable",
        )
    };
    let trimmed = raw.trim();
    let spec = trimmed.strip_prefix("bytes=").ok_or_else(range_err)?.trim();
    if spec.contains(',') || spec.is_empty() || total_size == 0 {
        return Err(range_err());
    }
    let (start_s, end_s) = spec.split_once('-').ok_or_else(range_err)?;
    let start_s = start_s.trim();
    let end_s = end_s.trim();
    if start_s.is_empty() {
        let suffix = end_s.parse::<u64>().map_err(|_| range_err())?;
        if suffix == 0 {
            return Err(range_err());
        }
        let start = total_size.saturating_sub(suffix);
        return Ok((start, total_size - 1));
    }
    let start = start_s.parse::<u64>().map_err(|_| range_err())?;
    if start >= total_size {
        return Err(range_err());
    }
    let end = if end_s.is_empty() {
        total_size - 1
    } else {
        let parsed_end = end_s.parse::<u64>().map_err(|_| range_err())?;
        if parsed_end < start {
            return Err(range_err());
        }
        parsed_end.min(total_size - 1)
    };
    Ok((start, end))
}

#[async_trait]
impl Handler for FilesHandler {
    fn manifest(&self) -> HandlerManifest {
        HandlerManifest {
            kind: "files",
            request_kind: "files",
            enforces_method_scopes: false,
            capabilities: vec![SourceCapability::FilesRead],
            config_schema: json!({
                "type": "object",
                "required": ["protocol"],
                "properties": {
                    "protocol": { "type": "string", "enum": ["s3", "sftp"] },
                    "bucket": { "type": "string" },
                    "region": { "type": "string" },
                    "endpoint": { "type": "string" },
                    "path_style": { "type": "boolean" },
                    "host": { "type": "string" },
                    "port": { "type": "integer", "minimum": 1, "maximum": 65535 },
                    "username": { "type": "string" },
                    "host_key_fingerprint": { "type": "string" },
                    "verify_host_key": { "type": "boolean" },
                    "root_prefix": { "type": "string" },
                    "read_only": { "type": "boolean" },
                    "sql_query_enabled": { "type": "boolean" },
                    "managed_dataset": { "type": "boolean" },
                    "web_upload_enabled": { "type": "boolean" },
                    "max_list_entries": { "type": "integer", "minimum": 1, "maximum": MAX_LIST_ENTRIES_LIMIT },
                    "max_read_bytes": { "type": "integer", "minimum": 1, "maximum": MAX_READ_BYTES_LIMIT },
                    "max_write_bytes": { "type": "integer", "minimum": 1, "maximum": MAX_WRITE_BYTES_LIMIT },
                    "max_stream_bytes": { "type": "integer", "minimum": 1, "maximum": MAX_STREAM_BYTES_LIMIT },
                    "timeout_ms": { "type": "integer", "minimum": 1, "maximum": MAX_FILE_TIMEOUT_MS },
                    "stream_timeout_ms": { "type": "integer", "minimum": 1, "maximum": MAX_STREAM_TIMEOUT_MS }
                }
            }),
        }
    }

    fn capabilities_for_config(&self, config: &Value) -> Vec<SourceCapability> {
        capabilities_for_files_config(config)
    }

    async fn handle(
        &self,
        ctx: RequestCtx,
        req: http::Request<Body>,
    ) -> Result<Response<Body>, HandlerError> {
        let method = req.method().clone();
        let path = req.uri().path().to_owned();
        if let Some(target) = parse_object_route_path(&path)? {
            return self.handle_object_stream(ctx, method, target, req).await;
        }
        if method != Method::POST {
            return Err(HandlerError::new(
                StatusCode::METHOD_NOT_ALLOWED,
                "method_not_allowed",
                "file source JSON operations require POST requests; use GET/HEAD/PUT /object/{path} for binary streaming",
            ));
        }

        let admit_opts = acquire_options_from_headers(req.headers());
        if matches!(path.as_str(), "/write" | "/move" | "/delete") {
            self.ensure_writable(&ctx)?;
        }
        let body_limit = if path == "/write" {
            ((self.config.max_write_bytes.saturating_mul(4) / 3).saturating_add(64 * 1024))
                .min(MAX_REQUEST_BODY_BYTES)
        } else {
            MAX_METADATA_REQUEST_BODY_BYTES
        };
        let body_bytes = to_bytes(req.into_body(), body_limit).await.map_err(|_| {
            HandlerError::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                "payload_too_large",
                "request body exceeds maximum allowed size",
            )
        })?;

        match path.as_str() {
            "/list" => {
                let input: ListFilesRequest = parse_json_body(&body_bytes)?;
                drop(body_bytes);
                let glob = input
                    .glob
                    .map(|g| g.trim().to_owned())
                    .filter(|g| !g.is_empty());
                if let Some(ref g) = glob
                    && g.len() > MAX_LIST_GLOB_LEN
                {
                    return Err(HandlerError::new(
                        StatusCode::BAD_REQUEST,
                        "invalid_request",
                        format!("glob pattern must not exceed {MAX_LIST_GLOB_LEN} bytes"),
                    ));
                }
                let prefix = canonicalize_file_path(input.prefix.as_deref().unwrap_or("/"), true)?;
                let modified_since = match input
                    .modified_since
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    Some(raw) => Some(parse_rfc3339_epoch_secs(raw)?),
                    None => None,
                };
                let limit = input
                    .limit
                    .unwrap_or(self.config.max_list_entries)
                    .clamp(1, self.config.max_list_entries);

                let attrs = file_policy_attrs(&prefix);
                ctx.check_policy(&PolicyInput {
                    action: "file:list".to_owned(),
                    resources: vec![prefix.clone()],
                    attrs,
                })?;
                ctx.log_attr("fileAction", "list");
                ctx.log_attr("filePath", prefix.clone());

                let _slot = ctx.admit(admit_opts).await?;
                let result = self
                    .backend
                    .list(
                        &self.source_id,
                        &self.vault,
                        BackendListParams {
                            prefix: prefix.clone(),
                            glob,
                            modified_since,
                            cursor: input.cursor.filter(|c| !c.trim().is_empty()),
                            limit,
                            recursive: input.recursive,
                        },
                    )
                    .await?;

                let entries: Vec<FileEntry> = result
                    .entries
                    .into_iter()
                    .filter(|entry| {
                        ctx.evaluate_policy(
                            &PolicyInput {
                                action: "file:list".to_owned(),
                                resources: vec![entry.path.clone()],
                                attrs: file_policy_attrs(&entry.path),
                            },
                            None,
                        )
                        .allowed
                    })
                    .collect();

                ctx.log_attr("fileEntries", entries.len() as u64);
                ctx.log_attr("fileTruncated", result.truncated);
                Ok(axum::Json(ListFilesResponse {
                    prefix,
                    entries,
                    truncated: result.truncated,
                    next_cursor: result.next_cursor,
                })
                .into_response())
            }
            "/stat" => {
                let input: StatFileRequest = parse_json_body(&body_bytes)?;
                let target = canonicalize_file_path(&input.path, false)?;
                ctx.check_policy(&PolicyInput {
                    action: "file:stat".to_owned(),
                    resources: vec![target.clone()],
                    attrs: file_policy_attrs(&target),
                })?;
                ctx.log_attr("fileAction", "stat");
                ctx.log_attr("filePath", target.clone());

                let _slot = ctx.admit(admit_opts).await?;
                let entry = self
                    .backend
                    .stat(&self.source_id, &self.vault, &target)
                    .await?;
                ctx.log_attr("fileBytes", entry.size);
                Ok(axum::Json(entry).into_response())
            }
            "/read" => {
                let input: ReadFileRequest = parse_json_body(&body_bytes)?;
                let target = canonicalize_file_path(&input.path, false)?;
                let offset = input.offset.unwrap_or(0);
                let max_bytes = input
                    .max_bytes
                    .unwrap_or(self.config.max_read_bytes)
                    .clamp(1, self.config.max_read_bytes);

                let mut attrs = file_policy_attrs(&target);
                attrs.insert("file.max_bytes".to_owned(), Value::from(max_bytes as u64));
                ctx.check_policy(&PolicyInput {
                    action: "file:read".to_owned(),
                    resources: vec![target.clone()],
                    attrs,
                })?;
                ctx.log_attr("fileAction", "read");
                ctx.log_attr("filePath", target.clone());

                let _slot = ctx.admit(admit_opts).await?;
                let read = self
                    .backend
                    .read(&self.source_id, &self.vault, &target, offset, max_bytes)
                    .await?;

                let bytes_read = read.data.len();
                let next_offset = if read.truncated {
                    Some(offset.saturating_add(bytes_read as u64))
                } else {
                    None
                };
                let preview = build_preview(&read.data, input.preview, input.max_lines);
                let content = match input.encoding {
                    FileEncoding::Utf8 => String::from_utf8_lossy(&read.data).into_owned(),
                    FileEncoding::Base64 => BASE64_STD.encode(&read.data),
                };

                ctx.log_attr("fileBytes", bytes_read as u64);
                ctx.log_attr("fileTruncated", read.truncated);
                Ok(axum::Json(ReadFileResponse {
                    path: target,
                    offset,
                    bytes_read,
                    total_size: read.total_size,
                    truncated: read.truncated,
                    next_offset,
                    encoding: input.encoding,
                    content,
                    etag: read.etag,
                    content_type: read.content_type,
                    modified_at: read.modified_at,
                    preview,
                })
                .into_response())
            }
            "/write" => {
                let input: WriteFileRequest = parse_json_body(&body_bytes)?;
                drop(body_bytes);
                let target = canonicalize_file_path(&input.path, false)?;
                let content_str = input.content;
                let payload = match input.encoding {
                    FileEncoding::Utf8 => content_str.into_bytes(),
                    FileEncoding::Base64 => {
                        let decoded = BASE64_STD.decode(content_str.trim()).map_err(|_| {
                            HandlerError::new(
                                StatusCode::BAD_REQUEST,
                                "invalid_content",
                                "content is not valid base64",
                            )
                        })?;
                        drop(content_str);
                        decoded
                    }
                };
                if payload.len() > self.config.max_write_bytes {
                    return Err(HandlerError::new(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "write_limit_exceeded",
                        format!(
                            "file payload ({} bytes) exceeds max_write_bytes ({})",
                            payload.len(),
                            self.config.max_write_bytes
                        ),
                    ));
                }

                let mut attrs = file_policy_attrs(&target);
                attrs.insert("file.bytes".to_owned(), Value::from(payload.len() as u64));
                ctx.check_policy(&PolicyInput {
                    action: "file:write".to_owned(),
                    resources: vec![target.clone()],
                    attrs,
                })?;
                ctx.log_attr("fileAction", "write");
                ctx.log_attr("filePath", target.clone());

                let _slot = ctx.admit(admit_opts).await?;
                let written = self
                    .backend
                    .write(
                        &self.source_id,
                        &self.vault,
                        &target,
                        payload,
                        WriteOptions {
                            content_type: input.content_type.as_deref(),
                            if_not_exists: input.if_not_exists,
                            create_parents: input.create_parents,
                            atomic: input.atomic,
                        },
                    )
                    .await?;
                ctx.log_attr("fileBytes", written.bytes_written as u64);
                Ok(axum::Json(written).into_response())
            }
            "/move" => {
                self.ensure_writable(&ctx)?;
                let input: MoveFileRequest = parse_json_body(&body_bytes)?;
                let from = canonicalize_file_path(&input.from, false)?;
                let to = canonicalize_file_path(&input.to, false)?;
                if from == to {
                    return Err(HandlerError::new(
                        StatusCode::BAD_REQUEST,
                        "invalid_path",
                        "source and destination paths must differ",
                    ));
                }

                let mut attrs = file_policy_attrs(&from);
                attrs.insert("file.destination".to_owned(), Value::String(to.clone()));
                ctx.check_policy(&PolicyInput {
                    action: "file:move".to_owned(),
                    resources: vec![from.clone(), to.clone()],
                    attrs,
                })?;
                ctx.log_attr("fileAction", "move");
                ctx.log_attr("filePath", from.clone());
                ctx.log_attr("fileDestination", to.clone());

                let _slot = ctx.admit(admit_opts).await?;
                let moved = self
                    .backend
                    .move_file(
                        &self.source_id,
                        &self.vault,
                        &from,
                        &to,
                        MoveOptions {
                            overwrite: input.overwrite,
                            create_parents: input.create_parents,
                        },
                    )
                    .await?;
                Ok(axum::Json(moved).into_response())
            }
            "/delete" => {
                self.ensure_writable(&ctx)?;
                let input: DeleteFileRequest = parse_json_body(&body_bytes)?;
                let target = canonicalize_file_path(&input.path, false)?;
                ctx.check_policy(&PolicyInput {
                    action: "file:delete".to_owned(),
                    resources: vec![target.clone()],
                    attrs: file_policy_attrs(&target),
                })?;
                ctx.log_attr("fileAction", "delete");
                ctx.log_attr("filePath", target.clone());

                let _slot = ctx.admit(admit_opts).await?;
                let deleted = self
                    .backend
                    .delete(&self.source_id, &self.vault, &target)
                    .await?;
                Ok(axum::Json(deleted).into_response())
            }
            _ => Err(HandlerError::new(
                StatusCode::NOT_FOUND,
                "unknown_operation",
                "supported file operations are POST /list, /stat, /read, /write, /move, /delete and GET/HEAD/PUT /object/{path}",
            )),
        }
    }

    async fn control_action(
        &self,
        _ctx: ControlCtx,
        action: &str,
        _payload: Value,
    ) -> Result<Value, HandlerError> {
        match action {
            "preflight" => self.backend.preflight(&self.source_id, &self.vault).await,
            _ => Err(HandlerError::unsupported(format!(
                "unsupported file control action `{action}`"
            ))),
        }
    }
}

fn parse_json_body<T: for<'de> Deserialize<'de>>(bytes: &[u8]) -> Result<T, HandlerError> {
    let slice = if bytes.is_empty() { b"{}" } else { bytes };
    serde_json::from_slice(slice).map_err(|e| {
        HandlerError::new(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            format!("invalid JSON request body: {e}"),
        )
    })
}

/// Match a filename against a simple glob pattern where `*` matches any sequence
/// of characters (including `.`) and `?` matches any single byte.
pub(crate) fn filename_glob_matches(pattern: &str, name: &str) -> bool {
    let p = pattern.as_bytes();
    let t = name.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti: usize = 0;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

/// Parse an RFC 3339 timestamp (`YYYY-MM-DDTHH:MM:SSZ` or with offset/fractional seconds)
/// into Unix epoch seconds without pulling in an extra date crate.
pub(crate) fn parse_rfc3339_epoch_secs(raw: &str) -> Result<i64, HandlerError> {
    let s = raw.trim();
    if !s.is_ascii() || s.len() < 19 {
        return Err(HandlerError::new(
            StatusCode::BAD_REQUEST,
            "invalid_timestamp",
            "modified_since must be an RFC 3339 timestamp (e.g. 2026-01-15T00:00:00Z)",
        ));
    }
    let bytes = s.as_bytes();
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || !matches!(bytes[10], b'T' | b't' | b' ')
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return Err(HandlerError::new(
            StatusCode::BAD_REQUEST,
            "invalid_timestamp",
            "modified_since must be an RFC 3339 timestamp",
        ));
    }
    let parse_num = |range: std::ops::Range<usize>| -> Result<i64, HandlerError> {
        s.get(range)
            .and_then(|p| p.parse::<i64>().ok())
            .ok_or_else(|| {
                HandlerError::new(
                    StatusCode::BAD_REQUEST,
                    "invalid_timestamp",
                    "invalid numeric field in modified_since",
                )
            })
    };
    let year = parse_num(0..4)?;
    let month = parse_num(5..7)?;
    let day = parse_num(8..10)?;
    let hour = parse_num(11..13)?;
    let min = parse_num(14..16)?;
    let sec = parse_num(17..19)?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&min)
        || !(0..=60).contains(&sec)
    {
        return Err(HandlerError::new(
            StatusCode::BAD_REQUEST,
            "invalid_timestamp",
            "modified_since contains out-of-range date/time components",
        ));
    }

    let mut rest = &s[19..];
    if let Some(after_dot) = rest.strip_prefix('.') {
        let digits = after_dot.bytes().take_while(|b| b.is_ascii_digit()).count();
        rest = &after_dot[digits..];
    }
    let offset_secs = if rest.is_empty() || rest.eq_ignore_ascii_case("z") {
        0i64
    } else if (rest.starts_with('+') || rest.starts_with('-'))
        && rest.len() == 6
        && rest.as_bytes()[3] == b':'
    {
        let sign = if rest.starts_with('-') { -1i64 } else { 1i64 };
        let oh = rest[1..3].parse::<i64>().map_err(|_| {
            HandlerError::new(
                StatusCode::BAD_REQUEST,
                "invalid_timestamp",
                "invalid timezone offset in modified_since",
            )
        })?;
        let om = rest[4..6].parse::<i64>().map_err(|_| {
            HandlerError::new(
                StatusCode::BAD_REQUEST,
                "invalid_timestamp",
                "invalid timezone offset in modified_since",
            )
        })?;
        if !(0..=23).contains(&oh) || !(0..=59).contains(&om) {
            return Err(HandlerError::new(
                StatusCode::BAD_REQUEST,
                "invalid_timestamp",
                "invalid timezone offset in modified_since",
            ));
        }
        sign * (oh * 3600 + om * 60)
    } else {
        return Err(HandlerError::new(
            StatusCode::BAD_REQUEST,
            "invalid_timestamp",
            "invalid timezone suffix in modified_since",
        ));
    };

    let days = days_from_civil(year, month as u32, day as u32);
    Ok(days * 86_400 + hour * 3_600 + min * 60 + sec - offset_secs)
}

pub(crate) fn format_epoch_secs_rfc3339(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = month as u64;
    let d = day as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe as i64 - 719_468
}

fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    (year, m as u32, d as u32)
}

fn build_preview(data: &[u8], mode: FilePreviewMode, max_lines: Option<usize>) -> Option<Value> {
    if mode == FilePreviewMode::None {
        return None;
    }
    let limit = max_lines
        .unwrap_or(DEFAULT_PREVIEW_LINES)
        .clamp(1, MAX_PREVIEW_LINES);
    let text = String::from_utf8_lossy(data);
    match mode {
        FilePreviewMode::None => None,
        FilePreviewMode::Lines => {
            let lines: Vec<&str> = text.lines().take(limit).collect();
            Some(json!({
                "kind": "lines",
                "count": lines.len(),
                "lines": lines,
            }))
        }
        FilePreviewMode::Csv => {
            let rows = parse_csv_rows(&text, limit.saturating_add(1));
            if rows.is_empty() {
                return Some(json!({
                    "kind": "csv",
                    "headers": [],
                    "rows": [],
                    "count": 0,
                }));
            }
            let headers = rows[0].clone();
            let body_rows: Vec<Value> = rows[1..]
                .iter()
                .map(|row| {
                    let mut map = serde_json::Map::new();
                    for (idx, h) in headers.iter().enumerate() {
                        let val = row.get(idx).cloned().unwrap_or_default();
                        map.insert(h.clone(), Value::String(val));
                    }
                    Value::Object(map)
                })
                .collect();
            Some(json!({
                "kind": "csv",
                "headers": headers,
                "count": body_rows.len(),
                "rows": body_rows,
            }))
        }
        FilePreviewMode::Json => {
            let trimmed = text.trim();
            if trimmed.is_empty() {
                return Some(json!({ "kind": "json", "value": Value::Null }));
            }
            if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
                let preview_val = match val {
                    Value::Array(arr) => {
                        let len = arr.len();
                        let sample: Vec<Value> = arr.into_iter().take(limit).collect();
                        json!({
                            "kind": "json",
                            "isArray": true,
                            "totalInSample": len,
                            "items": sample,
                        })
                    }
                    other => json!({
                        "kind": "json",
                        "isArray": false,
                        "value": other,
                    }),
                };
                return Some(preview_val);
            }
            // Fallback to JSON Lines (NDJSON)
            let mut items = Vec::new();
            for line in trimmed.lines().take(limit) {
                let l = line.trim();
                if l.is_empty() {
                    continue;
                }
                match serde_json::from_str::<Value>(l) {
                    Ok(v) => items.push(v),
                    Err(_) => return None,
                }
            }
            Some(json!({
                "kind": "jsonl",
                "count": items.len(),
                "items": items,
            }))
        }
    }
}

/// Minimal RFC-4180 CSV parser supporting quoted fields, escaped quotes (`""`),
/// and CRLF/LF newlines up to `max_rows`.
fn parse_csv_rows(input: &str, max_rows: usize) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    let mut row = Vec::new();
    let mut field = String::new();
    let mut chars = input.chars().peekable();
    let mut in_quotes = false;

    while let Some(ch) = chars.next() {
        if in_quotes {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    field.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                field.push(ch);
            }
            continue;
        }
        match ch {
            '"' if field.is_empty() => in_quotes = true,
            ',' => {
                row.push(std::mem::take(&mut field));
            }
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                row.push(std::mem::take(&mut field));
                if !(row.len() == 1 && row[0].is_empty()) {
                    rows.push(std::mem::take(&mut row));
                    if rows.len() >= max_rows {
                        return rows;
                    }
                } else {
                    row.clear();
                }
            }
            '\n' => {
                row.push(std::mem::take(&mut field));
                if !(row.len() == 1 && row[0].is_empty()) {
                    rows.push(std::mem::take(&mut row));
                    if rows.len() >= max_rows {
                        return rows;
                    }
                } else {
                    row.clear();
                }
            }
            _ => field.push(ch),
        }
    }

    if !field.is_empty() || !row.is_empty() {
        row.push(field);
        rows.push(row);
    }
    rows
}

/// Computes dynamic capabilities for a `files` handler configuration JSON object.
pub fn capabilities_for_files_config(config: &Value) -> Vec<SourceCapability> {
    let mut caps = vec![SourceCapability::FilesRead];
    let read_only = config
        .get("read_only")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    if !read_only {
        caps.push(SourceCapability::FilesWrite);
    }
    let managed_dataset = config
        .get("managed_dataset")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let sql_query_enabled = config
        .get("sql_query_enabled")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let web_upload_enabled = config
        .get("web_upload_enabled")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if managed_dataset || sql_query_enabled {
        caps.push(SourceCapability::SqlQuery);
        caps.push(SourceCapability::CsvExport);
    }
    if managed_dataset || web_upload_enabled {
        caps.push(SourceCapability::DatasetUpload);
    }
    caps
}

#[cfg(test)]
mod capability_tests {
    use super::*;

    #[test]
    fn files_capabilities_reflect_read_only_sql_and_managed_flags() {
        assert_eq!(
            capabilities_for_files_config(&json!({ "protocol": "s3" })),
            vec![SourceCapability::FilesRead]
        );
        assert_eq!(
            capabilities_for_files_config(&json!({ "protocol": "s3", "read_only": false })),
            vec![SourceCapability::FilesRead, SourceCapability::FilesWrite]
        );
        assert_eq!(
            capabilities_for_files_config(&json!({ "protocol": "s3", "sql_query_enabled": true })),
            vec![
                SourceCapability::FilesRead,
                SourceCapability::SqlQuery,
                SourceCapability::CsvExport,
            ]
        );
        assert_eq!(
            capabilities_for_files_config(&json!({ "protocol": "s3", "managed_dataset": true })),
            vec![
                SourceCapability::FilesRead,
                SourceCapability::SqlQuery,
                SourceCapability::CsvExport,
                SourceCapability::DatasetUpload,
            ]
        );
    }
}
