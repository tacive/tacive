//! Official S3-compatible and SFTP file connectors backed by [`crate::handlers::FilesHandler`].

use tacive_sdk::{
    Connector, ConnectorIcon, ConnectorManifest, FormField, ResolvedSource, ValidationError,
};

use crate::handlers::files::{FileProtocol, FilesSourceConfig};

const S3_ICON_PATH: &str = "M12 2 3 6.5v11L12 22l9-4.5v-11L12 2Zm0 2.24L18.4 7.4 12 10.6 5.6 7.4 12 4.24ZM5 9.34l6 3v7.07l-6-3V9.34Zm14 0v7.07l-6 3v-7.07l6-3Z";
const SFTP_ICON_PATH: &str = "M4 5a2 2 0 0 1 2-2h5l2 2h5a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V5Zm6 5.5v3a1.5 1.5 0 0 0 3 0v-3a1.5 1.5 0 0 0-3 0Zm1.5-2.5a3 3 0 0 0-3 3v.5H8a1 1 0 0 0-1 1v3a1 1 0 0 0 1 1h7a1 1 0 0 0 1-1v-3a1 1 0 0 0-1-1h-.5V11a3 3 0 0 0-3-3Z";

/// Built-in S3-compatible object storage connector (AWS S3, Cloudflare R2, MinIO, Wasabi, GCS HMAC).
pub struct S3FilesConnector;

impl Connector for S3FilesConnector {
    fn manifest(&self) -> ConnectorManifest {
        ConnectorManifest {
            slug: "s3".to_owned(),
            name: "S3-Compatible Storage".to_owned(),
            brand: Some("S3".to_owned()),
            icon: Some(ConnectorIcon::simple(S3_ICON_PATH)),
            handler: "files".to_owned(),
            summary: "Governed object storage access (AWS S3, Cloudflare R2, GCS HMAC, MinIO, Wasabi) with path-prefix policies, bounded reads, and audit trails."
                .to_owned(),
            docs: None,
            needs_login_uri: false,
            managed_app_fields: Vec::new(),
            fields: vec![
                FormField {
                    name: "bucket".to_owned(),
                    label: "Bucket".to_owned(),
                    kind: "text".to_owned(),
                    required: true,
                    default: None,
                    placeholder: Some("my-data-bucket".to_owned()),
                    hint: Some("Exact bucket name to govern".to_owned()),
                    options: Vec::new(),
                },
                FormField {
                    name: "region".to_owned(),
                    label: "Region".to_owned(),
                    kind: "text".to_owned(),
                    required: false,
                    default: Some("us-east-1".to_owned()),
                    placeholder: Some("us-east-1".to_owned()),
                    hint: Some("AWS region (or `auto` for Cloudflare R2 / GCS)".to_owned()),
                    options: Vec::new(),
                },
                FormField {
                    name: "endpoint".to_owned(),
                    label: "Custom Endpoint URL".to_owned(),
                    kind: "text".to_owned(),
                    required: false,
                    default: None,
                    placeholder: Some("https://<account>.r2.cloudflarestorage.com".to_owned()),
                    hint: Some("Optional S3-compatible endpoint URL; leave blank for AWS S3".to_owned()),
                    options: Vec::new(),
                },
                FormField {
                    name: "path_style".to_owned(),
                    label: "Path-Style Addressing".to_owned(),
                    kind: "boolean".to_owned(),
                    required: false,
                    default: Some("false".to_owned()),
                    placeholder: None,
                    hint: Some("Enable for MinIO and providers that expect /bucket/key URLs".to_owned()),
                    options: Vec::new(),
                },
                FormField {
                    name: "root_prefix".to_owned(),
                    label: "Root Prefix".to_owned(),
                    kind: "text".to_owned(),
                    required: false,
                    default: None,
                    placeholder: Some("/outbound".to_owned()),
                    hint: Some("Optional hard prefix confining all operations inside the bucket".to_owned()),
                    options: Vec::new(),
                },
                FormField {
                    name: "access_key_id".to_owned(),
                    label: "Access Key ID".to_owned(),
                    kind: "text".to_owned(),
                    required: true,
                    default: None,
                    placeholder: Some("AKIA...".to_owned()),
                    hint: Some("Access key ID for signing requests".to_owned()),
                    options: Vec::new(),
                },
                FormField {
                    name: "secret_access_key".to_owned(),
                    label: "Secret Access Key".to_owned(),
                    kind: "password".to_owned(),
                    required: false,
                    default: None,
                    placeholder: Some("Enter secret access key".to_owned()),
                    hint: Some("Encrypted and stored securely; never exposed to callers.".to_owned()),
                    options: Vec::new(),
                },
                FormField {
                    name: "session_token".to_owned(),
                    label: "Session Token".to_owned(),
                    kind: "password".to_owned(),
                    required: false,
                    default: None,
                    placeholder: Some("Optional temporary STS token".to_owned()),
                    hint: Some("Optional temporary session token".to_owned()),
                    options: Vec::new(),
                },
                FormField {
                    name: "read_only".to_owned(),
                    label: "Read-Only Mode".to_owned(),
                    kind: "boolean".to_owned(),
                    required: false,
                    default: Some("true".to_owned()),
                    placeholder: None,
                    hint: Some("Block write, move, and delete operations regardless of policy".to_owned()),
                    options: Vec::new(),
                },
                FormField {
                    name: "max_read_bytes".to_owned(),
                    label: "Max Read Bytes".to_owned(),
                    kind: "number".to_owned(),
                    required: false,
                    default: Some("2097152".to_owned()),
                    placeholder: Some("2097152".to_owned()),
                    hint: Some("Maximum bytes returned per read call (default 2 MiB)".to_owned()),
                    options: Vec::new(),
                },
                FormField {
                    name: "max_write_bytes".to_owned(),
                    label: "Max Write Bytes".to_owned(),
                    kind: "number".to_owned(),
                    required: false,
                    default: Some("5242880".to_owned()),
                    placeholder: Some("5242880".to_owned()),
                    hint: Some("Maximum bytes per JSON write call (default 5 MiB)".to_owned()),
                    options: Vec::new(),
                },
                FormField {
                    name: "max_stream_bytes".to_owned(),
                    label: "Max Stream Bytes".to_owned(),
                    kind: "number".to_owned(),
                    required: false,
                    default: Some("536870912".to_owned()),
                    placeholder: Some("536870912".to_owned()),
                    hint: Some("Maximum bytes per streaming upload (default 512 MiB)".to_owned()),
                    options: Vec::new(),
                },
                FormField {
                    name: "max_list_entries".to_owned(),
                    label: "Max List Entries".to_owned(),
                    kind: "number".to_owned(),
                    required: false,
                    default: Some("500".to_owned()),
                    placeholder: Some("500".to_owned()),
                    hint: Some("Maximum entries returned per list page (default 500)".to_owned()),
                    options: Vec::new(),
                },
                FormField {
                    name: "timeout_ms".to_owned(),
                    label: "Request Timeout (ms)".to_owned(),
                    kind: "number".to_owned(),
                    required: false,
                    default: Some("30000".to_owned()),
                    placeholder: Some("30000".to_owned()),
                    hint: Some("Timeout for metadata and JSON operations (default 30s)".to_owned()),
                    options: Vec::new(),
                },
                FormField {
                    name: "stream_timeout_ms".to_owned(),
                    label: "Stream Timeout (ms)".to_owned(),
                    kind: "number".to_owned(),
                    required: false,
                    default: Some("300000".to_owned()),
                    placeholder: Some("300000".to_owned()),
                    hint: Some("Timeout for large streaming transfers (default 5m)".to_owned()),
                    options: Vec::new(),
                },
            ],
            default_retry_max: 0,
        }
    }

    fn resolve(&self, inputs: &serde_json::Value) -> Result<ResolvedSource, ValidationError> {
        let mut obj = inputs.clone();
        if let Some(map) = obj.as_object_mut() {
            map.entry("protocol".to_owned())
                .or_insert_with(|| serde_json::Value::String("s3".to_owned()));
        }
        let cfg: FilesSourceConfig = serde_json::from_value(obj)?;
        if cfg.protocol != FileProtocol::S3 {
            return Err(ValidationError::new("s3 connector requires protocol `s3`"));
        }
        cfg.validate().map_err(ValidationError::new)?;
        Ok(ResolvedSource {
            handler: "files".to_owned(),
            ..Default::default()
        })
    }
}

/// Built-in SFTP connector with pinned SHA-256 host keys and bounded connection pooling.
pub struct SftpFilesConnector;

impl Connector for SftpFilesConnector {
    fn manifest(&self) -> ConnectorManifest {
        ConnectorManifest {
            slug: "sftp".to_owned(),
            name: "SFTP".to_owned(),
            brand: Some("SFTP".to_owned()),
            icon: Some(ConnectorIcon::simple(SFTP_ICON_PATH)),
            handler: "files".to_owned(),
            summary: "Governed SFTP access with pinned host-key verification, bounded session pooling, path-prefix policies, and audit trails."
                .to_owned(),
            docs: None,
            needs_login_uri: false,
            managed_app_fields: Vec::new(),
            fields: vec![
                FormField {
                    name: "host".to_owned(),
                    label: "Host".to_owned(),
                    kind: "text".to_owned(),
                    required: true,
                    default: None,
                    placeholder: Some("sftp.partner.example".to_owned()),
                    hint: Some("Hostname or IP of the SFTP server".to_owned()),
                    options: Vec::new(),
                },
                FormField {
                    name: "port".to_owned(),
                    label: "Port".to_owned(),
                    kind: "number".to_owned(),
                    required: false,
                    default: Some("22".to_owned()),
                    placeholder: Some("22".to_owned()),
                    hint: None,
                    options: Vec::new(),
                },
                FormField {
                    name: "username".to_owned(),
                    label: "Username".to_owned(),
                    kind: "text".to_owned(),
                    required: true,
                    default: None,
                    placeholder: Some("edi_reader".to_owned()),
                    hint: None,
                    options: Vec::new(),
                },
                FormField {
                    name: "password".to_owned(),
                    label: "Password".to_owned(),
                    kind: "password".to_owned(),
                    required: false,
                    default: None,
                    placeholder: Some("Optional if using SSH private key".to_owned()),
                    hint: Some("Encrypted and stored securely; never exposed to callers.".to_owned()),
                    options: Vec::new(),
                },
                FormField {
                    name: "private_key".to_owned(),
                    label: "SSH Private Key".to_owned(),
                    kind: "secret_textarea".to_owned(),
                    required: false,
                    default: None,
                    placeholder: Some("-----BEGIN OPENSSH PRIVATE KEY-----".to_owned()),
                    hint: Some("OpenSSH private key stored encrypted; leave blank to keep existing key".to_owned()),
                    options: Vec::new(),
                },
                FormField {
                    name: "passphrase".to_owned(),
                    label: "Key Passphrase".to_owned(),
                    kind: "password".to_owned(),
                    required: false,
                    default: None,
                    placeholder: Some("Optional passphrase for encrypted key".to_owned()),
                    hint: None,
                    options: Vec::new(),
                },
                FormField {
                    name: "host_key_fingerprint".to_owned(),
                    label: "Host Key Fingerprint".to_owned(),
                    kind: "text".to_owned(),
                    required: false,
                    default: None,
                    placeholder: Some("SHA256:...".to_owned()),
                    hint: Some("Pinned OpenSSH SHA-256 host key fingerprint (recommended)".to_owned()),
                    options: Vec::new(),
                },
                FormField {
                    name: "root_prefix".to_owned(),
                    label: "Root Directory".to_owned(),
                    kind: "text".to_owned(),
                    required: false,
                    default: None,
                    placeholder: Some("/outbound".to_owned()),
                    hint: Some("Optional directory confining all operations on the server".to_owned()),
                    options: Vec::new(),
                },
                FormField {
                    name: "read_only".to_owned(),
                    label: "Read-Only Mode".to_owned(),
                    kind: "boolean".to_owned(),
                    required: false,
                    default: Some("true".to_owned()),
                    placeholder: None,
                    hint: Some("Block write, move, and delete operations regardless of policy".to_owned()),
                    options: Vec::new(),
                },
                FormField {
                    name: "verify_host_key".to_owned(),
                    label: "Verify Host Key".to_owned(),
                    kind: "boolean".to_owned(),
                    required: false,
                    default: Some("true".to_owned()),
                    placeholder: None,
                    hint: Some("Require the server's SSH host key to match the pinned fingerprint".to_owned()),
                    options: Vec::new(),
                },
                FormField {
                    name: "max_connections".to_owned(),
                    label: "Max Connections".to_owned(),
                    kind: "number".to_owned(),
                    required: false,
                    default: Some("4".to_owned()),
                    placeholder: Some("4".to_owned()),
                    hint: Some("Maximum concurrent SSH sessions (default 4, max 32)".to_owned()),
                    options: Vec::new(),
                },
                FormField {
                    name: "max_read_bytes".to_owned(),
                    label: "Max Read Bytes".to_owned(),
                    kind: "number".to_owned(),
                    required: false,
                    default: Some("2097152".to_owned()),
                    placeholder: Some("2097152".to_owned()),
                    hint: Some("Maximum bytes returned per read call (default 2 MiB)".to_owned()),
                    options: Vec::new(),
                },
                FormField {
                    name: "max_write_bytes".to_owned(),
                    label: "Max Write Bytes".to_owned(),
                    kind: "number".to_owned(),
                    required: false,
                    default: Some("5242880".to_owned()),
                    placeholder: Some("5242880".to_owned()),
                    hint: Some("Maximum bytes per JSON write call (default 5 MiB)".to_owned()),
                    options: Vec::new(),
                },
                FormField {
                    name: "max_stream_bytes".to_owned(),
                    label: "Max Stream Bytes".to_owned(),
                    kind: "number".to_owned(),
                    required: false,
                    default: Some("536870912".to_owned()),
                    placeholder: Some("536870912".to_owned()),
                    hint: Some("Maximum bytes per streaming upload (default 512 MiB)".to_owned()),
                    options: Vec::new(),
                },
                FormField {
                    name: "max_list_entries".to_owned(),
                    label: "Max List Entries".to_owned(),
                    kind: "number".to_owned(),
                    required: false,
                    default: Some("500".to_owned()),
                    placeholder: Some("500".to_owned()),
                    hint: Some("Maximum entries returned per list page (default 500)".to_owned()),
                    options: Vec::new(),
                },
                FormField {
                    name: "timeout_ms".to_owned(),
                    label: "Request Timeout (ms)".to_owned(),
                    kind: "number".to_owned(),
                    required: false,
                    default: Some("30000".to_owned()),
                    placeholder: Some("30000".to_owned()),
                    hint: Some("Timeout for metadata and JSON operations (default 30s)".to_owned()),
                    options: Vec::new(),
                },
                FormField {
                    name: "stream_timeout_ms".to_owned(),
                    label: "Stream Timeout (ms)".to_owned(),
                    kind: "number".to_owned(),
                    required: false,
                    default: Some("300000".to_owned()),
                    placeholder: Some("300000".to_owned()),
                    hint: Some("Timeout for large streaming transfers (default 5m)".to_owned()),
                    options: Vec::new(),
                },
            ],
            default_retry_max: 0,
        }
    }

    fn resolve(&self, inputs: &serde_json::Value) -> Result<ResolvedSource, ValidationError> {
        let mut obj = inputs.clone();
        if let Some(map) = obj.as_object_mut() {
            map.entry("protocol".to_owned())
                .or_insert_with(|| serde_json::Value::String("sftp".to_owned()));
        }
        let cfg: FilesSourceConfig = serde_json::from_value(obj)?;
        if cfg.protocol != FileProtocol::Sftp {
            return Err(ValidationError::new(
                "sftp connector requires protocol `sftp`",
            ));
        }
        cfg.validate().map_err(ValidationError::new)?;
        Ok(ResolvedSource {
            handler: "files".to_owned(),
            ..Default::default()
        })
    }
}
