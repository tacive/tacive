//! Local & cloud secret reference parsing and resolution:
//! - `env:VAR`
//! - `file:/path`
//! - `aws-secretsmanager:<arn-or-name>[#<json-key>]`
//! - `gcp-secretmanager:projects/<project>/secrets/<secret>/versions/<version>[#<json-key>]`
//!
//! Resolved secret bytes stay inside the local runtime or customer VPC tunnel.

use std::io::Read as _;
use std::path::{Component, Path};
use std::sync::Arc;

use serde_json::{Map, Value};
use thiserror::Error;

use crate::cloud_identity::CloudIdentityRuntime;

const MAX_SECRET_FILE_BYTES: usize = 256 * 1024;
const MAX_CLOUD_REF_LEN: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretRef<'a> {
    Env(&'a str),
    File(&'a str),
    AwsSecretsManager {
        secret_id: &'a str,
        json_key: Option<&'a str>,
    },
    GcpSecretManager {
        resource: &'a str,
        json_key: Option<&'a str>,
    },
}

#[derive(Debug, Error)]
pub enum SecretRefError {
    #[error("invalid secret reference syntax")]
    InvalidSyntax,
    #[error("tunnel environment variable `{0}` is reserved and cannot be used as a secret ref")]
    ReservedEnv(String),
    #[error("tunnel environment variable `{0}` is not set or empty")]
    MissingEnv(String),
    #[error("tunnel secret file could not be opened or is not a regular file")]
    UnreadableFile,
    #[error("tunnel secret file is empty or exceeds {MAX_SECRET_FILE_BYTES} bytes")]
    InvalidFileSize,
    #[error(
        "cloud secret manager references require `--allow-cloud-secrets` (`TACIVE_ALLOW_CLOUD_SECRETS=true`)"
    )]
    CloudSecretsDisabled,
    #[error("cloud secret manager lookup failed: {0}")]
    CloudFetchFailed(String),
}

impl SecretRefError {
    pub fn safe_message(&self) -> String {
        self.to_string()
    }
}

impl<'a> SecretRef<'a> {
    pub fn parse(raw: &'a str) -> Result<Option<Self>, SecretRefError> {
        if let Some(var) = raw.strip_prefix("env:") {
            let trimmed = var.trim();
            if !is_valid_env_name(trimmed) {
                return Err(SecretRefError::InvalidSyntax);
            }
            if is_reserved_tunnel_env(trimmed) {
                return Err(SecretRefError::ReservedEnv(trimmed.to_owned()));
            }
            return Ok(Some(Self::Env(trimmed)));
        }
        if let Some(path) = raw.strip_prefix("file:") {
            let trimmed = path.trim();
            if !is_safe_secret_file_path(trimmed) {
                return Err(SecretRefError::InvalidSyntax);
            }
            return Ok(Some(Self::File(trimmed)));
        }
        if let Some(spec) = raw.strip_prefix("aws-secretsmanager:") {
            let (secret_id, json_key) = split_optional_json_key(spec.trim())?;
            if !is_valid_aws_secret_id(secret_id) {
                return Err(SecretRefError::InvalidSyntax);
            }
            return Ok(Some(Self::AwsSecretsManager {
                secret_id,
                json_key,
            }));
        }
        if let Some(spec) = raw.strip_prefix("gcp-secretmanager:") {
            let (resource, json_key) = split_optional_json_key(spec.trim())?;
            if !is_valid_gcp_secret_resource(resource) {
                return Err(SecretRefError::InvalidSyntax);
            }
            return Ok(Some(Self::GcpSecretManager { resource, json_key }));
        }
        Ok(None)
    }

    pub const fn is_cloud_ref(&self) -> bool {
        matches!(
            self,
            Self::AwsSecretsManager { .. } | Self::GcpSecretManager { .. }
        )
    }

    pub fn resolve(&self) -> Result<String, SecretRefError> {
        self.resolve_with(|name| std::env::var(name).ok())
    }

    pub fn resolve_with<F>(&self, env_lookup: F) -> Result<String, SecretRefError>
    where
        F: Fn(&str) -> Option<String>,
    {
        match self {
            Self::Env(name) => env_lookup(name)
                .filter(|v| !v.is_empty())
                .ok_or_else(|| SecretRefError::MissingEnv((*name).to_owned())),
            Self::File(path) => read_secret_file(path),
            Self::AwsSecretsManager { .. } | Self::GcpSecretManager { .. } => {
                Err(SecretRefError::CloudSecretsDisabled)
            }
        }
    }
}

/// Async secret-reference resolver supporting `env:`, `file:`, and (when enabled)
/// `aws-secretsmanager:` and `gcp-secretmanager:` via a shared [`CloudIdentityRuntime`].
#[derive(Clone)]
pub struct SecretRefResolver {
    cloud_identity: Option<Arc<CloudIdentityRuntime>>,
}

impl SecretRefResolver {
    /// Create a resolver. Pass `Some(cloud_identity)` to enable `aws-secretsmanager:` and
    /// `gcp-secretmanager:` resolution; pass `None` to allow only `env:` and `file:`.
    pub fn new(cloud_identity: Option<Arc<CloudIdentityRuntime>>) -> Self {
        Self { cloud_identity }
    }

    pub fn local_only() -> Self {
        Self {
            cloud_identity: None,
        }
    }

    pub fn cloud_secrets_enabled(&self) -> bool {
        self.cloud_identity.is_some()
    }

    pub async fn resolve_ref(&self, secret_ref: &SecretRef<'_>) -> Result<String, SecretRefError> {
        self.resolve_ref_with(secret_ref, |name| std::env::var(name).ok())
            .await
    }

    pub async fn resolve_ref_with<F>(
        &self,
        secret_ref: &SecretRef<'_>,
        env_lookup: F,
    ) -> Result<String, SecretRefError>
    where
        F: Fn(&str) -> Option<String>,
    {
        match secret_ref {
            SecretRef::Env(_) | SecretRef::File(_) => secret_ref.resolve_with(env_lookup),
            SecretRef::AwsSecretsManager {
                secret_id,
                json_key,
            } => {
                let Some(cloud) = &self.cloud_identity else {
                    return Err(SecretRefError::CloudSecretsDisabled);
                };
                cloud
                    .fetch_aws_secret(secret_id, *json_key)
                    .await
                    .map_err(|e| SecretRefError::CloudFetchFailed(e.message))
            }
            SecretRef::GcpSecretManager { resource, json_key } => {
                let Some(cloud) = &self.cloud_identity else {
                    return Err(SecretRefError::CloudSecretsDisabled);
                };
                cloud
                    .fetch_gcp_secret(resource, *json_key)
                    .await
                    .map_err(|e| SecretRefError::CloudFetchFailed(e.message))
            }
        }
    }

    pub async fn resolve_value(&self, value: &Value) -> Result<Value, SecretRefError> {
        self.resolve_value_with(value, |name| std::env::var(name).ok())
            .await
    }

    pub fn resolve_value_with<'a, F>(
        &'a self,
        value: &'a Value,
        env_lookup: F,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Value, SecretRefError>> + Send + 'a>,
    >
    where
        F: Fn(&str) -> Option<String> + Copy + Send + Sync + 'a,
    {
        Box::pin(async move {
            match value {
                Value::String(s) => match SecretRef::parse(s)? {
                    Some(secret_ref) => Ok(Value::String(
                        self.resolve_ref_with(&secret_ref, env_lookup).await?,
                    )),
                    None => Ok(Value::String(s.clone())),
                },
                Value::Array(items) => {
                    let mut out = Vec::with_capacity(items.len());
                    for item in items {
                        out.push(self.resolve_value_with(item, env_lookup).await?);
                    }
                    Ok(Value::Array(out))
                }
                Value::Object(map) => {
                    let mut out = Map::with_capacity(map.len());
                    for (k, v) in map {
                        out.insert(k.clone(), self.resolve_value_with(v, env_lookup).await?);
                    }
                    Ok(Value::Object(out))
                }
                other => Ok(other.clone()),
            }
        })
    }
}

fn read_secret_file(path: &str) -> Result<String, SecretRefError> {
    // Reject symlinks/non-regular files and read bounded via single handle.
    let sym_meta = std::fs::symlink_metadata(path).map_err(|_| SecretRefError::UnreadableFile)?;
    if sym_meta.file_type().is_symlink() || !sym_meta.file_type().is_file() {
        return Err(SecretRefError::UnreadableFile);
    }

    let file =
        open_regular_file_nofollow(Path::new(path)).map_err(|_| SecretRefError::UnreadableFile)?;
    let meta = file
        .metadata()
        .map_err(|_| SecretRefError::UnreadableFile)?;
    if !meta.file_type().is_file() {
        return Err(SecretRefError::UnreadableFile);
    }

    let mut buf = Vec::new();
    file.take(MAX_SECRET_FILE_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|_| SecretRefError::UnreadableFile)?;
    if buf.is_empty() || buf.len() > MAX_SECRET_FILE_BYTES {
        return Err(SecretRefError::InvalidFileSize);
    }
    let raw = String::from_utf8(buf).map_err(|_| SecretRefError::UnreadableFile)?;
    let trimmed = raw
        .strip_suffix("\r\n")
        .or_else(|| raw.strip_suffix('\n'))
        .unwrap_or(&raw);
    if trimmed.is_empty() {
        return Err(SecretRefError::InvalidFileSize);
    }
    Ok(trimmed.to_owned())
}

fn open_regular_file_nofollow(path: &Path) -> std::io::Result<std::fs::File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc_o_nofollow())
            .open(path)
    }
    #[cfg(not(unix))]
    {
        std::fs::File::open(path)
    }
}

#[cfg(unix)]
fn libc_o_nofollow() -> i32 {
    #[cfg(target_os = "macos")]
    {
        0x0100
    }
    #[cfg(target_os = "linux")]
    {
        0o400000
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        0
    }
}

pub fn has_secret_refs(value: &Value) -> bool {
    match value {
        Value::String(s) => matches!(SecretRef::parse(s), Ok(Some(_)) | Err(_)),
        Value::Array(items) => items.iter().any(has_secret_refs),
        Value::Object(map) => map.values().any(has_secret_refs),
        _ => false,
    }
}

pub fn has_cloud_secret_refs(value: &Value) -> bool {
    match value {
        Value::String(s) => matches!(
            SecretRef::parse(s),
            Ok(Some(r)) if r.is_cloud_ref()
        ),
        Value::Array(items) => items.iter().any(has_cloud_secret_refs),
        Value::Object(map) => map.values().any(has_cloud_secret_refs),
        _ => false,
    }
}

pub fn validate_secret_refs_value(value: &Value) -> Result<(), SecretRefError> {
    match value {
        Value::String(s) => {
            let _ = SecretRef::parse(s)?;
            Ok(())
        }
        Value::Array(items) => {
            for item in items {
                validate_secret_refs_value(item)?;
            }
            Ok(())
        }
        Value::Object(map) => {
            for val in map.values() {
                validate_secret_refs_value(val)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

pub fn resolve_secret_value(value: &Value) -> Result<Value, SecretRefError> {
    resolve_secret_value_with(value, |name| std::env::var(name).ok())
}

pub fn resolve_secret_value_with<F>(value: &Value, env_lookup: F) -> Result<Value, SecretRefError>
where
    F: Fn(&str) -> Option<String> + Copy,
{
    match value {
        Value::String(s) => match SecretRef::parse(s)? {
            Some(secret_ref) => Ok(Value::String(secret_ref.resolve_with(env_lookup)?)),
            None => Ok(Value::String(s.clone())),
        },
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(resolve_secret_value_with(item, env_lookup)?);
            }
            Ok(Value::Array(out))
        }
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            for (k, v) in map {
                out.insert(k.clone(), resolve_secret_value_with(v, env_lookup)?);
            }
            Ok(Value::Object(out))
        }
        other => Ok(other.clone()),
    }
}

fn split_optional_json_key(raw: &str) -> Result<(&str, Option<&str>), SecretRefError> {
    if raw.is_empty() || raw.len() > MAX_CLOUD_REF_LEN {
        return Err(SecretRefError::InvalidSyntax);
    }
    match raw.split_once('#') {
        Some((head, key)) => {
            if head.is_empty()
                || key.is_empty()
                || key.contains('#')
                || key.bytes().any(|b| b.is_ascii_control())
            {
                return Err(SecretRefError::InvalidSyntax);
            }
            Ok((head, Some(key)))
        }
        None => Ok((raw, None)),
    }
}

fn is_valid_aws_secret_id(secret_id: &str) -> bool {
    if secret_id.is_empty() || secret_id.len() > MAX_CLOUD_REF_LEN {
        return false;
    }
    if secret_id
        .bytes()
        .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return false;
    }
    if let Some(rest) = secret_id.strip_prefix("arn:") {
        // arn:<partition>:secretsmanager:<region>:<account>:secret:<name>
        let parts: Vec<&str> = rest.split(':').collect();
        return parts.len() == 6
            && !parts[0].is_empty()
            && parts[1] == "secretsmanager"
            && !parts[2].is_empty()
            && parts[2]
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            && !parts[3].is_empty()
            && parts[4] == "secret"
            && !parts[5].is_empty();
    }
    secret_id.bytes().all(|b| {
        b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'+' | b'=' | b'.' | b'@' | b'-')
    })
}

fn is_valid_gcp_secret_resource(resource: &str) -> bool {
    if resource.is_empty() || resource.len() > MAX_CLOUD_REF_LEN {
        return false;
    }
    let parts: Vec<&str> = resource.split('/').collect();
    if parts.len() != 6 {
        return false;
    }
    if parts[0] != "projects" || parts[2] != "secrets" || parts[4] != "versions" {
        return false;
    }
    let seg_ok = |s: &str| {
        !s.is_empty()
            && s != "."
            && s != ".."
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    };
    let version_ok = parts[5] == "latest"
        || (!parts[5].is_empty() && parts[5].bytes().all(|b| b.is_ascii_digit()));
    seg_ok(parts[1]) && seg_ok(parts[3]) && version_ok
}

fn is_valid_env_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn is_reserved_tunnel_env(name: &str) -> bool {
    name.eq_ignore_ascii_case("TACIVE_TUNNEL_TOKEN")
        || name.to_ascii_uppercase().starts_with("TACIVE_")
}

fn is_safe_secret_file_path(raw: &str) -> bool {
    if raw.is_empty() || raw.contains('\0') {
        return false;
    }
    let path = Path::new(raw);
    !path.components().any(|c| matches!(c, Component::ParentDir))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempFileGuard(std::path::PathBuf);

    impl Drop for TempFileGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    #[test]
    fn resolves_env_and_file_refs_and_rejects_traversal_and_reserved_env() {
        let dir = std::env::temp_dir();
        let file_path = dir.join(format!("tacive-secret-ref-{}.txt", uuid::Uuid::new_v4()));
        let _guard = TempFileGuard(file_path.clone());
        std::fs::write(&file_path, "db-pass-from-file\n").unwrap();

        let env_key = "CUSTOM_DB_SECRET_REF_1";
        let env_map = std::collections::HashMap::from([(env_key, "api-token-123")]);

        let payload = serde_json::json!({
            "password": format!("file:{}", file_path.display()),
            "token": format!("env:{env_key}"),
            "plain": "untouched"
        });
        assert!(has_secret_refs(&payload));
        assert!(!has_cloud_secret_refs(&payload));
        validate_secret_refs_value(&payload).unwrap();

        let resolved =
            resolve_secret_value_with(&payload, |k| env_map.get(k).map(|v| (*v).to_owned()))
                .unwrap();
        assert_eq!(resolved["password"], "db-pass-from-file");
        assert_eq!(resolved["token"], "api-token-123");
        assert_eq!(resolved["plain"], "untouched");

        assert!(SecretRef::parse("env:TACIVE_TUNNEL_TOKEN").is_err());
        assert!(SecretRef::parse("env:TACIVE_CLOUD_URL").is_err());
        assert!(SecretRef::parse("env:BAD-NAME").is_err());
        assert!(SecretRef::parse("env:").is_err());
        assert!(SecretRef::parse("file:../etc/passwd").is_err());
        assert!(SecretRef::parse("file:").is_err());
    }

    #[test]
    fn parses_and_validates_aws_and_gcp_secret_manager_refs() {
        assert_eq!(
            SecretRef::parse("aws-secretsmanager:prod/stripe#api_key").unwrap(),
            Some(SecretRef::AwsSecretsManager {
                secret_id: "prod/stripe",
                json_key: Some("api_key"),
            })
        );
        assert_eq!(
            SecretRef::parse(
                "aws-secretsmanager:arn:aws:secretsmanager:us-east-1:123456789012:secret:db-AbCd"
            )
            .unwrap(),
            Some(SecretRef::AwsSecretsManager {
                secret_id: "arn:aws:secretsmanager:us-east-1:123456789012:secret:db-AbCd",
                json_key: None,
            })
        );
        assert_eq!(
            SecretRef::parse(
                "gcp-secretmanager:projects/my-proj/secrets/db-pass/versions/latest#password"
            )
            .unwrap(),
            Some(SecretRef::GcpSecretManager {
                resource: "projects/my-proj/secrets/db-pass/versions/latest",
                json_key: Some("password"),
            })
        );
        assert_eq!(
            SecretRef::parse("gcp-secretmanager:projects/12345/secrets/api_tok/versions/3")
                .unwrap(),
            Some(SecretRef::GcpSecretManager {
                resource: "projects/12345/secrets/api_tok/versions/3",
                json_key: None,
            })
        );

        let cloud_payload = serde_json::json!({
            "token": "aws-secretsmanager:prod/stripe#api_key"
        });
        assert!(has_secret_refs(&cloud_payload));
        assert!(has_cloud_secret_refs(&cloud_payload));

        // Rejects malformed cloud refs
        assert!(SecretRef::parse("aws-secretsmanager:").is_err());
        assert!(SecretRef::parse("aws-secretsmanager:prod/stripe#").is_err());
        assert!(SecretRef::parse("aws-secretsmanager:arn:aws:s3:::bucket").is_err());
        assert!(SecretRef::parse("gcp-secretmanager:projects/my-proj/secrets/db-pass").is_err());
        assert!(
            SecretRef::parse("gcp-secretmanager:projects/../secrets/db-pass/versions/latest")
                .is_err()
        );
        assert!(
            SecretRef::parse("gcp-secretmanager:projects/my-proj/secrets/db-pass/versions/abc")
                .is_err()
        );
    }

    #[tokio::test]
    async fn refuses_cloud_secret_refs_when_cloud_secrets_disabled() {
        let local = SecretRefResolver::local_only();
        let val = serde_json::json!({ "token": "aws-secretsmanager:prod/api" });
        let err = local.resolve_value(&val).await.unwrap_err();
        assert!(matches!(err, SecretRefError::CloudSecretsDisabled));
    }
}
