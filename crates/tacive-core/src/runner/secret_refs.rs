//! Runner-local secret reference parsing & resolution (`env:VAR`, `file:/path`).
//!
//! Resolved values never leave the customer's runner process.

use std::io::Read as _;
use std::path::{Component, Path};

use serde_json::{Map, Value};
use thiserror::Error;

const MAX_SECRET_FILE_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretRef<'a> {
    Env(&'a str),
    File(&'a str),
}

#[derive(Debug, Error)]
pub enum SecretRefError {
    #[error("invalid secret reference syntax")]
    InvalidSyntax,
    #[error("runner environment variable `{0}` is reserved and cannot be used as a secret ref")]
    ReservedEnv(String),
    #[error("runner environment variable `{0}` is not set or empty")]
    MissingEnv(String),
    #[error("runner secret file could not be opened or is not a regular file")]
    UnreadableFile,
    #[error("runner secret file is empty or exceeds {MAX_SECRET_FILE_BYTES} bytes")]
    InvalidFileSize,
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
            if is_reserved_runner_env(trimmed) {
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
        Ok(None)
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
            Self::File(path) => {
                // Reject symlinks/non-regular files and read bounded via single handle.
                let sym_meta =
                    std::fs::symlink_metadata(path).map_err(|_| SecretRefError::UnreadableFile)?;
                if sym_meta.file_type().is_symlink() || !sym_meta.file_type().is_file() {
                    return Err(SecretRefError::UnreadableFile);
                }

                let file = open_regular_file_nofollow(Path::new(path))
                    .map_err(|_| SecretRefError::UnreadableFile)?;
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
        }
    }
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

fn is_valid_env_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn is_reserved_runner_env(name: &str) -> bool {
    name.eq_ignore_ascii_case("TACIVE_RUNNER_TOKEN")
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
        validate_secret_refs_value(&payload).unwrap();

        let resolved =
            resolve_secret_value_with(&payload, |k| env_map.get(k).map(|v| (*v).to_owned()))
                .unwrap();
        assert_eq!(resolved["password"], "db-pass-from-file");
        assert_eq!(resolved["token"], "api-token-123");
        assert_eq!(resolved["plain"], "untouched");

        assert!(SecretRef::parse("env:TACIVE_RUNNER_TOKEN").is_err());
        assert!(SecretRef::parse("env:TACIVE_CLOUD_URL").is_err());
        assert!(SecretRef::parse("env:BAD-NAME").is_err());
        assert!(SecretRef::parse("env:").is_err());
        assert!(SecretRef::parse("file:../etc/passwd").is_err());
        assert!(SecretRef::parse("file:").is_err());
    }
}
