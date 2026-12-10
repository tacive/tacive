//! Persistence backends for sealed Vault blobs (`MemoryVaultStore` & `FileVaultStore`).

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};

use anyhow::Context as _;
use async_trait::async_trait;
use tokio::sync::RwLock;

use super::sealer::SealedBlob;

/// Guard representing an exclusive distributed lock acquired via [`VaultStore::acquire_lock`].
///
/// Implementations should release immediately on [`VaultLockGuard::release`] and
/// fall back to releasing/rolling back on `Drop` if early-exited.
#[async_trait]
pub trait VaultLockGuard: Send + Sync {
    async fn release(self: Box<Self>) -> anyhow::Result<()>;
}

/// Abstract encrypted-blob store behind [`Vault`](super::Vault).
#[async_trait]
pub trait VaultStore: Send + Sync + 'static {
    async fn get(&self, key: &str) -> anyhow::Result<Option<SealedBlob>>;
    async fn put(&self, key: &str, blob: SealedBlob) -> anyhow::Result<()>;
    async fn delete(&self, key: &str) -> anyhow::Result<()>;
    async fn delete_prefix(&self, prefix: &str) -> anyhow::Result<()>;

    /// Optionally acquire a cross-node exclusive lock for `key` (for example,
    /// `pg_advisory_xact_lock` in PostgreSQL) during OAuth2 token refreshes.
    async fn acquire_lock(&self, _key: &str) -> anyhow::Result<Option<Box<dyn VaultLockGuard>>> {
        Ok(None)
    }
}

/// Fast in-memory [`VaultStore`] for tests and ephemeral CLI runs.
#[derive(Default)]
pub struct MemoryVaultStore {
    entries: RwLock<HashMap<String, SealedBlob>>,
}

#[async_trait]
impl VaultStore for MemoryVaultStore {
    async fn get(&self, key: &str) -> anyhow::Result<Option<SealedBlob>> {
        Ok(self.entries.read().await.get(key).cloned())
    }

    async fn put(&self, key: &str, blob: SealedBlob) -> anyhow::Result<()> {
        self.entries.write().await.insert(key.to_owned(), blob);
        Ok(())
    }

    async fn delete(&self, key: &str) -> anyhow::Result<()> {
        self.entries.write().await.remove(key);
        Ok(())
    }

    async fn delete_prefix(&self, prefix: &str) -> anyhow::Result<()> {
        self.entries
            .write()
            .await
            .retain(|k, _| !k.starts_with(prefix));
        Ok(())
    }
}

/// JSON file store containing only [`SealedBlob`] ciphertext envelopes.
///
/// Writes happen on a blocking pool thread using `0600` temp files (on Unix)
/// and atomic rename so rotated refresh tokens are never half-written or
/// exposed with world-readable permissions.
pub struct FileVaultStore {
    path: PathBuf,
    entries: RwLock<HashMap<String, SealedBlob>>,
}

impl FileVaultStore {
    pub fn open(path: impl AsRef<Path>) -> anyhow::Result<Self> {
        let path = path.as_ref().to_path_buf();
        let entries = if path.exists() {
            let raw = fs::read_to_string(&path)
                .with_context(|| format!("reading vault file {}", path.display()))?;
            if raw.trim().is_empty() {
                HashMap::new()
            } else {
                serde_json::from_str(&raw)
                    .with_context(|| format!("parsing vault file {}", path.display()))?
            }
        } else {
            HashMap::new()
        };

        Ok(Self {
            path,
            entries: RwLock::new(entries),
        })
    }

    async fn flush_async(&self, entries: &HashMap<String, SealedBlob>) -> anyhow::Result<()> {
        let encoded = serde_json::to_vec_pretty(entries)?;
        let path = self.path.clone();
        tokio::task::spawn_blocking(move || write_private_atomic(&path, &encoded))
            .await
            .context("vault flush task panicked")??;
        Ok(())
    }
}

fn write_private_atomic(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }

    let tmp_name = format!(
        ".{}.{}.tmp",
        path.file_name().and_then(|s| s.to_str()).unwrap_or("vault"),
        uuid::Uuid::new_v4()
    );
    let tmp_path = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(tmp_name),
        _ => PathBuf::from(tmp_name),
    };

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let mut file = opts.open(&tmp_path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);

    fs::rename(&tmp_path, path)?;
    Ok(())
}

#[async_trait]
impl VaultStore for FileVaultStore {
    async fn get(&self, key: &str) -> anyhow::Result<Option<SealedBlob>> {
        Ok(self.entries.read().await.get(key).cloned())
    }

    async fn put(&self, key: &str, blob: SealedBlob) -> anyhow::Result<()> {
        let mut guard = self.entries.write().await;
        guard.insert(key.to_owned(), blob);
        self.flush_async(&guard).await
    }

    async fn delete(&self, key: &str) -> anyhow::Result<()> {
        let mut guard = self.entries.write().await;
        guard.remove(key);
        self.flush_async(&guard).await
    }

    async fn delete_prefix(&self, prefix: &str) -> anyhow::Result<()> {
        let mut guard = self.entries.write().await;
        let before = guard.len();
        guard.retain(|k, _| !k.starts_with(prefix));
        if guard.len() != before {
            self.flush_async(&guard).await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::sealer::SecretSealer;

    #[tokio::test]
    async fn file_vault_persists_ciphertext_and_reloads() {
        let dir = std::env::temp_dir().join(format!("tacive-vault-test-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("vault.json");

        let sealer = SecretSealer::from_raw_key([3u8; 32]).unwrap();
        let secret = serde_json::json!({ "token": "super_secret_plaintext" });
        let sealed = sealer.seal_json("secret:s1", &secret).unwrap();

        {
            let store = FileVaultStore::open(&file).unwrap();
            store.put("secret:s1", sealed.clone()).await.unwrap();
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(&file).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let raw_disk = fs::read_to_string(&file).unwrap();
        assert!(!raw_disk.contains("super_secret_plaintext"));

        let reloaded = FileVaultStore::open(&file).unwrap();
        let fetched = reloaded.get("secret:s1").await.unwrap().unwrap();
        let unsealed: serde_json::Value = sealer.unseal_json("secret:s1", &fetched).unwrap();
        assert_eq!(unsealed, secret);

        let _ = fs::remove_dir_all(&dir);
    }
}
