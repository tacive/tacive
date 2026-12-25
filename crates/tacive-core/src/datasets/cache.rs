//! Strictly bounded ephemeral local disk LRU cache for compiled Parquet dataset files.
//!
//! Entries are keyed by immutable identifiers — `sha256:<hex>` for managed datasets or
//! `ext:<source_id>:<path>:<etag>:<size>` for external bucket files — hashed to flat
//! `<sha256>.parquet` filenames so arbitrary keys cannot escape the cache directory.

use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use ring::digest::{SHA256, digest};
use thiserror::Error;
use uuid::Uuid;

/// Default local disk Parquet cache ceiling (1 GiB).
pub const DEFAULT_DATASET_CACHE_MAX_BYTES: u64 = 1024 * 1024 * 1024;

/// Errors returned by [`DatasetDiskCache`].
#[derive(Debug, Error)]
pub enum DatasetCacheError {
    #[error("entry size ({entry_bytes} bytes) exceeds cache ceiling ({max_bytes} bytes)")]
    EntryExceedsLimit { entry_bytes: u64, max_bytes: u64 },
    #[error("dataset disk cache I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Snapshot of local disk cache usage and hit/eviction counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiskCacheStats {
    pub entries: usize,
    pub total_bytes: u64,
    pub max_bytes: u64,
    pub hits: u64,
    pub misses: u64,
    pub evictions: u64,
}

#[derive(Debug, Clone)]
struct CacheEntry {
    file_name: String,
    size_bytes: u64,
    last_used_seq: u64,
}

struct CacheState {
    entries: HashMap<String, CacheEntry>,
    total_bytes: u64,
    seq: u64,
    hits: u64,
    misses: u64,
    evictions: u64,
}

/// Ephemeral, strictly bounded local disk LRU cache for Parquet files.
pub struct DatasetDiskCache {
    root_dir: PathBuf,
    max_bytes: u64,
    state: Mutex<CacheState>,
}

impl DatasetDiskCache {
    /// Opens or creates an ephemeral local disk LRU cache rooted at `root_dir`.
    ///
    /// Existing `.parquet` files are indexed and bounded to `max_bytes`; leftover
    /// `.tmp-*` files from interrupted writes are removed on startup.
    pub fn open(root_dir: impl Into<PathBuf>, max_bytes: u64) -> Result<Self, DatasetCacheError> {
        let root_dir = root_dir.into();
        fs::create_dir_all(&root_dir)?;

        let mut entries = HashMap::new();
        let mut total_bytes = 0_u64;
        let mut recovered: Vec<(String, u64, std::time::SystemTime)> = Vec::new();

        for entry_res in fs::read_dir(&root_dir)? {
            let entry = entry_res?;
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if name.starts_with(".tmp-") {
                let _ = fs::remove_file(&path);
                continue;
            }
            if !name.ends_with(".parquet") {
                continue;
            }
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if !meta.is_file() {
                continue;
            }
            let modified = meta.modified().unwrap_or(std::time::UNIX_EPOCH);
            recovered.push((name.to_owned(), meta.len(), modified));
        }

        // Oldest modified files receive lower sequence numbers so they evict first.
        recovered.sort_by_key(|(_, _, modified)| *modified);
        let mut seq = 0_u64;
        for (file_name, size_bytes, _) in recovered {
            seq += 1;
            let key = file_name.trim_end_matches(".parquet").to_owned();
            total_bytes = total_bytes.saturating_add(size_bytes);
            entries.insert(
                key,
                CacheEntry {
                    file_name,
                    size_bytes,
                    last_used_seq: seq,
                },
            );
        }

        let cache = Self {
            root_dir,
            max_bytes,
            state: Mutex::new(CacheState {
                entries,
                total_bytes,
                seq,
                hits: 0,
                misses: 0,
                evictions: 0,
            }),
        };

        // Immediately enforce ceiling over any pre-existing directory contents.
        {
            let mut guard = cache.state.lock().unwrap_or_else(|e| e.into_inner());
            cache.evict_until_fits(&mut guard, 0);
        }

        Ok(cache)
    }

    /// Builds a cache configured from `DATASET_CACHE_DIR` and `DATASET_CACHE_MAX_BYTES`.
    pub fn from_env() -> Result<Self, DatasetCacheError> {
        let dir = std::env::var("DATASET_CACHE_DIR")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| std::env::temp_dir().join("tacive-dataset-cache"));
        let max_bytes = std::env::var("DATASET_CACHE_MAX_BYTES")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .filter(|&v| v > 0)
            .unwrap_or(DEFAULT_DATASET_CACHE_MAX_BYTES);
        Self::open(dir, max_bytes)
    }

    /// Builds a deterministic cache key for a managed dataset identified by content hash.
    pub fn managed_key(sha256_hex: &str) -> String {
        format!("managed:{}", sha256_hex.trim().to_ascii_lowercase())
    }

    /// Builds a deterministic cache key for an external bucket file version.
    pub fn external_key(source_id: &str, path: &str, etag: &str, size_bytes: u64) -> String {
        format!("ext:{source_id}:{path}:{etag}:{size_bytes}")
    }

    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    pub fn max_bytes(&self) -> u64 {
        self.max_bytes
    }

    /// Looks up a cached Parquet file path and bumps its LRU recency.
    pub fn get(&self, key: &str) -> Option<PathBuf> {
        let hashed = hash_cache_key(key);
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(existing) = guard.entries.get(&hashed).cloned() else {
            guard.misses += 1;
            return None;
        };

        let path = self.root_dir.join(&existing.file_name);
        if !path.is_file() {
            guard.entries.remove(&hashed);
            guard.total_bytes = guard.total_bytes.saturating_sub(existing.size_bytes);
            guard.misses += 1;
            return None;
        }

        guard.seq += 1;
        let next_seq = guard.seq;
        if let Some(entry) = guard.entries.get_mut(&hashed) {
            entry.last_used_seq = next_seq;
        }
        guard.hits += 1;
        Some(path)
    }

    /// Atomically stores Parquet bytes under `key`, evicting least-recently-used entries
    /// as needed to stay strictly within `max_bytes`.
    pub fn put_bytes(&self, key: &str, bytes: &[u8]) -> Result<PathBuf, DatasetCacheError> {
        let size_bytes = bytes.len() as u64;
        if size_bytes > self.max_bytes {
            return Err(DatasetCacheError::EntryExceedsLimit {
                entry_bytes: size_bytes,
                max_bytes: self.max_bytes,
            });
        }

        let hashed = hash_cache_key(key);
        let file_name = format!("{hashed}.parquet");
        let final_path = self.root_dir.join(&file_name);
        let tmp_path = self.root_dir.join(format!(".tmp-{}", Uuid::new_v4()));

        {
            let mut file = fs::File::create(&tmp_path)?;
            if let Err(err) = file.write_all(bytes).and_then(|()| file.flush()) {
                let _ = fs::remove_file(&tmp_path);
                return Err(err.into());
            }
        }

        self.commit_temp_file(hashed, file_name, tmp_path, final_path, size_bytes)
    }

    /// Copies an existing Parquet file into the cache atomically, enforcing `max_bytes`.
    pub fn put_file(&self, key: &str, source_path: &Path) -> Result<PathBuf, DatasetCacheError> {
        let size_bytes = fs::metadata(source_path)?.len();
        if size_bytes > self.max_bytes {
            return Err(DatasetCacheError::EntryExceedsLimit {
                entry_bytes: size_bytes,
                max_bytes: self.max_bytes,
            });
        }

        let hashed = hash_cache_key(key);
        let file_name = format!("{hashed}.parquet");
        let final_path = self.root_dir.join(&file_name);
        let tmp_path = self.root_dir.join(format!(".tmp-{}", Uuid::new_v4()));

        if let Err(err) = fs::copy(source_path, &tmp_path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(err.into());
        }

        self.commit_temp_file(hashed, file_name, tmp_path, final_path, size_bytes)
    }

    /// Removes a specific cache entry from disk and the LRU index.
    pub fn remove(&self, key: &str) -> bool {
        let hashed = hash_cache_key(key);
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(removed) = guard.entries.remove(&hashed) else {
            return false;
        };
        guard.total_bytes = guard.total_bytes.saturating_sub(removed.size_bytes);
        let _ = fs::remove_file(self.root_dir.join(&removed.file_name));
        true
    }

    /// Removes all cached files and resets byte usage to zero.
    pub fn clear(&self) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        for entry in guard.entries.values() {
            let _ = fs::remove_file(self.root_dir.join(&entry.file_name));
        }
        guard.entries.clear();
        guard.total_bytes = 0;
    }

    /// Returns a point-in-time snapshot of cache size and counters.
    pub fn stats(&self) -> DiskCacheStats {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        DiskCacheStats {
            entries: guard.entries.len(),
            total_bytes: guard.total_bytes,
            max_bytes: self.max_bytes,
            hits: guard.hits,
            misses: guard.misses,
            evictions: guard.evictions,
        }
    }

    fn commit_temp_file(
        &self,
        hashed: String,
        file_name: String,
        tmp_path: PathBuf,
        final_path: PathBuf,
        size_bytes: u64,
    ) -> Result<PathBuf, DatasetCacheError> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());

        // Account for overwriting an existing key before evicting neighbors.
        if let Some(prev) = guard.entries.remove(&hashed) {
            guard.total_bytes = guard.total_bytes.saturating_sub(prev.size_bytes);
        }

        self.evict_until_fits(&mut guard, size_bytes);

        if let Err(err) = fs::rename(&tmp_path, &final_path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(err.into());
        }

        guard.seq += 1;
        let next_seq = guard.seq;
        guard.total_bytes = guard.total_bytes.saturating_add(size_bytes);
        guard.entries.insert(
            hashed,
            CacheEntry {
                file_name,
                size_bytes,
                last_used_seq: next_seq,
            },
        );
        Ok(final_path)
    }

    fn evict_until_fits(&self, state: &mut CacheState, incoming_bytes: u64) {
        while state.total_bytes.saturating_add(incoming_bytes) > self.max_bytes {
            let Some(victim_key) = state
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.last_used_seq)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            if let Some(victim) = state.entries.remove(&victim_key) {
                state.total_bytes = state.total_bytes.saturating_sub(victim.size_bytes);
                state.evictions += 1;
                let _ = fs::remove_file(self.root_dir.join(&victim.file_name));
            }
        }
    }
}

fn hash_cache_key(key: &str) -> String {
    let d = digest(&SHA256, key.as_bytes());
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for b in d.as_ref() {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_cache_dir(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!("tacive-cache-test-{label}-{}", Uuid::new_v4()))
    }

    #[test]
    fn enforces_lru_eviction_and_strict_max_bytes() {
        let dir = temp_cache_dir("lru");
        let cache = DatasetDiskCache::open(&dir, 100).unwrap();

        let p1 = cache.put_bytes("k1", &[1u8; 40]).unwrap();
        let p2 = cache.put_bytes("k2", &[2u8; 40]).unwrap();
        assert!(p1.is_file() && p2.is_file());
        assert_eq!(cache.stats().total_bytes, 80);

        // Touch k1 so k2 becomes least-recently-used.
        assert_eq!(cache.get("k1"), Some(p1.clone()));

        // Adding 40 bytes must evict k2 (not k1) to stay <= 100 bytes.
        let p3 = cache.put_bytes("k3", &[3u8; 40]).unwrap();
        assert!(p3.is_file());
        assert!(p1.is_file());
        assert!(!p2.exists());
        assert!(cache.get("k2").is_none());
        assert_eq!(cache.stats().total_bytes, 80);
        assert_eq!(cache.stats().evictions, 1);

        // Entry larger than ceiling is rejected without evicting existing entries.
        let err = cache.put_bytes("too-big", &[9u8; 101]).unwrap_err();
        assert!(matches!(err, DatasetCacheError::EntryExceedsLimit { .. }));
        assert_eq!(cache.stats().total_bytes, 80);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn recovers_and_bounds_existing_files_on_reopen() {
        let dir = temp_cache_dir("reopen");
        {
            let cache = DatasetDiskCache::open(&dir, 100).unwrap();
            cache.put_bytes("a", &[1u8; 40]).unwrap();
            cache.put_bytes("b", &[2u8; 40]).unwrap();
            // Leave behind a stale temp file.
            fs::write(dir.join(".tmp-stale"), b"garbage").unwrap();
        }

        // Reopen with a tighter 50-byte cap: stale temp file cleaned and one entry evicted.
        let cache = DatasetDiskCache::open(&dir, 50).unwrap();
        assert!(!dir.join(".tmp-stale").exists());
        assert!(cache.stats().total_bytes <= 50);
        assert_eq!(cache.stats().entries, 1);

        let _ = fs::remove_dir_all(&dir);
    }
}
