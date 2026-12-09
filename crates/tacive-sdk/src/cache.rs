//! Pluggable response cache trait and bounded entry types.

use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use bytes::Bytes;

/// Hard upper bound on any caller-requested response cache TTL (5 minutes).
pub const MAX_CACHE_TTL_SECS: u64 = 300;

/// Maximum buffered response body size eligible for caching (2 MiB).
pub const MAX_CACHE_ENTRY_BYTES: usize = 2 * 1024 * 1024;

/// A cached upstream response payload.
#[derive(Debug, Clone)]
pub struct CachedResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Bytes,
    pub stored_at_ms: u64,
    pub ttl_secs: u64,
}

impl CachedResponse {
    /// Age of this entry in whole seconds, using current wall-clock time when `now_ms` is `None`.
    pub fn age_secs(&self, now_ms: Option<u64>) -> u64 {
        let now = now_ms.unwrap_or_else(current_epoch_ms);
        now.saturating_sub(self.stored_at_ms) / 1000
    }
}

/// Pluggable response cache backend scoped by `source_id` and caller-isolated key.
#[async_trait]
pub trait ResponseCache: Send + Sync + 'static {
    async fn get(&self, source_id: &str, key: &str) -> Option<CachedResponse>;
    async fn put(&self, source_id: &str, key: &str, entry: CachedResponse);
    async fn invalidate_source(&self, source_id: &str);
}

fn current_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
