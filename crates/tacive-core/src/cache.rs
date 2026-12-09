//! Bounded in-memory response cache and HTTP cache eligibility / key helpers.

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;

use async_trait::async_trait;
use http::{HeaderMap, Method, StatusCode, header};
use ring::digest::{Context, SHA256};
use tacive_sdk::{
    CachedResponse, CallerIdentity, MAX_CACHE_ENTRY_BYTES, MAX_CACHE_TTL_SECS, ResponseCache,
};

use crate::governor::now_ms;

/// Default maximum cached responses kept in memory across all sources.
pub const DEFAULT_CACHE_MAX_ENTRIES: usize = 1024;

/// Default maximum total payload + header bytes kept in memory (64 MiB).
pub const DEFAULT_CACHE_MAX_TOTAL_BYTES: usize = 64 * 1024 * 1024;

const CACHE_TTL_HEADERS: &[&str] = &["x-tacive-cache-ttl"];

/// Bounded, TTL-respecting, LRU-evicting in-memory [`ResponseCache`].
pub struct MemoryResponseCache {
    max_entries: usize,
    max_total_bytes: usize,
    max_entry_bytes: usize,
    inner: Mutex<CacheInner>,
}

struct CacheInner {
    entries: HashMap<(String, String), StoredEntry>,
    lru: VecDeque<((String, String), u64)>,
    total_bytes: usize,
    next_seq: u64,
}

struct StoredEntry {
    response: CachedResponse,
    expires_at_ms: u64,
    byte_len: usize,
    seq: u64,
}

impl MemoryResponseCache {
    pub fn new() -> Self {
        Self::with_limits(
            DEFAULT_CACHE_MAX_ENTRIES,
            DEFAULT_CACHE_MAX_TOTAL_BYTES,
            MAX_CACHE_ENTRY_BYTES,
        )
    }

    pub fn with_limits(max_entries: usize, max_total_bytes: usize, max_entry_bytes: usize) -> Self {
        Self {
            max_entries,
            max_total_bytes,
            max_entry_bytes,
            inner: Mutex::new(CacheInner {
                entries: HashMap::new(),
                lru: VecDeque::new(),
                total_bytes: 0,
                next_seq: 1,
            }),
        }
    }

    pub fn stats(&self) -> (usize, usize) {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        (guard.entries.len(), guard.total_bytes)
    }
}

impl Default for MemoryResponseCache {
    fn default() -> Self {
        Self::new()
    }
}

impl CacheInner {
    fn remove_key(&mut self, composite: &(String, String)) {
        if let Some(old) = self.entries.remove(composite) {
            self.total_bytes = self.total_bytes.saturating_sub(old.byte_len);
        }
    }

    fn prune_expired(&mut self, now: u64) {
        let expired: Vec<(String, String)> = self
            .entries
            .iter()
            .filter(|&(_, v)| v.expires_at_ms <= now)
            .map(|(k, _)| k.clone())
            .collect();
        for key in expired {
            self.remove_key(&key);
        }
    }

    fn evict_one_lru(&mut self) -> bool {
        while let Some((key, seq)) = self.lru.pop_front() {
            if let Some(existing) = self.entries.get(&key)
                && existing.seq == seq
            {
                self.remove_key(&key);
                return true;
            }
        }
        false
    }

    fn compact_lru(&mut self) {
        if self.lru.len() > self.entries.len().saturating_mul(4).saturating_add(64) {
            let live: HashMap<(String, String), u64> = self
                .entries
                .iter()
                .map(|(k, v)| (k.clone(), v.seq))
                .collect();
            self.lru
                .retain(|(k, seq)| live.get(k).is_some_and(|live_seq| live_seq == seq));
        }
    }
}

#[async_trait]
impl ResponseCache for MemoryResponseCache {
    async fn get(&self, source_id: &str, key: &str) -> Option<CachedResponse> {
        let now = now_ms();
        let composite = (source_id.to_owned(), key.to_owned());
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());

        let expired = guard.entries.get(&composite)?.expires_at_ms <= now;

        if expired {
            guard.remove_key(&composite);
            return None;
        }

        guard.next_seq = guard.next_seq.wrapping_add(1);
        let seq = guard.next_seq;
        let response = if let Some(entry) = guard.entries.get_mut(&composite) {
            entry.seq = seq;
            Some(entry.response.clone())
        } else {
            None
        };

        if let Some(resp) = response {
            guard.lru.push_back((composite, seq));
            guard.compact_lru();
            return Some(resp);
        }
        None
    }

    async fn put(&self, source_id: &str, key: &str, entry: CachedResponse) {
        if self.max_entries == 0 || entry.ttl_secs == 0 || entry.body.len() > self.max_entry_bytes {
            return;
        }
        let header_bytes: usize = entry
            .headers
            .iter()
            .map(|(name, val)| name.len() + val.len())
            .sum();
        let byte_len = entry.body.len().saturating_add(header_bytes);
        if byte_len > self.max_total_bytes {
            return;
        }

        let now = now_ms();
        let ttl_ms = entry.ttl_secs.min(MAX_CACHE_TTL_SECS).saturating_mul(1000);
        let expires_at_ms = entry.stored_at_ms.saturating_add(ttl_ms);
        if expires_at_ms <= now {
            return;
        }

        let composite = (source_id.to_owned(), key.to_owned());
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.remove_key(&composite);
        guard.prune_expired(now);

        while (guard.entries.len() >= self.max_entries
            || guard.total_bytes.saturating_add(byte_len) > self.max_total_bytes)
            && guard.evict_one_lru()
        {}

        if guard.entries.len() >= self.max_entries
            || guard.total_bytes.saturating_add(byte_len) > self.max_total_bytes
        {
            return;
        }

        guard.next_seq = guard.next_seq.wrapping_add(1);
        let seq = guard.next_seq;
        guard.total_bytes = guard.total_bytes.saturating_add(byte_len);
        guard.entries.insert(
            composite.clone(),
            StoredEntry {
                response: entry,
                expires_at_ms,
                byte_len,
                seq,
            },
        );
        guard.lru.push_back((composite, seq));
        guard.compact_lru();
    }

    async fn invalidate_source(&self, source_id: &str) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut removed_bytes = 0usize;
        guard.entries.retain(|(sid, _), entry| {
            if sid == source_id {
                removed_bytes = removed_bytes.saturating_add(entry.byte_len);
                false
            } else {
                true
            }
        });
        guard.total_bytes = guard.total_bytes.saturating_sub(removed_bytes);
        guard.lru.retain(|((sid, _), _)| sid != source_id);
    }
}

/// Parse caller-requested opt-in cache TTL clamped to `[1, min(source_max, 300)]`.
pub fn parse_caller_cache_ttl(headers: &HeaderMap, source_max_ttl_secs: u64) -> Option<u64> {
    if source_max_ttl_secs == 0 {
        return None;
    }
    let raw = CACHE_TTL_HEADERS
        .iter()
        .find_map(|name| headers.get(*name).and_then(|v| v.to_str().ok()))?;
    let parsed = raw.trim().parse::<u64>().ok()?;
    if parsed == 0 {
        return None;
    }
    Some(parsed.min(source_max_ttl_secs).min(MAX_CACHE_TTL_SECS))
}

/// Check whether an inbound HTTP request may consult and populate the response cache.
pub fn request_eligible_for_cache(method: &Method, headers: &HeaderMap) -> bool {
    if !matches!(*method, Method::GET | Method::HEAD) {
        return false;
    }

    for veto_header in [
        header::RANGE,
        header::IF_NONE_MATCH,
        header::IF_MODIFIED_SINCE,
        header::IF_MATCH,
        header::IF_UNMODIFIED_SINCE,
        header::IF_RANGE,
        header::AUTHORIZATION,
        header::COOKIE,
    ] {
        if headers.contains_key(&veto_header) {
            return false;
        }
    }
    if headers.contains_key("x-api-key") {
        return false;
    }

    if header_has_directive(
        headers,
        header::CACHE_CONTROL,
        &["no-store", "no-cache", "max-age=0"],
    ) {
        return false;
    }
    if header_has_directive(headers, header::PRAGMA, &["no-cache"]) {
        return false;
    }

    true
}

/// Check whether an upstream HTTP response is safe to store in the response cache.
pub fn response_allows_cache_store(status: StatusCode, headers: &HeaderMap) -> bool {
    if !status.is_success() || status == StatusCode::PARTIAL_CONTENT {
        return false;
    }
    if headers.contains_key(header::SET_COOKIE)
        || headers.contains_key(header::CONTENT_RANGE)
        || headers.contains_key(header::VARY)
    {
        return false;
    }
    if header_has_directive(
        headers,
        header::CACHE_CONTROL,
        &["private", "no-store", "no-cache"],
    ) {
        return false;
    }
    if let Some(len_val) = headers.get(header::CONTENT_LENGTH) {
        let Ok(len_str) = len_val.to_str() else {
            return false;
        };
        let Ok(len) = len_str.trim().parse::<usize>() else {
            return false;
        };
        if len > MAX_CACHE_ENTRY_BYTES {
            return false;
        }
    }
    true
}

/// Build a caller-isolated SHA-256 hex cache key without embedding raw secret material.
pub fn build_http_cache_key(
    source_id: &str,
    method: &Method,
    target_url: &str,
    caller: &CallerIdentity,
    req_headers: &HeaderMap,
) -> String {
    let mut ctx = Context::new(&SHA256);
    hash_field(&mut ctx, "source", source_id);
    hash_field(&mut ctx, "method", method.as_str());
    hash_field(&mut ctx, "url", target_url);
    hash_field(&mut ctx, "subject", caller.subject.as_deref().unwrap_or(""));
    hash_field(&mut ctx, "key_id", caller.key_id.as_deref().unwrap_or(""));
    hash_field(
        &mut ctx,
        "token_id",
        caller.token_id.as_deref().unwrap_or(""),
    );
    hash_field(&mut ctx, "ro", if caller.read_only { "1" } else { "0" });

    let mut principals = caller.principals.clone();
    principals.sort();
    for principal in &principals {
        hash_field(&mut ctx, "pri", principal);
    }

    let mut via = caller.via.clone();
    via.sort();
    for mechanism in &via {
        hash_field(&mut ctx, "via", mechanism);
    }

    if let Some(accept) = req_headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
    {
        hash_field(&mut ctx, "accept", accept.trim());
    }
    if let Some(ae) = req_headers
        .get(header::ACCEPT_ENCODING)
        .and_then(|v| v.to_str().ok())
    {
        hash_field(&mut ctx, "accept_encoding", &ae.trim().to_ascii_lowercase());
    }

    let digest = ctx.finish();
    hex_encode(digest.as_ref())
}

fn hash_field(ctx: &mut Context, tag: &str, val: &str) {
    ctx.update(&(tag.len() as u32).to_be_bytes());
    ctx.update(tag.as_bytes());
    ctx.update(&(val.len() as u32).to_be_bytes());
    ctx.update(val.as_bytes());
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn header_has_directive(headers: &HeaderMap, name: header::HeaderName, needles: &[&str]) -> bool {
    headers.get_all(name).iter().any(|val| {
        let Ok(raw) = val.to_str() else {
            return false;
        };
        raw.split(',')
            .map(|part| part.trim().to_ascii_lowercase())
            .any(|token| {
                if let Some((lhs, rhs)) = token.split_once('=') {
                    let directive = lhs.trim();
                    let param = rhs.trim();
                    let normalized = format!("{directive}={param}");
                    needles
                        .iter()
                        .any(|needle| *needle == directive || *needle == normalized)
                } else {
                    needles.iter().any(|needle| token == *needle)
                }
            })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use http::HeaderValue;

    fn sample_entry(body: &'static [u8], ttl_secs: u64, stored_at_ms: u64) -> CachedResponse {
        CachedResponse {
            status: 200,
            headers: vec![("content-type".to_owned(), "application/json".to_owned())],
            body: Bytes::from_static(body),
            stored_at_ms,
            ttl_secs,
        }
    }

    #[test]
    fn ttl_parsing_clamps_to_source_and_global_bounds() {
        let mut h = HeaderMap::new();
        assert_eq!(parse_caller_cache_ttl(&h, 300), None);

        h.insert("x-tacive-cache-ttl", HeaderValue::from_static("0"));
        assert_eq!(parse_caller_cache_ttl(&h, 300), None);

        h.insert("x-tacive-cache-ttl", HeaderValue::from_static("999"));
        assert_eq!(parse_caller_cache_ttl(&h, 600), Some(300));
        assert_eq!(parse_caller_cache_ttl(&h, 45), Some(45));
        assert_eq!(parse_caller_cache_ttl(&h, 0), None);

        h.insert("x-tacive-cache-ttl", HeaderValue::from_static("30"));
        assert_eq!(parse_caller_cache_ttl(&h, 300), Some(30));
    }

    #[test]
    fn request_and_response_vetoes_match_safety_rules() {
        let h = HeaderMap::new();
        assert!(request_eligible_for_cache(&Method::GET, &h));
        assert!(request_eligible_for_cache(&Method::HEAD, &h));
        assert!(!request_eligible_for_cache(&Method::POST, &h));

        for (name, value) in [
            ("cache-control", "no-store"),
            ("cache-control", "max-age=0"),
            ("pragma", "no-cache"),
            ("range", "bytes=0-10"),
            ("if-none-match", "\"etag\""),
        ] {
            let mut vh = HeaderMap::new();
            vh.insert(
                header::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                HeaderValue::from_static(value),
            );
            assert!(
                !request_eligible_for_cache(&Method::GET, &vh),
                "expected {name}: {value} to bypass cache"
            );
        }

        assert!(response_allows_cache_store(StatusCode::OK, &h));
        assert!(!response_allows_cache_store(
            StatusCode::PARTIAL_CONTENT,
            &h
        ));
        assert!(!response_allows_cache_store(StatusCode::NOT_FOUND, &h));

        for (name, value) in [
            ("set-cookie", "a=1"),
            ("content-range", "bytes 0-1/2"),
            ("vary", "Origin"),
            ("cache-control", "private, max-age=60"),
            ("cache-control", "no-store"),
            ("cache-control", "no-cache"),
        ] {
            let mut rh = HeaderMap::new();
            rh.insert(
                header::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                HeaderValue::from_static(value),
            );
            assert!(
                !response_allows_cache_store(StatusCode::OK, &rh),
                "expected {name}: {value} to veto store"
            );
        }
    }

    #[test]
    fn cache_keys_isolate_callers_without_secrets() {
        let h = HeaderMap::new();
        let alice = CallerIdentity {
            subject: Some("user:alice".to_owned()),
            token_id: Some("tok-1".to_owned()),
            principals: vec!["user:alice".to_owned(), "role:reader".to_owned()],
            ..Default::default()
        };
        let bob = CallerIdentity {
            subject: Some("user:bob".to_owned()),
            token_id: Some("tok-2".to_owned()),
            principals: vec!["user:bob".to_owned(), "role:reader".to_owned()],
            ..Default::default()
        };
        let k_alice =
            build_http_cache_key("src", &Method::GET, "https://api.example/v1/x", &alice, &h);
        let k_bob = build_http_cache_key("src", &Method::GET, "https://api.example/v1/x", &bob, &h);
        assert_ne!(k_alice, k_bob);
        assert_eq!(k_alice.len(), 64);
    }

    #[tokio::test]
    async fn memory_cache_evicts_lru_tracks_bytes_and_invalidates_source() {
        let cache = MemoryResponseCache::with_limits(2, 200, 100);
        let now = now_ms();

        cache
            .put("s1", "k1", sample_entry(b"1234567890", 60, now))
            .await;
        cache
            .put("s1", "k2", sample_entry(b"abcdefghij", 60, now))
            .await;
        // Touch k1 so k2 becomes least-recently-used.
        assert!(cache.get("s1", "k1").await.is_some());

        // Inserting k3 evicts k2.
        cache
            .put("s2", "k3", sample_entry(b"zzzzzzzzzz", 60, now))
            .await;
        assert!(cache.get("s1", "k2").await.is_none());
        assert!(cache.get("s1", "k1").await.is_some());
        assert!(cache.get("s2", "k3").await.is_some());

        // Source invalidation drops only s1.
        cache.invalidate_source("s1").await;
        assert!(cache.get("s1", "k1").await.is_none());
        assert!(cache.get("s2", "k3").await.is_some());

        let (count, bytes) = cache.stats();
        assert_eq!(count, 1);
        assert_eq!(
            bytes,
            "zzzzzzzzzz".len() + "content-type".len() + "application/json".len()
        );
    }

    #[test]
    fn cache_control_matches_parameterized_directives_and_spaced_max_age() {
        let mut req_h = HeaderMap::new();
        req_h.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("max-age = 0"),
        );
        assert!(!request_eligible_for_cache(&Method::GET, &req_h));

        for raw in ["private=\"Set-Cookie\"", "no-cache=\"Authorization\""] {
            let mut resp_h = HeaderMap::new();
            resp_h.insert(header::CACHE_CONTROL, HeaderValue::from_static(raw));
            assert!(
                !response_allows_cache_store(StatusCode::OK, &resp_h),
                "expected `{raw}` to veto store"
            );
        }
    }

    #[tokio::test]
    async fn memory_cache_compacts_lru_on_read_heavy_hits() {
        let cache = MemoryResponseCache::with_limits(8, 4096, 512);
        let now = now_ms();
        cache.put("s1", "hot", sample_entry(b"abc", 60, now)).await;

        for _ in 0..500 {
            assert!(cache.get("s1", "hot").await.is_some());
        }

        let guard = cache.inner.lock().unwrap();
        assert!(guard.lru.len() <= 128, "lru len was {}", guard.lru.len());
    }
}
