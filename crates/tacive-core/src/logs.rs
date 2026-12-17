//! Bounded batching access-log sink and live WebSocket telemetry hub.

use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Context as _;
use async_trait::async_trait;
use serde::Serialize;
use tacive_sdk::{
    AccessLogEntry, AccessLogSink, GovernorSnapshot, LogBatchExporter, LogBatcherConfig,
};
use tokio::sync::{broadcast, mpsc, oneshot};

/// Maximum concurrent `/__admin/sources/{id}/live` WebSocket subscribers.
pub const MAX_LIVE_SUBSCRIBERS: usize = 64;

/// Bounded per-broadcast queue size for live WebSocket fan-out.
pub const LIVE_BROADCAST_CAPACITY: usize = 1_024;

/// Bounded in-memory ring buffer size for recent access logs inspected via MCP/admin.
pub const RECENT_LOGS_CAPACITY: usize = 256;

/// Maximum number of access log entries returned by a single log query.
pub const MAX_LOG_QUERY_LIMIT: usize = 500;

/// Maximum JSONL lines scanned in reverse per query to bound read latency.
const MAX_SCAN_LINES: usize = 50_000;

/// Filter criteria shared between persisted JSONL queries and the in-memory ring buffer.
#[derive(Debug, Clone, Default)]
pub struct LogQueryFilter {
    pub source: Option<String>,
    pub status: Option<String>,
    pub method: Option<String>,
    pub error: Option<String>,
    pub q: Option<String>,
}

impl LogQueryFilter {
    pub fn matches(&self, entry: &AccessLogEntry) -> bool {
        if let Some(src) = self
            .source
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && entry.source_id != src
        {
            return false;
        }
        if let Some(st) = self
            .status
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let matched = match st.to_ascii_lowercase().as_str() {
                "2xx" => (200..300).contains(&entry.status),
                "3xx" => (300..400).contains(&entry.status),
                "4xx" => (400..500).contains(&entry.status),
                "5xx" => (500..600).contains(&entry.status),
                exact => exact
                    .parse::<u16>()
                    .map(|code| entry.status == code)
                    .unwrap_or(false),
            };
            if !matched {
                return false;
            }
        }
        if let Some(m) = self
            .method
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && !entry.method.eq_ignore_ascii_case(m)
        {
            return false;
        }
        if let Some(err) = self
            .error
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && entry.error.as_deref() != Some(err)
        {
            return false;
        }
        if let Some(q) = self
            .q
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
        {
            let path_hit = entry.path.to_ascii_lowercase().contains(&q);
            let src_hit = entry.source_id.to_ascii_lowercase().contains(&q);
            let sub_hit = entry
                .subject
                .as_deref()
                .is_some_and(|s| s.to_ascii_lowercase().contains(&q));
            let err_hit = entry
                .error
                .as_deref()
                .is_some_and(|e| e.to_ascii_lowercase().contains(&q));
            if !(path_hit || src_hit || sub_hit || err_hit) {
                return false;
            }
        }
        true
    }
}

/// Direct synchronous stdout JSONL log sink (primarily for simple local tests/scripts).
pub struct StdoutAccessLogSink;

impl AccessLogSink for StdoutAccessLogSink {
    fn log(&self, entry: &AccessLogEntry) {
        if let Ok(line) = serde_json::to_string(entry) {
            println!("{line}");
        }
    }
}

/// Direct synchronous stderr JSONL log sink (used by `tacive mcp serve --standalone`
/// so access logs never corrupt JSON-RPC framing on stdout).
pub struct StderrAccessLogSink;

impl AccessLogSink for StderrAccessLogSink {
    fn log(&self, entry: &AccessLogEntry) {
        if let Ok(line) = serde_json::to_string(entry) {
            eprintln!("{line}");
        }
    }
}

/// In-memory log sink retaining serialized JSON entries for inspection in tests.
#[derive(Default)]
pub struct MemoryAccessLogSink {
    entries: std::sync::Mutex<Vec<String>>,
}

impl MemoryAccessLogSink {
    pub fn snapshot(&self) -> Vec<serde_json::Value> {
        self.entries
            .lock()
            .unwrap()
            .iter()
            .filter_map(|s| serde_json::from_str(s).ok())
            .collect()
    }
}

impl AccessLogSink for MemoryAccessLogSink {
    fn log(&self, entry: &AccessLogEntry) {
        if let Ok(line) = serde_json::to_string(entry) {
            self.entries.lock().unwrap().push(line);
        }
    }
}

/// Async exporter that formats batched access logs into JSONL on a blocking pool thread.
pub struct StdoutJsonlExporter;

fn format_jsonl_batch(batch: &[AccessLogEntry]) -> Result<String, String> {
    let mut buf = String::with_capacity(batch.len() * 192);
    for entry in batch {
        let line = serde_json::to_string(entry).map_err(|e| e.to_string())?;
        buf.push_str(&line);
        buf.push('\n');
    }
    Ok(buf)
}

#[async_trait]
impl LogBatchExporter for StdoutJsonlExporter {
    async fn export_batch(&self, batch: Vec<AccessLogEntry>) -> Result<(), String> {
        if batch.is_empty() {
            return Ok(());
        }
        let buf = format_jsonl_batch(&batch)?;
        tokio::task::spawn_blocking(move || {
            let mut stdout = std::io::stdout().lock();
            stdout
                .write_all(buf.as_bytes())
                .map_err(|e| e.to_string())?;
            stdout.flush().map_err(|e| e.to_string())
        })
        .await
        .map_err(|e| format!("stdout log task failed: {e}"))?
    }
}

/// No-op async exporter used when stdout and file persistence are both disabled.
pub struct NoopJsonlExporter;

#[async_trait]
impl LogBatchExporter for NoopJsonlExporter {
    async fn export_batch(&self, _batch: Vec<AccessLogEntry>) -> Result<(), String> {
        Ok(())
    }
}

fn open_private_log_file(path: &Path, truncate: bool) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.create(true).write(true);
    if truncate {
        opts.truncate(true);
    } else {
        opts.append(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(file)
}

/// Persistent size-rotating JSONL store for [`AccessLogEntry`] records.
pub struct RotatingJsonlLogStore {
    path: PathBuf,
    max_file_bytes: u64,
    max_files: usize,
    write_lock: Mutex<()>,
}

impl RotatingJsonlLogStore {
    /// Open or initialize the rotating JSONL log file (`0600` on Unix) and create parent dirs.
    pub fn open(
        path: impl Into<PathBuf>,
        max_file_bytes: u64,
        max_files: usize,
    ) -> anyhow::Result<Self> {
        let path = path.into();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .with_context(|| format!("creating log directory {}", parent.display()))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
            }
        }
        let _file = open_private_log_file(&path, false)
            .with_context(|| format!("opening access log file {}", path.display()))?;
        Ok(Self {
            path,
            max_file_bytes: max_file_bytes.max(1_024),
            max_files: max_files.clamp(1, 50),
            write_lock: Mutex::new(()),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn max_file_bytes(&self) -> u64 {
        self.max_file_bytes
    }

    pub fn max_files(&self) -> usize {
        self.max_files
    }

    fn rotated_path(&self, index: usize) -> PathBuf {
        if index == 0 {
            self.path.clone()
        } else {
            PathBuf::from(format!("{}.{index}", self.path.display()))
        }
    }

    /// Append formatted JSONL bytes to the active log file, rotating files as needed.
    pub fn append_jsonl_bytes_sync(&self, bytes: &[u8]) -> Result<(), String> {
        if bytes.is_empty() {
            return Ok(());
        }
        let _guard = self
            .write_lock
            .lock()
            .map_err(|_| "log store lock poisoned".to_owned())?;

        let current_size = fs::metadata(&self.path).map(|m| m.len()).unwrap_or(0);
        let mut truncate_active = false;
        if current_size > 0 && current_size.saturating_add(bytes.len() as u64) > self.max_file_bytes
        {
            if self.max_files <= 1 {
                truncate_active = true;
            } else {
                let oldest = self.rotated_path(self.max_files - 1);
                if let Err(err) = fs::remove_file(&oldest)
                    && err.kind() != std::io::ErrorKind::NotFound
                {
                    return Err(format!("removing rotated log {}: {err}", oldest.display()));
                }
                for idx in (1..self.max_files - 1).rev() {
                    let src = self.rotated_path(idx);
                    if src.exists() {
                        let dst = self.rotated_path(idx + 1);
                        fs::rename(&src, &dst).map_err(|err| {
                            format!("rotating log {} -> {}: {err}", src.display(), dst.display())
                        })?;
                    }
                }
                if self.path.exists() {
                    let first_backup = self.rotated_path(1);
                    fs::rename(&self.path, &first_backup).map_err(|err| {
                        format!(
                            "rotating active log {} -> {}: {err}",
                            self.path.display(),
                            first_backup.display()
                        )
                    })?;
                }
            }
        }

        let mut file = open_private_log_file(&self.path, truncate_active)
            .map_err(|err| format!("opening log file {}: {err}", self.path.display()))?;
        file.write_all(bytes)
            .map_err(|err| format!("writing log file {}: {err}", self.path.display()))?;
        file.flush()
            .map_err(|err| format!("flushing log file {}: {err}", self.path.display()))
    }

    /// Scan rotated JSONL files newest-first, returning up to `limit` matching entries.
    pub fn query_sync(&self, filter: &LogQueryFilter, limit: usize) -> Vec<AccessLogEntry> {
        let limit = limit.clamp(1, MAX_LOG_QUERY_LIMIT);
        let mut out = Vec::with_capacity(limit.min(64));
        let mut scanned = 0usize;

        for idx in 0..self.max_files {
            let file_path = self.rotated_path(idx);
            let Ok(content) = fs::read_to_string(&file_path) else {
                continue;
            };
            for line in content.lines().rev() {
                scanned += 1;
                if scanned > MAX_SCAN_LINES {
                    return out;
                }
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let Ok(entry) = serde_json::from_str::<AccessLogEntry>(trimmed) else {
                    continue;
                };
                if filter.matches(&entry) {
                    out.push(entry);
                    if out.len() >= limit {
                        return out;
                    }
                }
            }
        }
        out
    }

    /// Async wrapper running [`Self::query_sync`] on a blocking pool thread.
    pub async fn query(
        self: &Arc<Self>,
        filter: LogQueryFilter,
        limit: usize,
    ) -> Vec<AccessLogEntry> {
        let store = Arc::clone(self);
        tokio::task::spawn_blocking(move || store.query_sync(&filter, limit))
            .await
            .unwrap_or_default()
    }
}

/// Async batch exporter persisting JSONL records to [`RotatingJsonlLogStore`] and optionally stdout.
pub struct RotatingFileJsonlExporter {
    store: Arc<RotatingJsonlLogStore>,
    also_stdout: bool,
}

impl RotatingFileJsonlExporter {
    pub fn new(store: Arc<RotatingJsonlLogStore>, also_stdout: bool) -> Self {
        Self { store, also_stdout }
    }
}

#[async_trait]
impl LogBatchExporter for RotatingFileJsonlExporter {
    async fn export_batch(&self, batch: Vec<AccessLogEntry>) -> Result<(), String> {
        if batch.is_empty() {
            return Ok(());
        }
        let buf = format_jsonl_batch(&batch)?;
        let store = Arc::clone(&self.store);
        let also_stdout = self.also_stdout;
        tokio::task::spawn_blocking(move || {
            store.append_jsonl_bytes_sync(buf.as_bytes())?;
            if also_stdout {
                let mut stdout = std::io::stdout().lock();
                stdout
                    .write_all(buf.as_bytes())
                    .map_err(|e| e.to_string())?;
                stdout.flush().map_err(|e| e.to_string())?;
            }
            Ok(())
        })
        .await
        .map_err(|e| format!("file log task failed: {e}"))?
    }
}

/// Runtime counters reported by [`BatchingLogSink::stats`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BatchingLogStats {
    pub enqueued: u64,
    pub exported: u64,
    pub dropped: u64,
    pub export_errors: u64,
}

#[derive(Default)]
struct BatchCounters {
    enqueued: AtomicU64,
    exported: AtomicU64,
    dropped: AtomicU64,
    export_errors: AtomicU64,
}

enum BatchCmd {
    Entry(Box<AccessLogEntry>),
    Flush(oneshot::Sender<()>),
}

/// Non-blocking bounded `mpsc` [`AccessLogSink`] flushing batches in the background.
pub struct BatchingLogSink {
    tx: mpsc::Sender<BatchCmd>,
    counters: Arc<BatchCounters>,
}

impl BatchingLogSink {
    pub fn spawn(exporter: Arc<dyn LogBatchExporter>, config: LogBatcherConfig) -> Self {
        let cap = config.channel_capacity.max(1);
        let max_batch = config.max_batch_size.max(1);
        let interval_ms = config.flush_interval_ms.max(10);
        let (tx, rx) = mpsc::channel(cap);
        let counters = Arc::new(BatchCounters::default());
        tokio::spawn(run_batch_worker(
            rx,
            exporter,
            max_batch,
            interval_ms,
            Arc::clone(&counters),
        ));
        Self { tx, counters }
    }

    pub fn stats(&self) -> BatchingLogStats {
        BatchingLogStats {
            enqueued: self.counters.enqueued.load(Ordering::Relaxed),
            exported: self.counters.exported.load(Ordering::Relaxed),
            dropped: self.counters.dropped.load(Ordering::Relaxed),
            export_errors: self.counters.export_errors.load(Ordering::Relaxed),
        }
    }

    /// Wait until all currently queued log entries have been flushed to the exporter.
    pub async fn flush(&self) {
        let (reply_tx, reply_rx) = oneshot::channel();
        if self.tx.send(BatchCmd::Flush(reply_tx)).await.is_ok() {
            let _ = reply_rx.await;
        }
    }
}

impl AccessLogSink for BatchingLogSink {
    fn log(&self, entry: &AccessLogEntry) {
        match self.tx.try_send(BatchCmd::Entry(Box::new(entry.clone()))) {
            Ok(()) => {
                self.counters.enqueued.fetch_add(1, Ordering::Relaxed);
            }
            Err(_) => {
                let dropped = self.counters.dropped.fetch_add(1, Ordering::Relaxed) + 1;
                if dropped == 1 || dropped.is_multiple_of(1_000) {
                    eprintln!("warning: access log channel saturated; dropped {dropped} entries");
                }
            }
        }
    }
}

async fn run_batch_worker(
    mut rx: mpsc::Receiver<BatchCmd>,
    exporter: Arc<dyn LogBatchExporter>,
    max_batch: usize,
    interval_ms: u64,
    counters: Arc<BatchCounters>,
) {
    let mut buf = Vec::with_capacity(max_batch);
    let mut ticker = tokio::time::interval(Duration::from_millis(interval_ms));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ticker.tick().await;

    loop {
        tokio::select! {
            maybe_cmd = rx.recv() => {
                let Some(cmd) = maybe_cmd else {
                    if !buf.is_empty() {
                        export_chunk(&exporter, &counters, std::mem::take(&mut buf)).await;
                    }
                    return;
                };
                match cmd {
                    BatchCmd::Entry(entry) => {
                        buf.push(*entry);
                        if buf.len() >= max_batch {
                            export_chunk(&exporter, &counters, std::mem::take(&mut buf)).await;
                        }
                    }
                    BatchCmd::Flush(reply) => {
                        let mut extra_flushes = Vec::new();
                        while let Ok(pending) = rx.try_recv() {
                            match pending {
                                BatchCmd::Entry(entry) => {
                                    buf.push(*entry);
                                    if buf.len() >= max_batch {
                                        export_chunk(&exporter, &counters, std::mem::take(&mut buf)).await;
                                    }
                                }
                                BatchCmd::Flush(ch) => extra_flushes.push(ch),
                            }
                        }
                        if !buf.is_empty() {
                            export_chunk(&exporter, &counters, std::mem::take(&mut buf)).await;
                        }
                        let _ = reply.send(());
                        for ch in extra_flushes {
                            let _ = ch.send(());
                        }
                    }
                }
            }
            _ = ticker.tick() => {
                if !buf.is_empty() {
                    export_chunk(&exporter, &counters, std::mem::take(&mut buf)).await;
                }
            }
        }
    }
}

async fn export_chunk(
    exporter: &Arc<dyn LogBatchExporter>,
    counters: &BatchCounters,
    batch: Vec<AccessLogEntry>,
) {
    let count = batch.len() as u64;
    match exporter.export_batch(batch).await {
        Ok(()) => {
            counters.exported.fetch_add(count, Ordering::Relaxed);
        }
        Err(err) => {
            let errs = counters.export_errors.fetch_add(1, Ordering::Relaxed) + 1;
            eprintln!("warning: access log batch export failed ({errs}): {err}");
        }
    }
}

/// Real-time telemetry frame streamed over `/__admin/sources/{id}/live`.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum LiveEvent {
    AccessLog {
        entry: AccessLogEntry,
    },
    Snapshot {
        #[serde(rename = "sourceId")]
        source_id: String,
        snapshot: GovernorSnapshot,
    },
    Lagged {
        skipped: u64,
    },
}

/// Bounded broadcast hub fanning out live access logs to connected WebSocket dashboards
/// and buffering the most recent entries in memory.
pub struct LiveMetricsHub {
    tx: broadcast::Sender<LiveEvent>,
    active_subscribers: Arc<AtomicUsize>,
    max_subscribers: usize,
    recent: Mutex<VecDeque<AccessLogEntry>>,
}

/// RAII WebSocket subscription slot releasing its subscriber count on `Drop`.
pub struct LiveSubscription {
    rx: broadcast::Receiver<LiveEvent>,
    active_subscribers: Arc<AtomicUsize>,
}

impl LiveSubscription {
    pub async fn recv(&mut self) -> Result<LiveEvent, broadcast::error::RecvError> {
        self.rx.recv().await
    }
}

impl Drop for LiveSubscription {
    fn drop(&mut self) {
        self.active_subscribers.fetch_sub(1, Ordering::AcqRel);
    }
}

impl LiveMetricsHub {
    pub fn new() -> Self {
        Self::with_max_subscribers(MAX_LIVE_SUBSCRIBERS)
    }

    pub fn with_max_subscribers(max_subscribers: usize) -> Self {
        let (tx, _rx) = broadcast::channel(LIVE_BROADCAST_CAPACITY);
        Self {
            tx,
            active_subscribers: Arc::new(AtomicUsize::new(0)),
            max_subscribers,
            recent: Mutex::new(VecDeque::with_capacity(RECENT_LOGS_CAPACITY)),
        }
    }

    /// Returns `true` when at least one subscriber is actively connected.
    pub fn has_subscribers(&self) -> bool {
        self.tx.receiver_count() > 0
    }

    pub fn active_subscribers(&self) -> usize {
        self.active_subscribers.load(Ordering::Acquire)
    }

    pub fn publish_access_log(&self, entry: AccessLogEntry) {
        if let Ok(mut buf) = self.recent.lock() {
            while buf.len() >= RECENT_LOGS_CAPACITY {
                buf.pop_front();
            }
            buf.push_back(entry.clone());
        }
        if self.has_subscribers() {
            let _ = self.tx.send(LiveEvent::AccessLog { entry });
        }
    }

    /// Seed initial entries (provided newest-first) into the in-memory ring buffer.
    pub fn seed_recent(&self, entries_newest_first: Vec<AccessLogEntry>) {
        if let Ok(mut buf) = self.recent.lock() {
            for entry in entries_newest_first
                .into_iter()
                .take(RECENT_LOGS_CAPACITY)
                .rev()
            {
                while buf.len() >= RECENT_LOGS_CAPACITY {
                    buf.pop_front();
                }
                buf.push_back(entry);
            }
        }
    }

    /// Search buffered recent access logs newest-first with full filter support.
    pub fn search_recent(&self, filter: &LogQueryFilter, limit: usize) -> Vec<AccessLogEntry> {
        let limit = limit.clamp(1, RECENT_LOGS_CAPACITY);
        let Ok(buf) = self.recent.lock() else {
            return Vec::new();
        };
        buf.iter()
            .rev()
            .filter(|entry| filter.matches(entry))
            .take(limit)
            .cloned()
            .collect()
    }

    /// Return recent buffered access logs newest-first, optionally filtered by `source_id`.
    pub fn recent_logs(&self, source_filter: Option<&str>, limit: usize) -> Vec<AccessLogEntry> {
        let filter = LogQueryFilter {
            source: source_filter.map(str::to_owned),
            ..Default::default()
        };
        self.search_recent(&filter, limit)
    }

    pub fn try_subscribe(&self) -> Option<LiveSubscription> {
        loop {
            let cur = self.active_subscribers.load(Ordering::Acquire);
            if cur >= self.max_subscribers {
                return None;
            }
            if self
                .active_subscribers
                .compare_exchange(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Some(LiveSubscription {
                    rx: self.tx.subscribe(),
                    active_subscribers: Arc::clone(&self.active_subscribers),
                });
            }
        }
    }
}

impl Default for LiveMetricsHub {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::borrow::Cow;
    use std::sync::Mutex;
    use tokio::sync::Notify;

    #[derive(Default)]
    struct RecordingExporter {
        batches: Mutex<Vec<Vec<AccessLogEntry>>>,
        fail_next: AtomicUsize,
        gate_active: std::sync::atomic::AtomicBool,
        gate: Notify,
    }

    #[async_trait]
    impl LogBatchExporter for RecordingExporter {
        async fn export_batch(&self, batch: Vec<AccessLogEntry>) -> Result<(), String> {
            loop {
                let notified = self.gate.notified();
                if !self.gate_active.load(Ordering::Acquire) {
                    break;
                }
                notified.await;
            }
            if self
                .fail_next
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |v| {
                    if v > 0 { Some(v - 1) } else { None }
                })
                .is_ok()
            {
                return Err("simulated export outage".to_owned());
            }
            self.batches.lock().unwrap().push(batch);
            Ok(())
        }
    }

    fn sample_entry(seq: u64) -> AccessLogEntry {
        AccessLogEntry {
            ts_ms: seq,
            source_id: "src".to_owned(),
            request_kind: Cow::Borrowed("proxy"),
            method: "GET".to_owned(),
            path: format!("/{seq}"),
            status: 200,
            subject: None,
            token_id: None,
            error: None,
            total_ms: 1,
            attrs: serde_json::Map::new(),
        }
    }

    #[tokio::test]
    async fn batch_sink_flushes_by_size_interval_and_recovers_from_errors() {
        let exporter = Arc::new(RecordingExporter::default());
        exporter.fail_next.store(1, Ordering::SeqCst);
        let sink = BatchingLogSink::spawn(
            exporter.clone(),
            LogBatcherConfig {
                channel_capacity: 64,
                max_batch_size: 2,
                flush_interval_ms: 30,
                ..Default::default()
            },
        );

        // First 2 entries hit max_batch_size (triggers simulated failure).
        sink.log(&sample_entry(1));
        sink.log(&sample_entry(2));
        sink.flush().await;
        assert_eq!(sink.stats().export_errors, 1);

        // 3rd entry waits for timer flush and succeeds cleanly.
        sink.log(&sample_entry(3));
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if !exporter.batches.lock().unwrap().is_empty() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("timer flush should export 3rd entry");
        sink.flush().await;

        let stats = sink.stats();
        assert_eq!(stats.enqueued, 3);
        assert_eq!(stats.exported, 1);
        assert_eq!(stats.dropped, 0);
        let batches = exporter.batches.lock().unwrap();
        assert_eq!(batches.len(), 1);
        assert_eq!(batches[0][0].ts_ms, 3);
    }

    #[tokio::test]
    async fn batch_sink_drops_under_saturation_without_blocking_callers() {
        let exporter = Arc::new(RecordingExporter {
            gate_active: std::sync::atomic::AtomicBool::new(true),
            ..Default::default()
        });
        let sink = BatchingLogSink::spawn(
            exporter.clone(),
            LogBatcherConfig {
                channel_capacity: 2,
                max_batch_size: 1,
                flush_interval_ms: 100,
                ..Default::default()
            },
        );

        for i in 0..20 {
            sink.log(&sample_entry(i));
            tokio::task::yield_now().await;
        }

        let stats = sink.stats();
        assert!(stats.dropped > 0, "expected saturated channel drops");
        assert!(stats.enqueued <= 3);

        exporter.gate_active.store(false, Ordering::Release);
        exporter.gate.notify_waiters();
        sink.flush().await;
    }

    #[test]
    fn live_hub_enforces_subscriber_cap_and_decrements_on_drop() {
        let hub = LiveMetricsHub::with_max_subscribers(2);
        assert!(!hub.has_subscribers());

        let s1 = hub.try_subscribe().expect("first subscriber");
        let s2 = hub.try_subscribe().expect("second subscriber");
        assert_eq!(hub.active_subscribers(), 2);
        assert!(hub.has_subscribers());
        assert!(hub.try_subscribe().is_none());

        drop(s1);
        assert_eq!(hub.active_subscribers(), 1);
        let s3 = hub.try_subscribe().expect("reopened slot");
        assert_eq!(hub.active_subscribers(), 2);
        drop(s2);
        drop(s3);
        assert_eq!(hub.active_subscribers(), 0);
        assert!(!hub.has_subscribers());
    }

    #[test]
    fn log_batcher_config_validates_file_rotation_bounds() {
        let empty_path = LogBatcherConfig {
            file_path: Some("   ".to_owned()),
            ..Default::default()
        };
        assert!(empty_path.validate().is_err());

        let small_bytes = LogBatcherConfig {
            max_file_bytes: 512,
            ..Default::default()
        };
        assert!(small_bytes.validate().is_err());

        let zero_files = LogBatcherConfig {
            max_files: 0,
            ..Default::default()
        };
        assert!(zero_files.validate().is_err());

        let too_many_files = LogBatcherConfig {
            max_files: 51,
            ..Default::default()
        };
        assert!(too_many_files.validate().is_err());

        let ok = LogBatcherConfig {
            file_path: Some("./.tacive-logs/access.jsonl".to_owned()),
            stdout: false,
            max_file_bytes: 2048,
            max_files: 5,
            ..Default::default()
        };
        assert!(ok.validate().is_ok());
    }

    #[test]
    fn rotating_jsonl_store_rotates_bounds_files_skips_corrupt_lines_and_filters() {
        let dir = std::env::temp_dir().join(format!(
            "tacive_rot_logs_test_{}_{}",
            std::process::id(),
            crate::governor::now_ms()
        ));
        let log_path = dir.join("access.jsonl");
        let store = RotatingJsonlLogStore::open(&log_path, 1_024, 3).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&log_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Append several entries that trigger multiple rotations (> 1 KiB per batch).
        let mut batch = Vec::new();
        for seq in 1u64..=30 {
            let mut e = sample_entry(seq);
            e.source_id = if seq.is_multiple_of(2) {
                "billing".to_owned()
            } else {
                "orders".to_owned()
            };
            e.method = if seq % 5 == 0 { "POST" } else { "GET" }.to_owned();
            e.path = format!("/v1/items/{seq}/{}", "x".repeat(120));
            if seq == 27 {
                e.status = 403;
                e.error = Some(Cow::Borrowed("policy_denied"));
            } else if seq == 28 {
                e.status = 502;
                e.error = Some(Cow::Borrowed("upstream_error"));
            }
            batch.push(e);
            if batch.len() == 6 {
                let bytes = format_jsonl_batch(&batch).unwrap();
                store.append_jsonl_bytes_sync(bytes.as_bytes()).unwrap();
                batch.clear();
            }
        }

        // Only active + .1 + .2 (max_files = 3) should exist; .3 must never remain.
        assert!(log_path.exists());
        assert!(dir.join("access.jsonl.1").exists());
        assert!(dir.join("access.jsonl.2").exists());
        assert!(!dir.join("access.jsonl.3").exists());

        // Inject a malformed line into the active file and ensure queries skip it cleanly.
        store.append_jsonl_bytes_sync(b"{not-valid-json\n").unwrap();

        let all = store.query_sync(&LogQueryFilter::default(), 50);
        assert!(all.len() >= 10, "expected entries across rotated files");
        // Strictly newest-first descending ts_ms.
        assert!(all.windows(2).all(|w| w[0].ts_ms > w[1].ts_ms));

        let err_4xx = store.query_sync(
            &LogQueryFilter {
                status: Some("4xx".to_owned()),
                error: Some("policy_denied".to_owned()),
                ..Default::default()
            },
            20,
        );
        assert_eq!(err_4xx.len(), 1);
        assert_eq!(err_4xx[0].ts_ms, 27);

        let search_post = store.query_sync(
            &LogQueryFilter {
                source: Some("orders".to_owned()),
                method: Some("post".to_owned()),
                q: Some("/items/25/".to_owned()),
                ..Default::default()
            },
            20,
        );
        assert_eq!(search_post.len(), 1);
        assert_eq!(search_post[0].ts_ms, 25);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
