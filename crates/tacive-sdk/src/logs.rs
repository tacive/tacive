//! Structured access log records, batch exporter trait, and backpressure configuration.

use std::borrow::Cow;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

/// Guaranteed structured access log entry emitted by the platform envelope.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccessLogEntry {
    pub ts_ms: u64,
    pub source_id: String,
    pub request_kind: Cow<'static, str>,
    pub method: String,
    pub path: String,
    pub status: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<Cow<'static, str>>,
    pub total_ms: u64,
    #[serde(default, skip_serializing_if = "serde_json::Map::is_empty")]
    pub attrs: serde_json::Map<String, serde_json::Value>,
}

/// Destination for guaranteed access log records.
pub trait AccessLogSink: Send + Sync + 'static {
    fn log(&self, entry: &AccessLogEntry);
}

fn default_logs_stdout() -> bool {
    true
}

fn default_max_file_bytes() -> u64 {
    10 * 1024 * 1024
}

fn default_max_files() -> usize {
    5
}

/// Configuration for the bounded background [`AccessLogSink`] batcher and optional rotating file store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LogBatcherConfig {
    pub channel_capacity: usize,
    pub max_batch_size: usize,
    pub flush_interval_ms: u64,
    pub file_path: Option<String>,
    #[serde(default = "default_logs_stdout")]
    pub stdout: bool,
    #[serde(default = "default_max_file_bytes")]
    pub max_file_bytes: u64,
    #[serde(default = "default_max_files")]
    pub max_files: usize,
}

impl Default for LogBatcherConfig {
    fn default() -> Self {
        Self {
            channel_capacity: 8_192,
            max_batch_size: 100,
            flush_interval_ms: 1_000,
            file_path: None,
            stdout: default_logs_stdout(),
            max_file_bytes: default_max_file_bytes(),
            max_files: default_max_files(),
        }
    }
}

impl LogBatcherConfig {
    /// Validate log batcher queue/flush and file rotation bounds.
    pub fn validate(&self) -> Result<(), String> {
        if self.channel_capacity < 1 {
            return Err("logs.channel_capacity must be at least 1".to_owned());
        }
        if self.max_batch_size < 1 {
            return Err("logs.max_batch_size must be at least 1".to_owned());
        }
        if self.flush_interval_ms < 10 {
            return Err("logs.flush_interval_ms must be at least 10".to_owned());
        }
        if let Some(fp) = &self.file_path
            && fp.trim().is_empty()
        {
            return Err("logs.file_path cannot be empty".to_owned());
        }
        if self.max_file_bytes < 1_024 {
            return Err("logs.max_file_bytes must be at least 1024".to_owned());
        }
        if !(1..=50).contains(&self.max_files) {
            return Err("logs.max_files must be between 1 and 50".to_owned());
        }
        Ok(())
    }
}

/// Pluggable async destination for batched [`AccessLogEntry`] exports.
#[async_trait]
pub trait LogBatchExporter: Send + Sync + 'static {
    async fn export_batch(&self, batch: Vec<AccessLogEntry>) -> Result<(), String>;
}
