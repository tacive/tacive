//! Org-level shared concurrency groups (`floor` + `float`) and pluggable coordinator trait.

use std::sync::Arc;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::governor::AdmitOptions;
use crate::handler::HandlerError;

/// Configuration for a shared concurrency pool (`capacity_group`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct CapacityGroupConfig {
    pub max_concurrent: u32,
    pub max_queue_depth: u32,
    pub queue_timeout_ms: u64,
}

impl Default for CapacityGroupConfig {
    fn default() -> Self {
        Self {
            max_concurrent: 10,
            max_queue_depth: 200,
            queue_timeout_ms: 30_000,
        }
    }
}

impl CapacityGroupConfig {
    /// Validate capacity group bounds.
    pub fn validate(&self) -> Result<(), String> {
        if self.max_concurrent < 1 {
            return Err("capacity_group.max_concurrent must be at least 1".to_owned());
        }
        if self.queue_timeout_ms < 1 {
            return Err("capacity_group.queue_timeout_ms must be at least 1".to_owned());
        }
        Ok(())
    }
}

/// Per-source membership settings inside a [`CapacityGroupConfig`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceCapacityConfig {
    pub group: String,
    #[serde(default)]
    pub floor: u32,
}

/// Whether an admitted request consumed the member's guaranteed floor or the shared float pool.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapacitySeatKind {
    Floor,
    Float,
}

/// Synchronous release hook invoked when a [`CapacityPermit`] is dropped.
pub trait CapacityPermitReleaser: Send + Sync + 'static {
    fn release(&self, group_id: &str, source_id: &str, seat_kind: CapacitySeatKind);
}

/// RAII lease representing one occupied seat in a shared capacity group.
pub struct CapacityPermit {
    pub group_id: String,
    pub source_id: String,
    pub seat_kind: CapacitySeatKind,
    pub queued_ms: u64,
    releaser: Option<Arc<dyn CapacityPermitReleaser>>,
}

impl CapacityPermit {
    pub fn new(
        group_id: impl Into<String>,
        source_id: impl Into<String>,
        seat_kind: CapacitySeatKind,
        queued_ms: u64,
        releaser: Arc<dyn CapacityPermitReleaser>,
    ) -> Self {
        Self {
            group_id: group_id.into(),
            source_id: source_id.into(),
            seat_kind,
            queued_ms,
            releaser: Some(releaser),
        }
    }

    /// Prevent `Drop` from calling [`CapacityPermitReleaser::release`] (used when an unsent
    /// permit is reclaimed while already holding the coordinator lock).
    pub fn disarm(&mut self) {
        self.releaser = None;
    }
}

impl Drop for CapacityPermit {
    fn drop(&mut self) {
        if let Some(releaser) = self.releaser.take() {
            releaser.release(&self.group_id, &self.source_id, self.seat_kind);
        }
    }
}

impl std::fmt::Debug for CapacityPermit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CapacityPermit")
            .field("group_id", &self.group_id)
            .field("source_id", &self.source_id)
            .field("seat_kind", &self.seat_kind)
            .field("queued_ms", &self.queued_ms)
            .field("armed", &self.releaser.is_some())
            .finish()
    }
}

/// Per-member seat usage inside a [`CapacityGroupSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CapacityMemberSnapshot {
    pub source_id: String,
    pub floor: u32,
    pub active_floor: u32,
    pub active_float: u32,
    pub active_total: u32,
}

/// Live inspection snapshot of one shared capacity group.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CapacityGroupSnapshot {
    pub group_id: String,
    pub config: CapacityGroupConfig,
    pub reserved_floors: u32,
    pub float_capacity: u32,
    pub active_floor: u32,
    pub active_float: u32,
    pub active_total: u32,
    pub queue_depth: u32,
    pub members: Vec<CapacityMemberSnapshot>,
}

/// Pluggable coordinator enforcing org-wide concurrency ceilings and per-source floor guarantees.
#[async_trait]
pub trait CapacityCoordinator: Send + Sync + 'static {
    async fn upsert_group(
        &self,
        group_id: &str,
        config: CapacityGroupConfig,
    ) -> Result<CapacityGroupSnapshot, HandlerError>;

    async fn delete_group(&self, group_id: &str) -> Result<bool, HandlerError>;

    async fn register_member(
        &self,
        group_id: &str,
        source_id: &str,
        floor: u32,
    ) -> Result<(), HandlerError>;

    async fn unregister_member(&self, group_id: &str, source_id: &str);

    async fn acquire(
        &self,
        group_id: &str,
        source_id: &str,
        opts: AdmitOptions,
    ) -> Result<CapacityPermit, HandlerError>;

    async fn snapshot(&self, group_id: &str) -> Option<CapacityGroupSnapshot>;

    async fn list_snapshots(&self) -> Vec<CapacityGroupSnapshot>;
}
