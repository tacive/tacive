//! Concurrency limits, rate hints, and RAII slot guards for handlers.

use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use axum::body::{Body, BodyDataStream};
use futures_util::Stream;
use serde::{Deserialize, Serialize};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use uuid::Uuid;

use crate::capacity::CapacityPermit;

/// Internal lease term for in-flight slots.
pub const SLOT_TERM_MS: u64 = 30_000;

/// Heartbeat interval while an upstream call is running.
pub const SLOT_RENEW_INTERVAL_MS: u64 = 10_000;

/// How the RPM limit is adjusted at runtime.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RpmMode {
    #[default]
    Fixed,
    Header,
}

/// Optional AIMD adaptive concurrency settings attached to [`SourceLimitConfig`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct AdaptiveConfig {
    pub min_concurrent: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start_concurrent: Option<u32>,
    pub decrease_factor: f64,
    pub control_interval_ms: u64,
    pub increase_after: u32,
    pub increase_step: u32,
    pub headroom: f64,
    pub probe_after: u32,
}

impl Default for AdaptiveConfig {
    fn default() -> Self {
        Self {
            min_concurrent: 1,
            start_concurrent: None,
            decrease_factor: 0.75,
            control_interval_ms: 1_000,
            increase_after: 3,
            increase_step: 1,
            headroom: 0.9,
            probe_after: 5,
        }
    }
}

/// Per-source concurrency and RPM configuration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SourceLimitConfig {
    pub max_concurrent: u32,
    pub max_queue_depth: u32,
    pub queue_timeout_ms: u64,
    pub lease_ms: u64,
    pub max_rpm: Option<u32>,
    pub rpm_burst: Option<u32>,
    pub rpm_mode: RpmMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adaptive: Option<AdaptiveConfig>,
}

impl Default for SourceLimitConfig {
    fn default() -> Self {
        Self {
            max_concurrent: 10,
            max_queue_depth: 100,
            queue_timeout_ms: 30_000,
            lease_ms: 380_000,
            max_rpm: None,
            rpm_burst: None,
            rpm_mode: RpmMode::Fixed,
            adaptive: None,
        }
    }
}

impl SourceLimitConfig {
    /// Validate concurrency, lease, and adaptive AIMD bounds.
    pub fn validate(&self) -> Result<(), String> {
        if self.max_concurrent < 1 {
            return Err("limits.max_concurrent must be at least 1".to_owned());
        }
        if self.lease_ms < 1_000 {
            return Err("limits.lease_ms must be at least 1000".to_owned());
        }
        if let Some(a) = &self.adaptive {
            if a.min_concurrent < 1 {
                return Err("limits.adaptive.min_concurrent must be at least 1".to_owned());
            }
            if a.min_concurrent > self.max_concurrent {
                return Err(
                    "limits.adaptive.min_concurrent cannot exceed limits.max_concurrent".to_owned(),
                );
            }
            if !a.decrease_factor.is_finite()
                || a.decrease_factor <= 0.0
                || a.decrease_factor >= 1.0
            {
                return Err(
                    "limits.adaptive.decrease_factor must be strictly between 0 and 1".to_owned(),
                );
            }
            if !a.headroom.is_finite() || a.headroom <= 0.0 || a.headroom > 1.0 {
                return Err("limits.adaptive.headroom must be in (0, 1]".to_owned());
            }
            if a.increase_after < 1 {
                return Err("limits.adaptive.increase_after must be at least 1".to_owned());
            }
            if a.increase_step < 1 {
                return Err("limits.adaptive.increase_step must be at least 1".to_owned());
            }
            if a.probe_after < 1 {
                return Err("limits.adaptive.probe_after must be at least 1".to_owned());
            }
        }
        Ok(())
    }
}

/// Per-request admission flags.
#[derive(Debug, Clone, Copy, Default)]
pub struct AdmitOptions {
    pub no_queue: bool,
    pub queue_timeout_ms: Option<u64>,
}

/// Normalized upstream rate-limit hint returned by connectors/providers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct RateHint {
    pub limit_rpm: Option<u32>,
    pub remaining: Option<u32>,
    pub reset_ms: Option<u64>,
}

impl RateHint {
    /// Construct a hint carrying only a target requests-per-minute limit.
    pub fn rpm(limit_rpm: u32) -> Self {
        Self {
            limit_rpm: Some(limit_rpm),
            remaining: None,
            reset_ms: None,
        }
    }
}

/// Feedback reported when releasing a concurrency slot.
#[derive(Debug, Clone, Default)]
pub struct ReleaseOutcome {
    pub status: Option<u16>,
    pub throttled: u32,
    pub rate_hint: Option<RateHint>,
}

/// Point-in-time governor stats surfaced in response headers.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GovernorStats {
    pub remaining_slots: u32,
    pub queue_depth: u32,
    pub effective_limit: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub effective_rpm: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remaining_rpm: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retry_after_ms: Option<u64>,
}

/// Live source governor snapshot for admin/status endpoints.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GovernorSnapshot {
    pub config: SourceLimitConfig,
    pub active: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oldest_active_age_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_expiry_ms: Option<u64>,
    pub queue_depth: u32,
    pub peak: u32,
    pub effective_limit: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub adaptive_safe_max: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub effective_rpm: Option<u32>,
    pub throttle_429: u64,
}

/// Non-blocking slot release hook implemented by the runtime's Governor.
/// Kept synchronous so `SlotGuard::drop` can release even on disconnect/panic.
pub trait SlotReleaser: Send + Sync + 'static {
    fn release(&self, slot_id: Uuid, outcome: Option<ReleaseOutcome>);
}

/// RAII handle representing a held concurrency slot.
///
/// Dropping the guard automatically releases the slot, so client disconnects,
/// early returns, or panics never leak concurrency capacity.
pub struct SlotGuard {
    pub slot_id: Uuid,
    pub queued_ms: u64,
    pub request_deadline: Instant,
    pub stats: GovernorStats,
    releaser: Option<Arc<dyn SlotReleaser>>,
    heartbeat: Option<JoinHandle<()>>,
    pending_outcome: Option<ReleaseOutcome>,
    capacity_permit: Option<CapacityPermit>,
}

impl SlotGuard {
    pub fn new(
        slot_id: Uuid,
        queued_ms: u64,
        request_deadline: Instant,
        stats: GovernorStats,
        releaser: Arc<dyn SlotReleaser>,
        heartbeat: Option<JoinHandle<()>>,
    ) -> Self {
        Self {
            slot_id,
            queued_ms,
            request_deadline,
            stats,
            releaser: Some(releaser),
            heartbeat,
            pending_outcome: None,
            capacity_permit: None,
        }
    }

    /// Attach an org-wide capacity permit so it shares this slot guard's RAII lifetime
    /// and contributes its queue wait time to `queued_ms`.
    pub fn with_capacity_permit(mut self, permit: CapacityPermit) -> Self {
        self.queued_ms = self.queued_ms.saturating_add(permit.queued_ms);
        self.capacity_permit = Some(permit);
        self
    }

    /// Record the upstream outcome to send when the guard is released or its
    /// attached response stream finishes.
    pub fn set_outcome(&mut self, outcome: ReleaseOutcome) {
        self.pending_outcome = Some(outcome);
    }

    /// Immediately release the slot with an explicit outcome.
    pub fn finish(mut self, outcome: ReleaseOutcome) {
        if let Some(hb) = self.heartbeat.take() {
            hb.abort();
        }
        if let Some(releaser) = self.releaser.take() {
            releaser.release(self.slot_id, Some(outcome));
        }
        self.pending_outcome = None;
        drop(self.capacity_permit.take());
    }

    /// Attach this guard to a streaming response body so the slot remains held
    /// until the last byte is sent or the client disconnects.
    pub fn attach_to_body(self, body: Body) -> Body {
        Body::from_stream(HeldStream {
            inner: body.into_data_stream(),
            _guard: self,
        })
    }
}

impl Drop for SlotGuard {
    fn drop(&mut self) {
        if let Some(hb) = self.heartbeat.take() {
            hb.abort();
        }
        if let Some(releaser) = self.releaser.take() {
            releaser.release(self.slot_id, self.pending_outcome.take());
        }
        drop(self.capacity_permit.take());
    }
}

struct HeldStream {
    inner: BodyDataStream,
    _guard: SlotGuard,
}

impl Stream for HeldStream {
    type Item = <BodyDataStream as Stream>::Item;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        Pin::new(&mut self.inner).poll_next(cx)
    }
}
