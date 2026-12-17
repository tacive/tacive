//! In-process org-level capacity coordinator (`floor` + shared `float` pool).

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use async_trait::async_trait;
use http::StatusCode;
use tacive_sdk::{
    AdmitOptions, CapacityCoordinator, CapacityGroupConfig, CapacityGroupSnapshot,
    CapacityMemberSnapshot, CapacityPermit, CapacityPermitReleaser, CapacitySeatKind, HandlerError,
};
use tokio::sync::oneshot;

use crate::governor::now_ms;

/// Single-node Tokio implementation of [`CapacityCoordinator`].
#[derive(Clone)]
pub struct MemoryCapacityCoordinator {
    inner: Arc<CoordinatorInner>,
}

struct CoordinatorInner {
    state: Mutex<CoordinatorState>,
    self_weak: Weak<Self>,
}

#[derive(Default)]
struct CoordinatorState {
    groups: BTreeMap<String, GroupState>,
}

struct GroupState {
    config: CapacityGroupConfig,
    members: BTreeMap<String, MemberState>,
    active_float: u32,
    waiters: VecDeque<Waiter>,
    next_waiter_id: u64,
}

#[derive(Debug, Default, Clone)]
struct MemberState {
    floor: u32,
    active_floor: u32,
    active_float: u32,
    removed: bool,
}

struct Waiter {
    id: u64,
    source_id: String,
    enqueued_ms: u64,
    tx: oneshot::Sender<CapacityPermit>,
}

struct WaiterGuard {
    inner: Arc<CoordinatorInner>,
    group_id: String,
    waiter_id: u64,
    active: bool,
}

impl WaiterGuard {
    fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for WaiterGuard {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        let mut guard = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(group) = guard.groups.get_mut(&self.group_id) {
            group.waiters.retain(|w| w.id != self.waiter_id);
        }
    }
}

impl MemoryCapacityCoordinator {
    pub fn new() -> Self {
        Self {
            inner: Arc::new_cyclic(|me| CoordinatorInner {
                state: Mutex::new(CoordinatorState::default()),
                self_weak: me.clone(),
            }),
        }
    }
}

impl Default for MemoryCapacityCoordinator {
    fn default() -> Self {
        Self::new()
    }
}

impl GroupState {
    fn reserved_floors(&self) -> u32 {
        self.members
            .values()
            .filter(|m| !m.removed)
            .fold(0u32, |acc, m| acc.saturating_add(m.floor))
    }

    /// Configured floor reservations plus any still-draining floor permits from removed members.
    fn committed_floor_seats(&self) -> u32 {
        self.members.values().fold(0u32, |acc, m| {
            let committed = if m.removed {
                m.active_floor
            } else {
                m.floor.max(m.active_floor)
            };
            acc.saturating_add(committed)
        })
    }

    fn float_capacity(&self) -> u32 {
        self.config
            .max_concurrent
            .saturating_sub(self.committed_floor_seats())
    }

    fn active_floor_total(&self) -> u32 {
        self.members
            .values()
            .fold(0u32, |acc, m| acc.saturating_add(m.active_floor))
    }

    fn active_total(&self) -> u32 {
        self.active_floor_total().saturating_add(self.active_float)
    }

    fn has_live_members(&self) -> bool {
        self.members.values().any(|m| !m.removed)
    }

    fn snapshot(&self, group_id: &str) -> CapacityGroupSnapshot {
        let reserved_floors = self.reserved_floors();
        let active_floor = self.active_floor_total();
        let members = self
            .members
            .iter()
            .filter(|(_, m)| !m.removed || m.active_floor > 0 || m.active_float > 0)
            .map(|(source_id, m)| CapacityMemberSnapshot {
                source_id: source_id.clone(),
                floor: m.floor,
                active_floor: m.active_floor,
                active_float: m.active_float,
                active_total: m.active_floor.saturating_add(m.active_float),
            })
            .collect();

        CapacityGroupSnapshot {
            group_id: group_id.to_owned(),
            config: self.config.clone(),
            reserved_floors,
            float_capacity: self.float_capacity(),
            active_floor,
            active_float: self.active_float,
            active_total: self.active_total(),
            queue_depth: self.waiters.len() as u32,
            members,
        }
    }

    /// Promote eligible queued waiters onto available floor and float seats.
    ///
    /// Must be called while `CoordinatorInner::state` is locked. Any unsent permit
    /// whose receiver closed is disarmed BEFORE dropping so `CapacityPermit::drop`
    /// never attempts to re-enter the held mutex.
    fn wake_waiters(&mut self, group_id: &str, releaser: &Arc<CoordinatorInner>, now: u64) {
        let releaser_trait: Arc<dyn CapacityPermitReleaser> = Arc::clone(releaser) as _;

        // Pass 1: honor guaranteed per-member floors first so saturated float
        // cannot starve a member below its floor.
        loop {
            let candidate_pos = self.waiters.iter().position(|w| {
                self.members
                    .get(&w.source_id)
                    .is_some_and(|m| !m.removed && m.active_floor < m.floor)
            });
            let Some(pos) = candidate_pos else {
                break;
            };
            let Some(waiter) = self.waiters.remove(pos) else {
                break;
            };
            let queued_ms = now.saturating_sub(waiter.enqueued_ms);
            let permit = CapacityPermit::new(
                group_id,
                waiter.source_id.clone(),
                CapacitySeatKind::Floor,
                queued_ms,
                Arc::clone(&releaser_trait),
            );
            match waiter.tx.send(permit) {
                Ok(()) => {
                    if let Some(member) = self.members.get_mut(&waiter.source_id) {
                        member.active_floor = member.active_floor.saturating_add(1);
                    }
                }
                Err(mut unsent) => {
                    unsent.disarm();
                    drop(unsent);
                }
            }
        }

        // Pass 2: fill spare shared float capacity FIFO.
        loop {
            let float_cap = self.float_capacity();
            if self.active_float >= float_cap || self.waiters.is_empty() {
                break;
            }
            let Some(waiter) = self.waiters.pop_front() else {
                break;
            };
            let queued_ms = now.saturating_sub(waiter.enqueued_ms);
            let permit = CapacityPermit::new(
                group_id,
                waiter.source_id.clone(),
                CapacitySeatKind::Float,
                queued_ms,
                Arc::clone(&releaser_trait),
            );
            match waiter.tx.send(permit) {
                Ok(()) => {
                    self.active_float = self.active_float.saturating_add(1);
                    if let Some(member) = self.members.get_mut(&waiter.source_id) {
                        member.active_float = member.active_float.saturating_add(1);
                    }
                }
                Err(mut unsent) => {
                    unsent.disarm();
                    drop(unsent);
                }
            }
        }
    }
}

impl CapacityPermitReleaser for CoordinatorInner {
    fn release(&self, group_id: &str, source_id: &str, seat_kind: CapacitySeatKind) {
        let now = now_ms();
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(group) = guard.groups.get_mut(group_id) else {
            return;
        };

        match seat_kind {
            CapacitySeatKind::Floor => {
                if let Some(member) = group.members.get_mut(source_id) {
                    member.active_floor = member.active_floor.saturating_sub(1);
                }
            }
            CapacitySeatKind::Float => {
                group.active_float = group.active_float.saturating_sub(1);
                if let Some(member) = group.members.get_mut(source_id) {
                    member.active_float = member.active_float.saturating_sub(1);
                }
            }
        }

        if let Some(member) = group.members.get(source_id)
            && member.removed
            && member.active_floor == 0
            && member.active_float == 0
        {
            group.members.remove(source_id);
        }

        if let Some(arc_self) = self.self_weak.upgrade() {
            group.wake_waiters(group_id, &arc_self, now);
        }
    }
}

#[async_trait]
impl CapacityCoordinator for MemoryCapacityCoordinator {
    async fn upsert_group(
        &self,
        group_id: &str,
        config: CapacityGroupConfig,
    ) -> Result<CapacityGroupSnapshot, HandlerError> {
        config.validate().map_err(|msg| {
            HandlerError::new(StatusCode::UNPROCESSABLE_ENTITY, "validation_error", msg)
        })?;

        let now = now_ms();
        let mut guard = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = guard.groups.get_mut(group_id) {
            let committed = existing.committed_floor_seats();
            if config.max_concurrent < committed {
                return Err(HandlerError::new(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "validation_error",
                    format!(
                        "capacity group `{group_id}` max_concurrent ({}) is below reserved member floors ({committed})",
                        config.max_concurrent
                    ),
                ));
            }
            existing.config = config;
            existing.wake_waiters(group_id, &self.inner, now);
            return Ok(existing.snapshot(group_id));
        }

        let group = GroupState {
            config,
            members: BTreeMap::new(),
            active_float: 0,
            waiters: VecDeque::new(),
            next_waiter_id: 1,
        };
        let snap = group.snapshot(group_id);
        guard.groups.insert(group_id.to_owned(), group);
        Ok(snap)
    }

    async fn delete_group(&self, group_id: &str) -> Result<bool, HandlerError> {
        let mut guard = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(group) = guard.groups.get(group_id) else {
            return Ok(false);
        };
        if group.has_live_members() || group.active_total() > 0 {
            return Err(HandlerError::new(
                StatusCode::CONFLICT,
                "capacity_group_in_use",
                format!(
                    "capacity group `{group_id}` still has attached sources or active requests"
                ),
            ));
        }
        guard.groups.remove(group_id);
        Ok(true)
    }

    async fn register_member(
        &self,
        group_id: &str,
        source_id: &str,
        floor: u32,
    ) -> Result<(), HandlerError> {
        let now = now_ms();
        let mut guard = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(group) = guard.groups.get_mut(group_id) else {
            return Err(HandlerError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "validation_error",
                format!("unknown capacity group `{group_id}`"),
            ));
        };

        let other_committed: u32 = group
            .members
            .iter()
            .filter(|(id, _)| id.as_str() != source_id)
            .fold(0u32, |acc, (_, m)| {
                let committed = if m.removed {
                    m.active_floor
                } else {
                    m.floor.max(m.active_floor)
                };
                acc.saturating_add(committed)
            });
        let self_active = group.members.get(source_id).map_or(0, |m| m.active_floor);
        let next_total_committed = other_committed.saturating_add(floor.max(self_active));
        if next_total_committed > group.config.max_concurrent {
            return Err(HandlerError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "validation_error",
                format!(
                    "member `{source_id}` floor ({floor}) exceeds remaining capacity in group `{group_id}` (max_concurrent = {})",
                    group.config.max_concurrent
                ),
            ));
        }

        let entry = group.members.entry(source_id.to_owned()).or_default();
        entry.floor = floor;
        entry.removed = false;
        group.wake_waiters(group_id, &self.inner, now);
        Ok(())
    }

    async fn unregister_member(&self, group_id: &str, source_id: &str) {
        let now = now_ms();
        let mut guard = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(group) = guard.groups.get_mut(group_id) else {
            return;
        };
        if let Some(member) = group.members.get_mut(source_id) {
            if member.active_floor == 0 && member.active_float == 0 {
                group.members.remove(source_id);
            } else {
                member.floor = 0;
                member.removed = true;
            }
            group.wake_waiters(group_id, &self.inner, now);
        }
    }

    async fn acquire(
        &self,
        group_id: &str,
        source_id: &str,
        opts: AdmitOptions,
    ) -> Result<CapacityPermit, HandlerError> {
        let releaser: Arc<dyn CapacityPermitReleaser> = Arc::clone(&self.inner) as _;
        let (rx, waiter_id, timeout_ms) = {
            let mut guard = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
            let Some(group) = guard.groups.get_mut(group_id) else {
                return Err(HandlerError::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "capacity_group_unavailable",
                    format!("capacity group `{group_id}` is not configured"),
                ));
            };

            let can_floor = group
                .members
                .get(source_id)
                .is_some_and(|m| !m.removed && m.active_floor < m.floor);
            if can_floor {
                if let Some(member) = group.members.get_mut(source_id) {
                    member.active_floor = member.active_floor.saturating_add(1);
                }
                return Ok(CapacityPermit::new(
                    group_id,
                    source_id,
                    CapacitySeatKind::Floor,
                    0,
                    releaser,
                ));
            }

            if group.active_float < group.float_capacity() {
                group.active_float = group.active_float.saturating_add(1);
                if let Some(member) = group.members.get_mut(source_id) {
                    member.active_float = member.active_float.saturating_add(1);
                }
                return Ok(CapacityPermit::new(
                    group_id,
                    source_id,
                    CapacitySeatKind::Float,
                    0,
                    releaser,
                ));
            }

            if opts.no_queue {
                return Err(HandlerError::new(
                    StatusCode::TOO_MANY_REQUESTS,
                    "capacity_exhausted",
                    format!("capacity group `{group_id}` concurrency limit reached"),
                )
                .retry_after_ms(1_000));
            }

            if group.waiters.len() >= group.config.max_queue_depth as usize {
                return Err(HandlerError::new(
                    StatusCode::TOO_MANY_REQUESTS,
                    "capacity_queue_full",
                    format!("capacity group `{group_id}` queue is full"),
                )
                .retry_after_ms(1_000));
            }

            let waiter_id = group.next_waiter_id;
            group.next_waiter_id = group.next_waiter_id.wrapping_add(1);
            let (tx, rx) = oneshot::channel();
            group.waiters.push_back(Waiter {
                id: waiter_id,
                source_id: source_id.to_owned(),
                enqueued_ms: now_ms(),
                tx,
            });
            let timeout_ms = opts
                .queue_timeout_ms
                .map_or(group.config.queue_timeout_ms, |v| {
                    v.min(group.config.queue_timeout_ms)
                });
            (rx, waiter_id, timeout_ms)
        };

        // Keep `rx` declared BEFORE `waiter_guard`: on drop (e.g. future cancellation),
        // `waiter_guard` unregisters from the queue under lock first, and `rx` drops
        // afterward outside any lock so any concurrently sent permit releases cleanly.
        let mut waiter_guard = WaiterGuard {
            inner: Arc::clone(&self.inner),
            group_id: group_id.to_owned(),
            waiter_id,
            active: true,
        };

        match tokio::time::timeout(Duration::from_millis(timeout_ms), rx).await {
            Ok(Ok(permit)) => {
                waiter_guard.disarm();
                Ok(permit)
            }
            Err(_elapsed) => {
                drop(waiter_guard);
                Err(HandlerError::new(
                    StatusCode::GATEWAY_TIMEOUT,
                    "capacity_queue_timeout",
                    format!("timed out waiting for capacity in group `{group_id}`"),
                ))
            }
            Ok(Err(_closed)) => {
                drop(waiter_guard);
                Err(HandlerError::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "capacity_group_unavailable",
                    format!("capacity group `{group_id}` waiter closed"),
                ))
            }
        }
    }

    async fn snapshot(&self, group_id: &str) -> Option<CapacityGroupSnapshot> {
        let guard = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.groups.get(group_id).map(|g| g.snapshot(group_id))
    }

    async fn list_snapshots(&self) -> Vec<CapacityGroupSnapshot> {
        let guard = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.groups.iter().map(|(id, g)| g.snapshot(id)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn floor_protects_member_when_sibling_saturates_float() {
        let coord = MemoryCapacityCoordinator::new();
        coord
            .upsert_group(
                "org",
                CapacityGroupConfig {
                    max_concurrent: 3,
                    max_queue_depth: 10,
                    queue_timeout_ms: 500,
                },
            )
            .await
            .unwrap();
        coord.register_member("org", "busy", 1).await.unwrap();
        coord.register_member("org", "vip", 1).await.unwrap();

        // `busy` consumes its floor (1) + the shared float seat (1).
        let p_busy_1 = coord
            .acquire("org", "busy", AdmitOptions::default())
            .await
            .unwrap();
        assert_eq!(p_busy_1.seat_kind, CapacitySeatKind::Floor);

        let p_busy_2 = coord
            .acquire("org", "busy", AdmitOptions::default())
            .await
            .unwrap();
        assert_eq!(p_busy_2.seat_kind, CapacitySeatKind::Float);

        // `busy` cannot take a 3rd concurrent seat (remaining seat is `vip`'s floor).
        let busy_blocked = coord
            .acquire(
                "org",
                "busy",
                AdmitOptions {
                    no_queue: true,
                    queue_timeout_ms: None,
                },
            )
            .await;
        assert_eq!(busy_blocked.unwrap_err().code, "capacity_exhausted");

        // `vip` still acquires its guaranteed floor immediately!
        let p_vip = coord
            .acquire(
                "org",
                "vip",
                AdmitOptions {
                    no_queue: true,
                    queue_timeout_ms: None,
                },
            )
            .await
            .unwrap();
        assert_eq!(p_vip.seat_kind, CapacitySeatKind::Floor);

        let snap = coord.snapshot("org").await.unwrap();
        assert_eq!(snap.reserved_floors, 2);
        assert_eq!(snap.float_capacity, 1);
        assert_eq!(snap.active_total, 3);

        drop(p_busy_2);
        drop(p_busy_1);
        drop(p_vip);

        let after = coord.snapshot("org").await.unwrap();
        assert_eq!(after.active_total, 0);
    }

    #[tokio::test]
    async fn validates_reserved_floors_and_delete_constraints() {
        let coord = MemoryCapacityCoordinator::new();
        coord
            .upsert_group(
                "org",
                CapacityGroupConfig {
                    max_concurrent: 2,
                    max_queue_depth: 4,
                    queue_timeout_ms: 50,
                },
            )
            .await
            .unwrap();
        coord.register_member("org", "s1", 1).await.unwrap();

        let over = coord.register_member("org", "s2", 2).await.unwrap_err();
        assert_eq!(over.status, StatusCode::UNPROCESSABLE_ENTITY);

        let shrink = coord
            .upsert_group(
                "org",
                CapacityGroupConfig {
                    max_concurrent: 0,
                    ..Default::default()
                },
            )
            .await
            .unwrap_err();
        assert_eq!(shrink.status, StatusCode::UNPROCESSABLE_ENTITY);

        let conflict = coord.delete_group("org").await.unwrap_err();
        assert_eq!(conflict.status, StatusCode::CONFLICT);

        coord.unregister_member("org", "s1").await;
        assert!(coord.delete_group("org").await.unwrap());
        assert!(!coord.delete_group("org").await.unwrap());
    }

    #[tokio::test]
    async fn queue_timeout_and_cancellation_release_without_deadlock() {
        let coord = MemoryCapacityCoordinator::new();
        coord
            .upsert_group(
                "org",
                CapacityGroupConfig {
                    max_concurrent: 1,
                    max_queue_depth: 1,
                    queue_timeout_ms: 500,
                },
            )
            .await
            .unwrap();
        coord.register_member("org", "s1", 0).await.unwrap();

        let held = coord
            .acquire("org", "s1", AdmitOptions::default())
            .await
            .unwrap();

        // Waiter 1 fills the 1-slot queue; waiter 2 gets queue_full immediately.
        let coord_w1 = coord.clone();
        let w1 = tokio::spawn(async move {
            coord_w1
                .acquire(
                    "org",
                    "s1",
                    AdmitOptions {
                        no_queue: false,
                        queue_timeout_ms: Some(500),
                    },
                )
                .await
        });
        tokio::time::timeout(Duration::from_secs(2), async {
            while coord.snapshot("org").await.unwrap().queue_depth < 1 {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("waiter 1 entered queue");

        let qfull = coord.acquire("org", "s1", AdmitOptions::default()).await;
        assert_eq!(qfull.unwrap_err().code, "capacity_queue_full");

        // Cancel waiter 1 before releasing `held` -> must not deadlock or leak the seat.
        w1.abort();
        let _ = w1.await;
        drop(held);

        let reacquired = coord
            .acquire(
                "org",
                "s1",
                AdmitOptions {
                    no_queue: true,
                    queue_timeout_ms: None,
                },
            )
            .await
            .unwrap();
        drop(reacquired);

        // Timeout test: hold seat longer than timeout -> 504.
        let held2 = coord
            .acquire("org", "s1", AdmitOptions::default())
            .await
            .unwrap();
        let timed_out = coord
            .acquire(
                "org",
                "s1",
                AdmitOptions {
                    no_queue: false,
                    queue_timeout_ms: Some(15),
                },
            )
            .await;
        assert_eq!(timed_out.unwrap_err().code, "capacity_queue_timeout");
        drop(held2);

        let snap = coord.snapshot("org").await.unwrap();
        assert_eq!(snap.active_total, 0);
        assert_eq!(snap.queue_depth, 0);
    }
}
