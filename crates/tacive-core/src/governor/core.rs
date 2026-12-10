//! Pure, synchronous Governor state machine: exact FIFO concurrency, RPM gate,
//! slot lease terms, token revocation deny-list, and header-driven RPM feedback.

use std::collections::{HashMap, VecDeque};

use tacive_sdk::{
    AdmitOptions, GovernorSnapshot, GovernorStats, ReleaseOutcome, RpmMode, SLOT_TERM_MS,
    SourceLimitConfig,
};
use uuid::Uuid;

use super::adaptive::{AdaptiveController, AdaptiveParams};
use super::ratelimit::RateLimiter;

/// Clock skew window past `exp` before pruning a revoked `jti`.
pub const REVOCATION_SKEW_SECONDS: u64 = 60;

#[derive(Debug, Clone, PartialEq)]
pub struct Grant {
    pub slot_id: Uuid,
    pub lease_deadline: u64,
    pub request_deadline: u64,
    pub was_queued: bool,
    pub queued_ms: u64,
    pub stats: GovernorStats,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RejectReason {
    Overloaded,
    Timeout,
    TokenRevoked,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Rejection {
    pub reason: RejectReason,
    pub was_queued: bool,
    pub queued_ms: u64,
    pub stats: GovernorStats,
}

pub type WaiterId = u64;

#[derive(Debug, Clone, PartialEq)]
pub enum Acquire {
    Granted(Grant),
    Rejected(Rejection),
    Queued(WaiterId),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RenewResult {
    Ok { lease_deadline: u64, at_cap: bool },
    NotFound,
    Capped,
}

#[derive(Debug, Default, PartialEq)]
pub struct Wakeups {
    pub granted: Vec<(WaiterId, Grant)>,
    pub timed_out: Vec<(WaiterId, Rejection)>,
}

impl Wakeups {
    pub fn is_empty(&self) -> bool {
        self.granted.is_empty() && self.timed_out.is_empty()
    }
}

#[derive(Debug)]
struct Lease {
    acquired_at: u64,
    deadline: u64,
    cap_at: u64,
}

#[derive(Debug)]
struct Waiter {
    id: WaiterId,
    enqueued_at: u64,
    deadline: u64,
}

#[derive(Debug)]
pub struct GovernorCore {
    config: SourceLimitConfig,
    active: HashMap<Uuid, Lease>,
    queue: VecDeque<Waiter>,
    rate: Option<RateLimiter>,
    adaptive: Option<AdaptiveController>,
    revoked_tokens: HashMap<String, u64>,
    next_deadline: Option<u64>,
    next_waiter: WaiterId,
    peak: u32,
    throttle_429: u64,
}

fn clamp_queue_timeout(requested: Option<u64>, max: u64) -> u64 {
    requested.map_or(max, |r| r.min(max))
}

impl GovernorCore {
    pub fn new(config: SourceLimitConfig, now: u64) -> Self {
        let mut core = Self {
            config,
            active: HashMap::new(),
            queue: VecDeque::new(),
            rate: None,
            adaptive: None,
            revoked_tokens: HashMap::new(),
            next_deadline: None,
            next_waiter: 0,
            peak: 0,
            throttle_429: 0,
        };
        core.sync_rate(now);
        core.sync_adaptive();
        core
    }

    pub fn configure(&mut self, config: SourceLimitConfig, now: u64) -> Wakeups {
        self.config = config;
        self.sync_rate(now);
        self.sync_adaptive();
        let mut wake = Wakeups::default();
        self.promote(now, &mut wake);
        wake
    }

    pub fn seed_adaptive(&mut self, effective_limit: u32, safe_max: Option<u32>) {
        if let Some(adaptive) = self.adaptive.as_mut() {
            adaptive.seed(effective_limit, safe_max);
        }
    }

    pub fn revoke_token(&mut self, jti: String, exp_sec: u64, now_ms: u64) {
        let now_sec = now_ms / 1000;
        self.prune_revoked(now_sec);
        if exp_sec.saturating_add(REVOCATION_SKEW_SECONDS) >= now_sec {
            let entry = self.revoked_tokens.entry(jti).or_insert(exp_sec);
            *entry = (*entry).max(exp_sec);
        }
    }

    pub fn is_token_revoked(&mut self, jti: &str, now_ms: u64) -> bool {
        let now_sec = now_ms / 1000;
        match self.revoked_tokens.get(jti).copied() {
            None => false,
            Some(exp_sec) => {
                if exp_sec.saturating_add(REVOCATION_SKEW_SECONDS) < now_sec {
                    self.prune_revoked(now_sec);
                    false
                } else {
                    true
                }
            }
        }
    }

    pub fn effective_max(&self) -> u32 {
        self.adaptive
            .as_ref()
            .map_or(self.config.max_concurrent, AdaptiveController::limit)
    }

    pub fn effective_rpm(&self) -> Option<u32> {
        self.rate.as_ref().map(|r| r.rate().round() as u32)
    }

    pub fn acquire(
        &mut self,
        now: u64,
        token_id: Option<&str>,
        opts: AdmitOptions,
    ) -> (Acquire, Wakeups) {
        let mut wake = self.tick(now);

        if let Some(jti) = token_id
            && self.is_token_revoked(jti, now)
        {
            let rejection = Rejection {
                reason: RejectReason::TokenRevoked,
                was_queued: false,
                queued_ms: 0,
                stats: self.stats(now, None),
            };
            return (Acquire::Rejected(rejection), wake);
        }

        if (self.active.len() as u32) < self.effective_max() && self.rate_allows(now) {
            let grant = self.grant(now, false, 0);
            return (Acquire::Granted(grant), wake);
        }
        if opts.no_queue || (self.queue.len() as u32) >= self.config.max_queue_depth {
            let rejection = self.rejection(now, RejectReason::Overloaded, false, 0);
            return (Acquire::Rejected(rejection), wake);
        }

        let id = self.next_waiter;
        self.next_waiter += 1;
        let deadline =
            now + clamp_queue_timeout(opts.queue_timeout_ms, self.config.queue_timeout_ms);
        self.queue.push_back(Waiter {
            id,
            enqueued_at: now,
            deadline,
        });
        let late = self.expire_waiters(now);
        wake.timed_out.extend(late.timed_out);
        (Acquire::Queued(id), wake)
    }

    pub fn release(
        &mut self,
        slot_id: Uuid,
        outcome: Option<ReleaseOutcome>,
        now: u64,
    ) -> (bool, Wakeups) {
        let released = self.active.remove(&slot_id).is_some();
        if released {
            self.recompute_next_deadline();
        }
        if let Some(out) = outcome {
            self.apply_outcome(&out, now);
        }
        let mut wake = self.expire_waiters(now);
        self.promote(now, &mut wake);
        (released, wake)
    }

    pub fn renew(&mut self, slot_id: Uuid, now: u64) -> (RenewResult, Wakeups) {
        let wake = self.tick(now);
        let Some(lease) = self.active.get_mut(&slot_id) else {
            return (RenewResult::NotFound, wake);
        };
        let next = (now + SLOT_TERM_MS).min(lease.cap_at);
        if next <= lease.deadline {
            let result = if lease.deadline >= lease.cap_at {
                RenewResult::Ok {
                    lease_deadline: lease.deadline,
                    at_cap: true,
                }
            } else {
                RenewResult::Capped
            };
            return (result, wake);
        }
        lease.deadline = next;
        self.recompute_next_deadline();
        (
            RenewResult::Ok {
                lease_deadline: next,
                at_cap: false,
            },
            wake,
        )
    }

    pub fn cancel(&mut self, waiter_id: WaiterId) -> bool {
        if let Some(pos) = self.queue.iter().position(|w| w.id == waiter_id) {
            self.queue.remove(pos);
            true
        } else {
            false
        }
    }

    pub fn tick(&mut self, now: u64) -> Wakeups {
        let mut wake = self.expire_waiters(now);
        self.sweep_expired(now);
        self.promote(now, &mut wake);
        wake
    }

    pub fn next_wake(&mut self, now: u64) -> Option<u64> {
        let mut at = self.next_deadline;
        if let Some(w) = self.queue.iter().map(|w| w.deadline).min() {
            at = Some(at.map_or(w, |a| a.min(w)));
        }
        let rate_blocked =
            !self.queue.is_empty() && (self.active.len() as u32) < self.effective_max();
        if rate_blocked && let Some(rate) = self.rate.as_mut() {
            let t = now + rate.ms_until_next(now).max(1);
            at = Some(at.map_or(t, |a| a.min(t)));
        }
        at
    }

    pub fn snapshot(&mut self, now: u64) -> GovernorSnapshot {
        self.sweep_expired(now);
        let oldest_active_age_ms = self
            .active
            .values()
            .map(|l| now.saturating_sub(l.acquired_at))
            .max();
        GovernorSnapshot {
            config: self.config.clone(),
            active: self.active.len() as u32,
            oldest_active_age_ms,
            next_expiry_ms: self.next_deadline.map(|d| d.saturating_sub(now)),
            queue_depth: self.queue.len() as u32,
            peak: self.peak,
            effective_limit: self.effective_max(),
            adaptive_safe_max: self.adaptive.as_ref().map(AdaptiveController::safe_max),
            effective_rpm: self.effective_rpm(),
            throttle_429: self.throttle_429,
        }
    }

    pub fn stats(&mut self, now: u64, retry_after_ms: Option<u64>) -> GovernorStats {
        let effective_limit = self.effective_max();
        let (effective_rpm, remaining_rpm) = match self.rate.as_mut() {
            Some(r) => (
                Some(r.rate().round() as u32),
                Some(r.available(now).floor() as u32),
            ),
            None => (None, None),
        };
        GovernorStats {
            remaining_slots: effective_limit.saturating_sub(self.active.len() as u32),
            queue_depth: self.queue.len() as u32,
            effective_limit,
            effective_rpm,
            remaining_rpm,
            retry_after_ms,
        }
    }

    // --- internals ---

    fn prune_revoked(&mut self, now_sec: u64) {
        self.revoked_tokens
            .retain(|_, exp| exp.saturating_add(REVOCATION_SKEW_SECONDS) >= now_sec);
    }

    fn apply_outcome(&mut self, outcome: &ReleaseOutcome, now: u64) {
        if outcome.throttled > 0 {
            self.throttle_429 += u64::from(outcome.throttled);
        } else if outcome.status == Some(429) {
            self.throttle_429 += 1;
        }

        if let Some(adaptive) = self.adaptive.as_mut() {
            adaptive.on_result(outcome.status, outcome.throttled, now);
        }

        if let Some(rate) = self.rate.as_mut()
            && self.config.rpm_mode == RpmMode::Header
            && let Some(hint) = outcome.rate_hint
        {
            if let Some(limit) = hint.limit_rpm {
                rate.set_rate(f64::from(limit.max(1)));
            }
            if hint.remaining == Some(0)
                && let Some(reset_ms) = hint.reset_ms
            {
                rate.pause_until(now.saturating_add(reset_ms.min(300_000)));
            }
        }
    }

    fn expire_waiters(&mut self, now: u64) -> Wakeups {
        let mut wake = Wakeups::default();
        if self.queue.iter().all(|w| w.deadline > now) {
            return wake;
        }
        let mut kept = VecDeque::with_capacity(self.queue.len());
        let mut expired = Vec::new();
        for w in self.queue.drain(..) {
            if w.deadline <= now {
                expired.push(w);
            } else {
                kept.push_back(w);
            }
        }
        self.queue = kept;
        for w in expired {
            let rejection = self.rejection(
                now,
                RejectReason::Timeout,
                true,
                now.saturating_sub(w.enqueued_at),
            );
            wake.timed_out.push((w.id, rejection));
        }
        wake
    }

    fn sweep_expired(&mut self, now: u64) {
        match self.next_deadline {
            Some(d) if d > now => return,
            None if self.active.is_empty() => return,
            _ => {}
        }
        self.active.retain(|_, lease| lease.deadline > now);
        self.recompute_next_deadline();
    }

    fn promote(&mut self, now: u64, wake: &mut Wakeups) {
        while !self.queue.is_empty()
            && (self.active.len() as u32) < self.effective_max()
            && self.rate_allows(now)
        {
            let w = self.queue.pop_front().expect("checked non-empty");
            let grant = self.grant(now, true, now.saturating_sub(w.enqueued_at));
            wake.granted.push((w.id, grant));
        }
    }

    fn grant(&mut self, now: u64, was_queued: bool, queued_ms: u64) -> Grant {
        let slot_id = Uuid::new_v4();
        let cap_at = now + self.config.lease_ms;
        let deadline = (now + SLOT_TERM_MS).min(cap_at);
        self.active.insert(
            slot_id,
            Lease {
                acquired_at: now,
                deadline,
                cap_at,
            },
        );
        if self.next_deadline.is_none_or(|d| deadline < d) {
            self.next_deadline = Some(deadline);
        }
        self.peak = self.peak.max(self.active.len() as u32);
        Grant {
            slot_id,
            lease_deadline: deadline,
            request_deadline: cap_at,
            was_queued,
            queued_ms,
            stats: self.stats(now, None),
        }
    }

    fn rejection(
        &mut self,
        now: u64,
        reason: RejectReason,
        was_queued: bool,
        queued_ms: u64,
    ) -> Rejection {
        let retry = self.retry_after_ms(now);
        Rejection {
            reason,
            was_queued,
            queued_ms,
            stats: self.stats(now, Some(retry)),
        }
    }

    fn retry_after_ms(&mut self, now: u64) -> u64 {
        let until_slot = self.next_deadline.map_or(0, |d| d.saturating_sub(now));
        let until_token = self.rate.as_mut().map_or(0, |r| r.ms_until_next(now));
        until_slot.max(until_token).clamp(1_000, 60_000)
    }

    fn rate_allows(&mut self, now: u64) -> bool {
        self.rate.as_mut().is_none_or(|r| r.try_consume(now))
    }

    fn recompute_next_deadline(&mut self) {
        self.next_deadline = self.active.values().map(|l| l.deadline).min();
    }

    fn sync_rate(&mut self, now: u64) {
        match self.config.max_rpm.filter(|&r| r > 0) {
            Some(rpm) => {
                let burst = self
                    .config
                    .rpm_burst
                    .unwrap_or_else(|| (rpm / 12).max(1))
                    .max(1) as f64;
                if let Some(rate) = self.rate.as_mut() {
                    rate.set_burst(burst);
                    if self.config.rpm_mode != RpmMode::Header {
                        rate.set_rate(f64::from(rpm));
                    }
                } else {
                    self.rate = Some(RateLimiter::new(f64::from(rpm), burst, now));
                }
            }
            None => self.rate = None,
        }
    }

    fn sync_adaptive(&mut self) {
        match &self.config.adaptive {
            Some(cfg) => {
                let params = AdaptiveParams::from_limit_config(&self.config, cfg);
                if let Some(adaptive) = self.adaptive.as_mut() {
                    adaptive.update_params(params);
                } else {
                    self.adaptive = Some(AdaptiveController::new(params));
                }
            }
            None => self.adaptive = None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tacive_sdk::RateHint;

    fn cfg(max_concurrent: u32, max_queue_depth: u32) -> SourceLimitConfig {
        SourceLimitConfig {
            max_concurrent,
            max_queue_depth,
            queue_timeout_ms: 1_000,
            ..Default::default()
        }
    }

    #[test]
    fn timed_out_waiter_keeps_fifo_order() {
        let mut g = GovernorCore::new(cfg(1, 10), 0);
        let (Acquire::Granted(held), _) = g.acquire(0, None, AdmitOptions::default()) else {
            panic!("expected grant");
        };
        let (Acquire::Queued(a), _) = g.acquire(
            0,
            None,
            AdmitOptions {
                queue_timeout_ms: Some(20),
                ..Default::default()
            },
        ) else {
            panic!();
        };
        let (Acquire::Queued(b), _) = g.acquire(0, None, AdmitOptions::default()) else {
            panic!();
        };
        let (Acquire::Queued(c), _) = g.acquire(0, None, AdmitOptions::default()) else {
            panic!();
        };

        let wake = g.tick(25);
        assert_eq!(wake.timed_out.len(), 1);
        assert_eq!(wake.timed_out[0].0, a);

        let (_, release_wake) = g.release(held.slot_id, None, 25);
        assert_eq!(release_wake.granted.len(), 1);
        assert_eq!(release_wake.granted[0].0, b);
        assert_ne!(b, c);
    }

    #[test]
    fn revoked_token_is_rejected_before_taking_slot() {
        let mut g = GovernorCore::new(cfg(1, 5), 1_000);
        g.revoke_token("jti_bad".to_owned(), 200, 1_000);
        let (res, _) = g.acquire(1_000, Some("jti_bad"), AdmitOptions::default());
        match res {
            Acquire::Rejected(rej) => assert_eq!(rej.reason, RejectReason::TokenRevoked),
            other => panic!("expected revocation rejection, got {other:?}"),
        }
        assert_eq!(g.snapshot(1_000).active, 0);
    }

    #[test]
    fn header_mode_updates_rpm_from_outcome() {
        let mut c = cfg(5, 5);
        c.max_rpm = Some(100);
        c.rpm_mode = RpmMode::Header;
        let mut g = GovernorCore::new(c, 0);

        let (Acquire::Granted(grant), _) = g.acquire(0, None, AdmitOptions::default()) else {
            panic!();
        };
        let outcome = ReleaseOutcome {
            status: Some(200),
            throttled: 0,
            rate_hint: Some(RateHint::rpm(30)),
        };
        g.release(grant.slot_id, Some(outcome), 10);
        assert_eq!(g.effective_rpm(), Some(30));
    }
}
