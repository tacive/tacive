//! Lightweight in-process Tokio Governor actor wrapping [`GovernorCore`].

pub mod adaptive;
pub mod core;
pub mod ratelimit;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use http::StatusCode;
use tacive_sdk::{
    AdmitOptions, GovernorSnapshot, HandlerError, ReleaseOutcome, SLOT_RENEW_INTERVAL_MS,
    SlotGuard, SlotReleaser, SourceLimitConfig,
};
use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;
use uuid::Uuid;

use self::core::{
    Acquire, GovernorCore, Grant, RejectReason, Rejection, RenewResult, WaiterId, Wakeups,
};

type AdmitReply = Result<Grant, Rejection>;

enum GovernorMsg {
    Acquire {
        token_id: Option<String>,
        opts: AdmitOptions,
        reply: oneshot::Sender<AdmitReply>,
    },
    Release {
        slot_id: Uuid,
        outcome: Option<ReleaseOutcome>,
    },
    Renew {
        slot_id: Uuid,
        reply: oneshot::Sender<RenewResult>,
    },
    RevokeToken {
        jti: String,
        exp_sec: u64,
        reply: oneshot::Sender<()>,
    },
    IsTokenRevoked {
        jti: String,
        reply: oneshot::Sender<bool>,
    },
    Configure {
        config: SourceLimitConfig,
        reply: oneshot::Sender<()>,
    },
    SeedAdaptive {
        effective_limit: u32,
        safe_max: Option<u32>,
        reply: oneshot::Sender<()>,
    },
    Snapshot {
        reply: oneshot::Sender<GovernorSnapshot>,
    },
}

/// Handle to one source's single-threaded Tokio Governor actor.
#[derive(Clone)]
pub struct GovernorHandle {
    tx: mpsc::UnboundedSender<GovernorMsg>,
}

impl GovernorHandle {
    pub fn spawn(config: SourceLimitConfig) -> Self {
        let (tx, rx) = mpsc::unbounded_channel();
        tokio::spawn(run_governor(config, rx));
        Self { tx }
    }

    pub async fn admit(
        &self,
        token_id: Option<&str>,
        opts: AdmitOptions,
    ) -> Result<SlotGuard, HandlerError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(GovernorMsg::Acquire {
                token_id: token_id.map(str::to_owned),
                opts,
                reply: reply_tx,
            })
            .map_err(|_| {
                HandlerError::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "governor_unavailable",
                    "source governor is stopped",
                )
            })?;

        let reply = reply_rx.await.map_err(|_| {
            HandlerError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "governor_unavailable",
                "source governor dropped reply",
            )
        })?;

        let grant = match reply {
            Ok(g) => g,
            Err(rej) => return Err(rejection_to_error(rej)),
        };

        let slot_id = grant.slot_id;
        let tx = self.tx.clone();
        let heartbeat = tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_millis(SLOT_RENEW_INTERVAL_MS));
            interval.tick().await;
            loop {
                interval.tick().await;
                let (r_tx, r_rx) = oneshot::channel();
                if tx
                    .send(GovernorMsg::Renew {
                        slot_id,
                        reply: r_tx,
                    })
                    .is_err()
                {
                    return;
                }
                match r_rx.await {
                    Ok(RenewResult::Ok { .. }) => {}
                    _ => return,
                }
            }
        });

        let remaining_ms = grant.request_deadline.saturating_sub(now_ms());
        let deadline = Instant::now() + Duration::from_millis(remaining_ms);
        Ok(SlotGuard::new(
            slot_id,
            grant.queued_ms,
            deadline,
            grant.stats,
            Arc::new(self.clone()),
            Some(heartbeat),
        ))
    }

    pub async fn revoke_token(
        &self,
        jti: impl Into<String>,
        exp_sec: u64,
    ) -> Result<(), HandlerError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(GovernorMsg::RevokeToken {
                jti: jti.into(),
                exp_sec,
                reply: reply_tx,
            })
            .map_err(|_| {
                HandlerError::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "governor_unavailable",
                    "source governor is stopped",
                )
            })?;
        reply_rx.await.map_err(|_| {
            HandlerError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "governor_unavailable",
                "source governor dropped reply",
            )
        })
    }

    pub async fn is_token_revoked(&self, jti: &str) -> Result<bool, HandlerError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(GovernorMsg::IsTokenRevoked {
                jti: jti.to_owned(),
                reply: reply_tx,
            })
            .map_err(|_| {
                HandlerError::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "governor_unavailable",
                    "source governor is stopped",
                )
            })?;
        reply_rx.await.map_err(|_| {
            HandlerError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "governor_unavailable",
                "source governor dropped reply",
            )
        })
    }

    pub async fn configure(&self, config: SourceLimitConfig) -> Result<(), HandlerError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(GovernorMsg::Configure {
                config,
                reply: reply_tx,
            })
            .map_err(|_| {
                HandlerError::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "governor_unavailable",
                    "source governor is stopped",
                )
            })?;
        reply_rx.await.map_err(|_| {
            HandlerError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "governor_unavailable",
                "source governor dropped reply",
            )
        })
    }

    pub async fn seed_adaptive(
        &self,
        effective_limit: u32,
        safe_max: Option<u32>,
    ) -> Result<(), HandlerError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(GovernorMsg::SeedAdaptive {
                effective_limit,
                safe_max,
                reply: reply_tx,
            })
            .map_err(|_| {
                HandlerError::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "governor_unavailable",
                    "source governor is stopped",
                )
            })?;
        reply_rx.await.map_err(|_| {
            HandlerError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "governor_unavailable",
                "source governor dropped reply",
            )
        })
    }

    pub async fn snapshot(&self) -> Result<GovernorSnapshot, HandlerError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(GovernorMsg::Snapshot { reply: reply_tx })
            .map_err(|_| {
                HandlerError::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "governor_unavailable",
                    "source governor is stopped",
                )
            })?;
        reply_rx.await.map_err(|_| {
            HandlerError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "governor_unavailable",
                "source governor dropped reply",
            )
        })
    }
}

impl SlotReleaser for GovernorHandle {
    fn release(&self, slot_id: Uuid, outcome: Option<ReleaseOutcome>) {
        let _ = self.tx.send(GovernorMsg::Release { slot_id, outcome });
    }
}

fn rejection_to_error(rej: Rejection) -> HandlerError {
    let retry = rej.stats.retry_after_ms.unwrap_or(1_000);
    match rej.reason {
        RejectReason::TokenRevoked => HandlerError::new(
            StatusCode::UNAUTHORIZED,
            "token_revoked",
            "access token has been revoked",
        ),
        RejectReason::Overloaded => HandlerError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "overloaded",
            "source is at its concurrency limit and its queue is full",
        )
        .retry_after_ms(retry),
        RejectReason::Timeout => HandlerError::new(
            StatusCode::GATEWAY_TIMEOUT,
            "queue_timeout",
            format!("waited {} ms for a slot", rej.queued_ms),
        )
        .retry_after_ms(retry),
    }
}

struct GovernorActor {
    core: GovernorCore,
    waiters: HashMap<WaiterId, oneshot::Sender<AdmitReply>>,
    alarm: Option<Instant>,
}

impl GovernorActor {
    fn deliver(&mut self, mut wake: Wakeups, now: u64) {
        while !wake.is_empty() {
            for (id, rejection) in wake.timed_out.drain(..) {
                if let Some(tx) = self.waiters.remove(&id) {
                    let _ = tx.send(Err(rejection));
                }
            }
            let mut next = Wakeups::default();
            for (id, grant) in wake.granted.drain(..) {
                let slot_id = grant.slot_id;
                let delivered = match self.waiters.remove(&id) {
                    Some(tx) => tx.send(Ok(grant)).is_ok(),
                    None => false,
                };
                if !delivered {
                    let (_, more) = self.core.release(slot_id, None, now);
                    next.granted.extend(more.granted);
                    next.timed_out.extend(more.timed_out);
                }
            }
            wake = next;
        }
    }

    fn drop_abandoned(&mut self) {
        let gone: Vec<WaiterId> = self
            .waiters
            .iter()
            .filter(|(_, tx)| tx.is_closed())
            .map(|(id, _)| *id)
            .collect();
        for id in gone {
            self.waiters.remove(&id);
            self.core.cancel(id);
        }
    }

    fn schedule(&mut self, now: u64) {
        self.alarm = self
            .core
            .next_wake(now)
            .map(|at| Instant::now() + Duration::from_millis(at.saturating_sub(now)));
    }
}

async fn run_governor(config: SourceLimitConfig, mut rx: mpsc::UnboundedReceiver<GovernorMsg>) {
    let mut actor = GovernorActor {
        core: GovernorCore::new(config, now_ms()),
        waiters: HashMap::new(),
        alarm: None,
    };

    loop {
        let sleep_at = actor
            .alarm
            .unwrap_or_else(|| Instant::now() + Duration::from_secs(3600));
        tokio::select! {
            maybe_msg = rx.recv() => {
                let Some(msg) = maybe_msg else {
                    return;
                };
                let now = now_ms();
                match msg {
                    GovernorMsg::Acquire { token_id, opts, reply } => {
                        actor.drop_abandoned();
                        let (outcome, wake) = actor.core.acquire(now, token_id.as_deref(), opts);
                        match outcome {
                            Acquire::Granted(grant) => {
                                let slot_id = grant.slot_id;
                                if reply.send(Ok(grant)).is_err() {
                                    let (_, more) = actor.core.release(slot_id, None, now);
                                    actor.deliver(more, now);
                                }
                            }
                            Acquire::Rejected(rej) => {
                                let _ = reply.send(Err(rej));
                            }
                            Acquire::Queued(id) => {
                                actor.waiters.insert(id, reply);
                            }
                        }
                        actor.deliver(wake, now);
                    }
                    GovernorMsg::Release { slot_id, outcome } => {
                        let (_, wake) = actor.core.release(slot_id, outcome, now);
                        actor.deliver(wake, now);
                    }
                    GovernorMsg::Renew { slot_id, reply } => {
                        let (res, wake) = actor.core.renew(slot_id, now);
                        let _ = reply.send(res);
                        actor.deliver(wake, now);
                    }
                    GovernorMsg::RevokeToken { jti, exp_sec, reply } => {
                        actor.core.revoke_token(jti, exp_sec, now);
                        let _ = reply.send(());
                    }
                    GovernorMsg::IsTokenRevoked { jti, reply } => {
                        let _ = reply.send(actor.core.is_token_revoked(&jti, now));
                    }
                    GovernorMsg::Configure { config, reply } => {
                        let wake = actor.core.configure(config, now);
                        actor.deliver(wake, now);
                        let _ = reply.send(());
                    }
                    GovernorMsg::SeedAdaptive {
                        effective_limit,
                        safe_max,
                        reply,
                    } => {
                        actor.core.seed_adaptive(effective_limit, safe_max);
                        let _ = reply.send(());
                    }
                    GovernorMsg::Snapshot { reply } => {
                        let _ = reply.send(actor.core.snapshot(now));
                    }
                }
                actor.schedule(now);
            }
            _ = tokio::time::sleep_until(sleep_at), if actor.alarm.is_some() => {
                actor.alarm = None;
                let now = now_ms();
                actor.drop_abandoned();
                let wake = actor.core.tick(now);
                actor.deliver(wake, now);
                actor.schedule(now);
            }
        }
    }
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[cfg(test)]
mod tests {
    use super::*;
    use tacive_sdk::AdaptiveConfig;

    #[tokio::test]
    async fn seed_adaptive_updates_snapshot_limits() {
        let handle = GovernorHandle::spawn(SourceLimitConfig {
            max_concurrent: 20,
            adaptive: Some(AdaptiveConfig {
                min_concurrent: 2,
                start_concurrent: Some(2),
                ..Default::default()
            }),
            ..Default::default()
        });

        handle.seed_adaptive(7, Some(12)).await.unwrap();
        let snap = handle.snapshot().await.unwrap();
        assert_eq!(snap.effective_limit, 7);
        assert_eq!(snap.adaptive_safe_max, Some(12));
    }
}
