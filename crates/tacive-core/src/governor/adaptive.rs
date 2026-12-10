//! AIMD (`AdaptiveController`) congestion control adjusted on a fixed cadence.
//!
//! Each `control_interval_ms` window produces one decision:
//! - Any throttle (`429` / `throttled > 0`) -> multiplicative decrease
//!   (`floor(eff * decrease_factor)`), leaving slow-start.
//! - Clean successes -> exponential slow-start doubling until the first
//!   throttle, then gentle additive probing capped at `safe_max` (headroom) with
//!   periodic upward re-probes after `probe_after` parked clean intervals.

use tacive_sdk::{AdaptiveConfig, SourceLimitConfig};

#[derive(Debug, Clone)]
pub struct AdaptiveParams {
    pub min: u32,
    pub max: u32,
    pub start: u32,
    pub decrease_factor: f64,
    pub control_interval_ms: u64,
    pub increase_after: u32,
    pub increase_step: u32,
    pub headroom: f64,
    pub probe_after: u32,
}

impl AdaptiveParams {
    pub fn from_limit_config(limits: &SourceLimitConfig, adaptive: &AdaptiveConfig) -> Self {
        let min = adaptive.min_concurrent.max(1);
        let max = limits.max_concurrent.max(min);
        let start = adaptive.start_concurrent.unwrap_or(min).clamp(min, max);
        let decrease_factor = if adaptive.decrease_factor.is_finite()
            && adaptive.decrease_factor > 0.0
            && adaptive.decrease_factor < 1.0
        {
            adaptive.decrease_factor
        } else {
            0.75
        };
        let headroom =
            if adaptive.headroom.is_finite() && adaptive.headroom > 0.0 && adaptive.headroom <= 1.0
            {
                adaptive.headroom
            } else {
                0.9
            };
        Self {
            min,
            max,
            start,
            decrease_factor,
            control_interval_ms: adaptive.control_interval_ms,
            increase_after: adaptive.increase_after.max(1),
            increase_step: adaptive.increase_step.max(1),
            headroom,
            probe_after: adaptive.probe_after.max(1),
        }
    }
}

#[derive(Debug)]
pub struct AdaptiveController {
    params: AdaptiveParams,
    eff: u32,
    safe_max: u32,
    window_throttled: bool,
    window_success: bool,
    clean_streak: u32,
    probe_streak: u32,
    last_adjust: Option<u64>,
    ever_throttled: bool,
}

impl AdaptiveController {
    pub fn new(params: AdaptiveParams) -> Self {
        let eff = params.start.clamp(params.min, params.max);
        let safe_max = params.max;
        Self {
            params,
            eff,
            safe_max,
            window_throttled: false,
            window_success: false,
            clean_streak: 0,
            probe_streak: 0,
            last_adjust: None,
            ever_throttled: false,
        }
    }

    pub fn limit(&self) -> u32 {
        self.eff
    }

    pub fn safe_max(&self) -> u32 {
        self.safe_max
    }

    pub fn on_result(&mut self, status: Option<u16>, throttled: u32, now: u64) {
        if throttled > 0 || status == Some(429) {
            self.window_throttled = true;
            // Exit slow-start immediately so a concurrent 429 burst collapses to one backoff.
            self.ever_throttled = true;
        } else if status.is_some_and(|s| s < 400) {
            self.window_success = true;
        }

        let last = match self.last_adjust {
            Some(ts) => ts,
            None => {
                let seed = now.saturating_sub(self.params.control_interval_ms);
                self.last_adjust = Some(seed);
                seed
            }
        };

        let cadence = if self.ever_throttled {
            self.params.control_interval_ms
        } else {
            0
        };
        if now.saturating_sub(last) >= cadence {
            self.adjust(now);
        }
    }

    pub fn update_params(&mut self, params: AdaptiveParams) {
        self.eff = self.eff.clamp(params.min, params.max);
        self.safe_max = self.safe_max.clamp(params.min, params.max);
        self.params = params;
    }

    /// Restore a previously learned AIMD window (`effective_limit`, `safe_max`) without
    /// re-entering exponential slow-start.
    pub fn seed(&mut self, effective_limit: u32, safe_max: Option<u32>) {
        self.eff = effective_limit.clamp(self.params.min, self.params.max);
        if let Some(sm) = safe_max {
            self.safe_max = sm.clamp(self.params.min, self.params.max);
        }
        if self.safe_max < self.params.max || self.eff < self.params.max {
            self.ever_throttled = true;
        }
    }

    fn adjust(&mut self, now: u64) {
        let step = self.params.increase_step.max(1);
        let headroom = self.params.headroom;
        let headroom_on = headroom < 1.0;

        if self.window_throttled {
            if headroom_on {
                self.safe_max =
                    ((f64::from(self.eff) * headroom).floor() as u32).max(self.params.min);
            }
            self.eff = ((f64::from(self.eff) * self.params.decrease_factor).floor() as u32)
                .max(self.params.min);
            self.clean_streak = 0;
            self.probe_streak = 0;
        } else if self.window_success {
            let need = if self.ever_throttled {
                self.params.increase_after
            } else {
                1
            };
            self.clean_streak += 1;
            if self.clean_streak >= need {
                self.clean_streak = 0;
                let cap = if headroom_on {
                    self.safe_max
                } else {
                    self.params.max
                };
                if self.eff < cap {
                    let bump = if self.ever_throttled {
                        step
                    } else {
                        step.max(self.eff)
                    };
                    self.eff = cap.min(self.eff.saturating_add(bump));
                } else if headroom_on {
                    self.probe_streak += 1;
                    if self.probe_streak >= self.params.probe_after {
                        self.probe_streak = 0;
                        self.safe_max = self.params.max.min(self.safe_max.saturating_add(step));
                        self.eff = self.params.max.min(self.eff.saturating_add(step));
                    }
                }
            }
        }

        self.window_throttled = false;
        self.window_success = false;
        self.last_adjust = Some(now);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params(min: u32, max: u32) -> AdaptiveParams {
        AdaptiveParams {
            min,
            max,
            start: min,
            decrease_factor: 0.5,
            control_interval_ms: 1_000,
            increase_after: 2,
            increase_step: 1,
            headroom: 0.75,
            probe_after: 2,
        }
    }

    #[test]
    fn slow_start_doubles_until_max() {
        let mut c = AdaptiveController::new(params(1, 8));
        assert_eq!(c.limit(), 1);
        c.on_result(Some(200), 0, 100);
        assert_eq!(c.limit(), 2);
        c.on_result(Some(200), 0, 101);
        assert_eq!(c.limit(), 4);
        c.on_result(Some(200), 0, 102);
        assert_eq!(c.limit(), 8);
    }

    #[test]
    fn concurrent_429_burst_collapses_to_single_decrease_and_sets_headroom() {
        let mut p = params(2, 16);
        p.start = 8;
        let mut c = AdaptiveController::new(p);

        // Three concurrent 429s within 50ms -> only one multiplicative backoff!
        c.on_result(Some(429), 0, 10_000);
        assert_eq!(c.limit(), 4);
        assert_eq!(c.safe_max(), 6); // floor(8 * 0.75)

        c.on_result(Some(429), 0, 10_020);
        c.on_result(Some(429), 0, 10_050);
        assert_eq!(c.limit(), 4);

        // Next interval can decrease again
        c.on_result(Some(429), 0, 11_000);
        assert_eq!(c.limit(), 2);
        assert_eq!(c.safe_max(), 3); // floor(4 * 0.75)
    }

    #[test]
    fn gentle_probe_parks_at_safe_max_then_reprobes() {
        let mut p = params(2, 10);
        p.start = 8;
        let mut c = AdaptiveController::new(p);

        c.on_result(Some(429), 0, 1_000);
        assert_eq!(c.limit(), 4);
        assert_eq!(c.safe_max(), 6);

        // Non-429 5xx errors neither increase nor decrease
        c.on_result(Some(500), 0, 2_000);
        assert_eq!(c.limit(), 4);

        // increase_after = 2 clean intervals -> 4 -> 5 -> 6 (cap = safe_max = 6)
        c.on_result(Some(200), 0, 3_000);
        assert_eq!(c.limit(), 4);
        c.on_result(Some(200), 0, 4_000);
        assert_eq!(c.limit(), 5);

        c.on_result(Some(200), 0, 5_000);
        c.on_result(Some(200), 0, 6_000);
        assert_eq!(c.limit(), 6);

        // Parked at safe_max=6; probe_after=2 clean decision cycles (each needs 2 intervals) -> lifts to 7
        c.on_result(Some(200), 0, 7_000);
        c.on_result(Some(200), 0, 8_000);
        assert_eq!(c.limit(), 6); // probe_streak=1
        c.on_result(Some(200), 0, 9_000);
        c.on_result(Some(200), 0, 10_000);
        assert_eq!(c.limit(), 7);
        assert_eq!(c.safe_max(), 7);
    }

    #[test]
    fn update_params_preserves_learned_limit_and_clamps() {
        let mut c = AdaptiveController::new(params(2, 16));
        c.on_result(Some(200), 0, 100);
        c.on_result(Some(200), 0, 101);
        assert_eq!(c.limit(), 8);

        c.update_params(params(1, 5));
        assert_eq!(c.limit(), 5);
        assert_eq!(c.safe_max(), 5);
    }

    #[test]
    fn seed_clamps_bounds_and_resumes_additive_probing() {
        let mut c = AdaptiveController::new(params(2, 16));
        c.seed(4, Some(99));
        assert_eq!(c.limit(), 4);
        assert_eq!(c.safe_max(), 16);

        // Resumes additive probing (+step after increase_after=2 clean intervals), not slow-start doubling.
        c.on_result(Some(200), 0, 1_000);
        assert_eq!(c.limit(), 4);
        c.on_result(Some(200), 0, 2_000);
        assert_eq!(c.limit(), 5);

        let mut c2 = AdaptiveController::new(params(2, 16));
        c2.seed(1, Some(10));
        assert_eq!(c2.limit(), 2);
        assert_eq!(c2.safe_max(), 10);
    }
}
