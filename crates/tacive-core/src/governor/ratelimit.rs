//! Continuous token-bucket rate limiter for the RPM dimension.

#[derive(Debug, Clone)]
pub struct RateLimiter {
    rate_per_min: f64,
    burst: f64,
    tokens: f64,
    last_refill: u64,
    paused_until: u64,
}

impl RateLimiter {
    pub fn new(rate_per_min: f64, burst: f64, now: u64) -> Self {
        Self {
            rate_per_min: rate_per_min.max(0.0),
            burst: burst.max(1.0),
            tokens: burst.max(1.0),
            last_refill: now,
            paused_until: 0,
        }
    }

    pub fn rate(&self) -> f64 {
        self.rate_per_min
    }

    pub fn set_rate(&mut self, rpm: f64) {
        self.rate_per_min = rpm.max(0.0);
    }

    pub fn set_burst(&mut self, burst: f64) {
        self.burst = burst.max(1.0);
        self.tokens = self.tokens.min(self.burst);
    }

    pub fn pause_until(&mut self, ts: u64) {
        self.paused_until = self.paused_until.max(ts);
    }

    pub fn try_consume(&mut self, now: u64) -> bool {
        if now < self.paused_until {
            return false;
        }
        self.refill(now);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    pub fn available(&mut self, now: u64) -> f64 {
        if now < self.paused_until {
            return 0.0;
        }
        self.refill(now);
        self.tokens
    }

    pub fn ms_until_next(&mut self, now: u64) -> u64 {
        if now < self.paused_until {
            return self.paused_until - now;
        }
        self.refill(now);
        if self.tokens >= 1.0 {
            return 0;
        }
        let per_ms = self.rate_per_min / 60_000.0;
        if per_ms <= 0.0 {
            return 60_000;
        }
        ((1.0 - self.tokens) / per_ms).ceil() as u64
    }

    fn refill(&mut self, now: u64) {
        if now <= self.last_refill {
            return;
        }
        let per_ms = self.rate_per_min / 60_000.0;
        self.tokens = self
            .burst
            .min(self.tokens + (now - self.last_refill) as f64 * per_ms);
        self.last_refill = now;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spends_burst_then_refills() {
        let mut r = RateLimiter::new(60.0, 2.0, 0);
        assert!(r.try_consume(0));
        assert!(r.try_consume(0));
        assert!(!r.try_consume(0));
        assert_eq!(r.ms_until_next(0), 1_000);
        assert!(!r.try_consume(999));
        assert!(r.try_consume(1_000));
    }

    #[test]
    fn pause_blocks_until_expiry() {
        let mut r = RateLimiter::new(600.0, 5.0, 0);
        r.pause_until(500);
        assert!(!r.try_consume(100));
        assert_eq!(r.ms_until_next(100), 400);
        assert!(r.try_consume(500));
    }
}
