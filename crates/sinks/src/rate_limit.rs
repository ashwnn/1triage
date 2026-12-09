use crate::types::SinkError;
use chrono::Utc;
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// Default sink send budget: 150 deliveries per hour.
pub const DEFAULT_RATE_LIMIT_PERMITS: u32 = 150;
/// Default period for [`TokenBucket::default`].
pub const DEFAULT_RATE_LIMIT_PERIOD: Duration = Duration::from_secs(60 * 60);

/// Information returned when a token is not currently available.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimit {
    /// Time until at least one token is expected to be available.
    pub retry_after: Duration,
}

#[derive(Debug)]
struct BucketState {
    tokens: f64,
    last_refill: Instant,
}

/// Interior-mutable continuously refilling token bucket.
///
/// Clones share the same token state, making the type suitable for a sink and
/// its outbox handle. The bucket never sleeps. `try_acquire` either consumes a
/// token or tells the caller how long to wait before the next send is allowed.
///
/// The bucket starts full. Refill is continuous at
/// `permits / period` tokens per second rather than in a single burst at the
/// end of the period.
pub struct TokenBucket {
    capacity: f64,
    refill_per_second: f64,
    configured_permits: u32,
    configured_period: Duration,
    state: Arc<Mutex<BucketState>>,
}

impl Clone for TokenBucket {
    fn clone(&self) -> Self {
        Self {
            capacity: self.capacity,
            refill_per_second: self.refill_per_second,
            configured_permits: self.configured_permits,
            configured_period: self.configured_period,
            state: Arc::clone(&self.state),
        }
    }
}

impl fmt::Debug for TokenBucket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenBucket")
            .field("configured_permits", &self.configured_permits)
            .field("configured_period", &self.configured_period)
            .field("tokens_available", &self.tokens_available())
            .finish()
    }
}

impl Default for TokenBucket {
    fn default() -> Self {
        // Grok's documented routine ceiling is 200 runs/hour. A token bucket
        // whose burst capacity is also 150 can admit nearly 300 sends in its
        // first hour when the bucket starts full. The sink default therefore
        // uses a burst capacity of one while retaining the same continuous
        // 150/hour refill rate.
        Self::leaky(DEFAULT_RATE_LIMIT_PERMITS, DEFAULT_RATE_LIMIT_PERIOD)
    }
}

impl TokenBucket {
    /// Construct a full token bucket whose burst capacity equals `permits`.
    ///
    /// This is appropriate when controlled bursts are acceptable. Use
    /// [`TokenBucket::leaky`] or [`TokenBucket::with_burst_capacity`] when the
    /// downstream quota is enforced in strict hourly windows.
    ///
    /// # Panics
    ///
    /// Panics when `permits` is zero or `period` is zero. Configuration loaders
    /// should validate these values before constructing the bucket.
    pub fn new(permits: u32, period: Duration) -> Self {
        assert!(permits > 0, "token bucket permits must be non-zero");
        assert!(!period.is_zero(), "token bucket period must be non-zero");
        let capacity = f64::from(permits);
        Self {
            capacity,
            refill_per_second: capacity / period.as_secs_f64(),
            configured_permits: permits,
            configured_period: period,
            state: Arc::new(Mutex::new(BucketState {
                tokens: capacity,
                last_refill: Instant::now(),
            })),
        }
    }

    /// Construct a conservative continuously refilling bucket with a burst
    /// capacity of one token. The first send can proceed immediately; later
    /// sends are paced at `period / permits` intervals.
    pub fn leaky(permits: u32, period: Duration) -> Self {
        Self::new(permits, period).with_burst_capacity(1)
    }

    /// Override burst capacity while preserving the configured continuous
    /// refill rate. The adjustment is intended for use immediately after
    /// construction, before the bucket is shared with workers.
    pub fn with_burst_capacity(mut self, burst_capacity: u32) -> Self {
        assert!(
            burst_capacity > 0,
            "token bucket burst capacity must be non-zero"
        );
        self.capacity = f64::from(burst_capacity);
        let mut state = self.lock_state();
        state.tokens = state.tokens.min(self.capacity);
        drop(state);
        self
    }

    /// Configured permit count.
    pub fn permits(&self) -> u32 {
        self.configured_permits
    }

    /// Configured refill period.
    pub fn period(&self) -> Duration {
        self.configured_period
    }

    /// Attempt to consume one token at the current instant.
    pub fn try_acquire(&self) -> Result<(), RateLimit> {
        self.try_acquire_at(Instant::now())
    }

    /// Attempt to consume one token at a supplied instant.
    ///
    /// This is crate-internal so tests and sink implementations cannot mint
    /// tokens by supplying artificial future instants.
    pub(crate) fn try_acquire_at(&self, now: Instant) -> Result<(), RateLimit> {
        let mut state = self.lock_state();
        self.refill(&mut state, now);
        if state.tokens >= 1.0 {
            state.tokens -= 1.0;
            return Ok(());
        }
        Err(RateLimit {
            retry_after: self.wait_for_one_token(state.tokens),
        })
    }

    /// Duration until one token is available at the current instant.
    ///
    /// Returns `None` when a send can proceed immediately. This is a
    /// non-consuming inspection method; callers that need atomic check-and-use
    /// behavior should use [`TokenBucket::try_acquire`].
    pub fn next_allowed_in(&self) -> Option<Duration> {
        self.next_allowed_in_at(Instant::now())
    }

    /// Instant-based variant of [`TokenBucket::next_allowed_in`].
    pub(crate) fn next_allowed_in_at(&self, now: Instant) -> Option<Duration> {
        let mut state = self.lock_state();
        self.refill(&mut state, now);
        if state.tokens >= 1.0 {
            None
        } else {
            Some(self.wait_for_one_token(state.tokens))
        }
    }

    /// Number of whole tokens currently available, primarily for metrics.
    pub fn tokens_available(&self) -> u32 {
        let mut state = self.lock_state();
        let now = Instant::now();
        self.refill(&mut state, now);
        state.tokens.floor().max(0.0) as u32
    }

    fn lock_state(&self) -> MutexGuard<'_, BucketState> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn refill(&self, state: &mut BucketState, now: Instant) {
        if now <= state.last_refill {
            return;
        }
        let elapsed = now.duration_since(state.last_refill).as_secs_f64();
        state.tokens = (state.tokens + elapsed * self.refill_per_second).min(self.capacity);
        state.last_refill = now;
    }

    fn wait_for_one_token(&self, tokens: f64) -> Duration {
        let deficit = (1.0 - tokens).max(0.0);
        if deficit == 0.0 {
            return Duration::ZERO;
        }
        Duration::from_secs_f64(deficit / self.refill_per_second)
    }
}

pub(crate) fn rate_limit_error(limit: RateLimit) -> SinkError {
    let retry_after = limit.retry_after;
    let next_allowed_at = chrono::Duration::from_std(retry_after)
        .map(|duration| Utc::now() + duration)
        .unwrap_or_else(|_| Utc::now());
    SinkError::RateLimited {
        retry_after,
        next_allowed_at,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clones_share_state() {
        let bucket = TokenBucket::new(1, Duration::from_secs(60));
        let clone = bucket.clone();
        assert!(bucket.try_acquire().is_ok());
        assert!(clone.try_acquire().is_err());
    }
}
