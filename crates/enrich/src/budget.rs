use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Circuit-breaker tuning for one provider.
#[derive(Debug, Clone)]
pub struct CircuitBreakerPolicy {
    /// Consecutive failures required to open the circuit. Values below one are treated as one.
    pub failure_threshold: u32,
    /// Time before a single half-open probe is allowed.
    pub reset_timeout: Duration,
}

impl Default for CircuitBreakerPolicy {
    fn default() -> Self {
        Self {
            failure_threshold: 3,
            reset_timeout: Duration::from_secs(30),
        }
    }
}

/// Cost-cap representation in micro-USD (millionths of one US dollar).
///
/// Providers do not need exact billing integration to be capped: configure an
/// estimated lookup cost and a daily ceiling. The counter is deterministic and
/// reset at UTC midnight.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CostCap {
    /// Estimated cost of one provider lookup attempt.
    pub cost_per_lookup_micros: u64,
    /// Maximum estimated cost per UTC day.
    pub daily_cap_micros: u64,
}

/// Per-provider budget and failure-isolation controls.
#[derive(Debug, Clone)]
pub struct ProviderBudget {
    /// Maximum simultaneous in-flight calls for this provider.
    pub max_concurrency: usize,
    /// Simple fixed-window calls-per-minute limit (UTC minute boundary).
    pub rate_limit_per_minute: Option<u32>,
    /// Simple fixed-window calls-per-day limit (UTC day boundary).
    pub daily_quota: Option<u32>,
    /// Timeout around semaphore acquisition plus the provider call.
    pub timeout: Duration,
    /// Failure circuit breaker.
    pub circuit_breaker: CircuitBreakerPolicy,
    /// Optional deterministic cost cap.
    pub cost_cap: Option<CostCap>,
}

impl Default for ProviderBudget {
    fn default() -> Self {
        Self {
            max_concurrency: 4,
            rate_limit_per_minute: None,
            daily_quota: None,
            timeout: Duration::from_secs(2),
            circuit_breaker: CircuitBreakerPolicy::default(),
            cost_cap: None,
        }
    }
}

/// Machine-readable reason a budget controller denied a call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BudgetDenialReason {
    /// Fixed-window minute limit exhausted.
    RateLimited,
    /// Fixed-window daily quota exhausted.
    DailyQuotaExceeded,
    /// Daily cost cap would be exceeded.
    CostCapExceeded,
    /// Circuit is open, or a half-open probe is already in flight.
    CircuitOpen,
    /// Provider concurrency primitive became unavailable (should not normally occur).
    ConcurrencyUnavailable,
}

impl BudgetDenialReason {
    /// Stable snake-case representation.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RateLimited => "rate_limited",
            Self::DailyQuotaExceeded => "daily_quota_exceeded",
            Self::CostCapExceeded => "cost_cap_exceeded",
            Self::CircuitOpen => "circuit_open",
            Self::ConcurrencyUnavailable => "concurrency_unavailable",
        }
    }
}

/// Budget denial with an optional deterministic retry hint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BudgetDenial {
    /// Denial reason.
    pub reason: BudgetDenialReason,
    /// Suggested seconds until retry where the fixed-window/circuit policy knows it.
    pub retry_after_seconds: Option<u64>,
}

impl BudgetDenial {
    fn new(reason: BudgetDenialReason, retry_after_seconds: Option<u64>) -> Self {
        Self {
            reason,
            retry_after_seconds,
        }
    }
}

#[derive(Debug, Default)]
struct ProviderState {
    minute_index: Option<i64>,
    minute_calls: u64,
    day: Option<NaiveDate>,
    daily_calls: u64,
    daily_cost_micros: u64,
    consecutive_failures: u32,
    circuit_open_since: Option<DateTime<Utc>>,
    half_open_probe_in_flight: bool,
}

/// Runtime budget controller for one provider.
///
/// All counter transitions happen in a mutex and use fixed UTC windows. There
/// is no jitter or randomness, which makes behavior straightforward to test and
/// audit.
#[derive(Debug)]
pub struct ProviderController {
    name: String,
    budget: ProviderBudget,
    semaphore: Arc<Semaphore>,
    state: Mutex<ProviderState>,
}

impl ProviderController {
    /// Construct a shared controller.
    pub fn shared(name: impl Into<String>, budget: ProviderBudget) -> Arc<Self> {
        let permits = budget.max_concurrency.max(1);
        Arc::new(Self {
            name: name.into(),
            budget,
            semaphore: Arc::new(Semaphore::new(permits)),
            state: Mutex::new(ProviderState::default()),
        })
    }

    /// Provider name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Effective budget.
    pub fn budget(&self) -> &ProviderBudget {
        &self.budget
    }

    /// Acquire concurrency capacity and reserve one fixed-window/cost unit at the current time.
    pub async fn acquire(self: &Arc<Self>) -> Result<ProviderPermit, BudgetDenial> {
        self.acquire_at(Utc::now()).await
    }

    /// Acquire using an explicit timestamp. Exposing the timestamp keeps window
    /// behavior deterministic in tests.
    pub async fn acquire_at(
        self: &Arc<Self>,
        now: DateTime<Utc>,
    ) -> Result<ProviderPermit, BudgetDenial> {
        let semaphore = self
            .semaphore
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| BudgetDenial::new(BudgetDenialReason::ConcurrencyUnavailable, None))?;
        self.reserve(now)?;
        Ok(ProviderPermit {
            controller: self.clone(),
            _semaphore: semaphore,
        })
    }

    /// Record a successful provider call.
    pub fn record_success(&self) {
        self.record_success_at(Utc::now());
    }

    /// Record a successful provider call at an explicit timestamp.
    pub fn record_success_at(&self, _now: DateTime<Utc>) {
        let mut state = self.lock_state();
        state.consecutive_failures = 0;
        state.circuit_open_since = None;
        state.half_open_probe_in_flight = false;
    }

    /// Record a failed provider call.
    pub fn record_failure(&self) {
        self.record_failure_at(Utc::now());
    }

    /// Record a failed provider call at an explicit timestamp.
    pub fn record_failure_at(&self, now: DateTime<Utc>) {
        let mut state = self.lock_state();
        state.consecutive_failures = state.consecutive_failures.saturating_add(1);
        if state.half_open_probe_in_flight {
            state.half_open_probe_in_flight = false;
            state.circuit_open_since = Some(now);
        } else if state.consecutive_failures >= self.budget.circuit_breaker.failure_threshold.max(1)
        {
            state.circuit_open_since = Some(now);
        }
    }

    /// Current snapshot of fixed-window counters and circuit state, primarily for tests/metrics.
    pub fn snapshot(&self) -> ProviderBudgetSnapshot {
        let state = self.lock_state();
        ProviderBudgetSnapshot {
            minute_calls: state.minute_calls,
            daily_calls: state.daily_calls,
            daily_cost_micros: state.daily_cost_micros,
            consecutive_failures: state.consecutive_failures,
            circuit_open: state.circuit_open_since.is_some(),
            half_open_probe_in_flight: state.half_open_probe_in_flight,
        }
    }

    fn reserve(&self, now: DateTime<Utc>) -> Result<(), BudgetDenial> {
        let mut state = self.lock_state();
        let minute_index = now.timestamp().div_euclid(60);
        if state.minute_index != Some(minute_index) {
            state.minute_index = Some(minute_index);
            state.minute_calls = 0;
        }
        let day = now.date_naive();
        if state.day != Some(day) {
            state.day = Some(day);
            state.daily_calls = 0;
            state.daily_cost_micros = 0;
        }

        let mut half_open_probe = false;
        if let Some(open_since) = state.circuit_open_since {
            let elapsed = now
                .signed_duration_since(open_since)
                .to_std()
                .unwrap_or(Duration::ZERO);
            if elapsed < self.budget.circuit_breaker.reset_timeout
                || state.half_open_probe_in_flight
            {
                let retry = self
                    .budget
                    .circuit_breaker
                    .reset_timeout
                    .as_secs()
                    .saturating_sub(elapsed.as_secs());
                return Err(BudgetDenial::new(
                    BudgetDenialReason::CircuitOpen,
                    Some(retry.max(1)),
                ));
            }
            half_open_probe = true;
        }

        if let Some(limit) = self.budget.rate_limit_per_minute {
            if state.minute_calls >= u64::from(limit) {
                let retry = 60_u64.saturating_sub(now.timestamp().rem_euclid(60) as u64);
                return Err(BudgetDenial::new(
                    BudgetDenialReason::RateLimited,
                    Some(retry.max(1)),
                ));
            }
        }
        if let Some(limit) = self.budget.daily_quota {
            if state.daily_calls >= u64::from(limit) {
                return Err(BudgetDenial::new(
                    BudgetDenialReason::DailyQuotaExceeded,
                    None,
                ));
            }
        }
        let cost = self
            .budget
            .cost_cap
            .map(|cap| cap.cost_per_lookup_micros)
            .unwrap_or(0);
        if let Some(cap) = self.budget.cost_cap {
            if state.daily_cost_micros.saturating_add(cost) > cap.daily_cap_micros {
                return Err(BudgetDenial::new(BudgetDenialReason::CostCapExceeded, None));
            }
        }

        state.minute_calls = state.minute_calls.saturating_add(1);
        state.daily_calls = state.daily_calls.saturating_add(1);
        state.daily_cost_micros = state.daily_cost_micros.saturating_add(cost);
        if half_open_probe {
            state.half_open_probe_in_flight = true;
        }
        Ok(())
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, ProviderState> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// Owned concurrency/budget reservation. Call `success` or `failure` exactly
/// once when the provider call completes.
pub struct ProviderPermit {
    controller: Arc<ProviderController>,
    _semaphore: OwnedSemaphorePermit,
}

impl std::fmt::Debug for ProviderPermit {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ProviderPermit")
            .field("provider", &self.controller.name())
            .finish_non_exhaustive()
    }
}

impl ProviderPermit {
    /// Mark the reserved call successful and release concurrency.
    pub fn success(self) {
        self.controller.record_success();
    }

    /// Mark the reserved call successful at an explicit timestamp.
    pub fn success_at(self, now: DateTime<Utc>) {
        self.controller.record_success_at(now);
    }

    /// Mark the reserved call failed and release concurrency.
    pub fn failure(self) {
        self.controller.record_failure();
    }

    /// Mark the reserved call failed at an explicit timestamp.
    pub fn failure_at(self, now: DateTime<Utc>) {
        self.controller.record_failure_at(now);
    }
}

/// Observable budget controller state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProviderBudgetSnapshot {
    /// Calls reserved in the current UTC minute.
    pub minute_calls: u64,
    /// Calls reserved in the current UTC day.
    pub daily_calls: u64,
    /// Estimated cost reserved in the current UTC day.
    pub daily_cost_micros: u64,
    /// Current consecutive failure count.
    pub consecutive_failures: u32,
    /// Whether circuit is open.
    pub circuit_open: bool,
    /// Whether a half-open probe is in flight.
    pub half_open_probe_in_flight: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn at(seconds: i64) -> DateTime<Utc> {
        Utc.timestamp_opt(seconds, 0).unwrap()
    }

    #[tokio::test]
    async fn fixed_minute_quota_is_deterministic() {
        let budget = ProviderBudget {
            rate_limit_per_minute: Some(1),
            ..ProviderBudget::default()
        };
        let controller = ProviderController::shared("test", budget);
        let permit = controller.acquire_at(at(61)).await.unwrap();
        permit.success();
        let denial = controller.acquire_at(at(62)).await.unwrap_err();
        assert_eq!(denial.reason, BudgetDenialReason::RateLimited);
        controller.acquire_at(at(120)).await.unwrap().success();
    }

    #[tokio::test]
    async fn daily_cost_cap_counts_reserved_attempts() {
        let budget = ProviderBudget {
            cost_cap: Some(CostCap {
                cost_per_lookup_micros: 400,
                daily_cap_micros: 1000,
            }),
            ..ProviderBudget::default()
        };
        let controller = ProviderController::shared("test", budget);
        controller.acquire_at(at(0)).await.unwrap().success();
        controller.acquire_at(at(1)).await.unwrap().success();
        let denial = controller.acquire_at(at(2)).await.unwrap_err();
        assert_eq!(denial.reason, BudgetDenialReason::CostCapExceeded);
        assert_eq!(controller.snapshot().daily_cost_micros, 800);
    }

    #[tokio::test]
    async fn circuit_uses_single_half_open_probe() {
        let mut budget = ProviderBudget::default();
        budget.circuit_breaker.failure_threshold = 1;
        budget.circuit_breaker.reset_timeout = Duration::from_secs(10);
        let controller = ProviderController::shared("test", budget);
        controller
            .acquire_at(at(0))
            .await
            .unwrap()
            .failure_at(at(0));
        assert_eq!(
            controller.acquire_at(at(1)).await.unwrap_err().reason,
            BudgetDenialReason::CircuitOpen
        );
        let probe = controller.acquire_at(at(11)).await.unwrap();
        assert!(controller.snapshot().half_open_probe_in_flight);
        assert_eq!(
            controller.acquire_at(at(12)).await.unwrap_err().reason,
            BudgetDenialReason::CircuitOpen
        );
        probe.success();
        assert!(!controller.snapshot().circuit_open);
    }
}
