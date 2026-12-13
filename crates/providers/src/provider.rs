use crate::{ProviderCapabilities, ProviderError};
use async_trait::async_trait;
use triage_core::{DecisionRequest, DecisionResponse};

/// One decision-model adapter.
///
/// Implementations only translate wire formats: they carry no triage policy,
/// no retries beyond the configured timeout, and no hidden state. Every
/// implementation must be safe to share across tasks.
#[async_trait]
pub trait DecisionProvider: Send + Sync {
    /// Static capability declaration validated against packs at startup.
    fn capabilities(&self) -> ProviderCapabilities;

    /// Estimated maximum HTTP calls for one decision.
    fn reservation_calls(&self, _questions: usize) -> usize {
        1
    }

    /// Whether a positive assumed price is required for a spend limit.
    fn requires_assumed_price(&self) -> bool {
        !matches!(self.capabilities().provider.as_str(), "mock" | "local")
    }

    /// Evaluate the canonical request and return typed answers.
    ///
    /// Implementations must honor their configured timeout exactly once per
    /// call; retry policy belongs to the caller (routing/outbox layers).
    async fn decide(&self, request: &DecisionRequest) -> Result<DecisionResponse, ProviderError>;
}
