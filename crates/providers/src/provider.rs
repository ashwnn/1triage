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

    /// Evaluate the canonical request and return typed answers.
    ///
    /// Implementations must honor their configured timeout exactly once per
    /// call; retry policy belongs to the caller (routing/outbox layers).
    async fn decide(&self, request: &DecisionRequest) -> Result<DecisionResponse, ProviderError>;
}
