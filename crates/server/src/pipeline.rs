//! Pipeline abstraction used by HTTP ingestion endpoints.

use serde_json::Value;
use thiserror::Error;

/// Result of accepting and processing an inbound SIEM payload.
#[derive(Debug, Clone)]
pub struct IngestOutcome {
    /// Tenant id.
    pub tenant_id: String,
    /// Source name.
    pub source: String,
    /// Normalized alert ids.
    pub alert_ids: Vec<String>,
    /// Correlated case ids.
    pub case_ids: Vec<String>,
    /// Whether this payload deduplicated to existing work.
    pub duplicate: bool,
    /// Original payload retained for diagnostics in tests.
    pub payload: Value,
}

/// Errors produced by a triage pipeline.
#[derive(Debug, Error)]
pub enum PipelineError {
    /// Input cannot be normalized.
    #[error("invalid alert payload: {0}")]
    InvalidInput(String),
    /// Internal processing error.
    #[error("pipeline error: {0}")]
    Internal(String),
}

/// Async ingestion pipeline. Production wiring lives in `service`; tests can substitute mocks.
#[async_trait::async_trait]
pub trait Pipeline: Send + Sync + std::fmt::Debug {
    /// Process one source-specific payload.
    async fn submit(
        &self,
        tenant_id: &str,
        source: &str,
        payload: Value,
    ) -> Result<IngestOutcome, PipelineError>;
}
