use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;
use thiserror::Error;

/// Default maximum serialized JSON payload size used by network sinks.
///
/// Grok routine bodies are read by an LLM, so small payloads are preferable. The
/// value is deliberately conservative and can be raised or lowered per sink.
pub const DEFAULT_MAX_PAYLOAD_BYTES: usize = 16 * 1024;

/// A secret string whose debug representation is redacted.
///
/// The type intentionally does not implement `Display`, `Serialize`, or
/// `Deserialize`. Secrets should normally be supplied by an environment or
/// secret-store integration at process startup, and must not appear in logs or
/// persisted delivery receipts.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretString(String);

impl SecretString {
    /// Wrap a secret value.
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    pub(crate) fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString(<redacted>)")
    }
}

impl From<&str> for SecretString {
    fn from(value: &str) -> Self {
        Self::new(value)
    }
}

impl From<String> for SecretString {
    fn from(value: String) -> Self {
        Self::new(value)
    }
}

/// Normalized severity used for outbox priority ordering.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Explicitly informational.
    Informational,
    /// Low severity.
    Low,
    /// Medium severity.
    Medium,
    /// High severity.
    High,
    /// Critical severity.
    Critical,
    /// Missing or unrecognized source severity.
    #[default]
    Unknown,
}

impl Severity {
    /// Numeric priority rank. Larger values should be delivered earlier.
    pub fn rank(self) -> u8 {
        match self {
            Self::Informational => 0,
            Self::Unknown => 1,
            Self::Low => 2,
            Self::Medium => 3,
            Self::High => 4,
            Self::Critical => 5,
        }
    }

    /// Best-effort parser for common SIEM severity spellings.
    pub fn from_label(label: &str) -> Self {
        let normalized = label.trim().to_ascii_lowercase();
        match normalized.as_str() {
            "critical" | "crit" | "fatal" | "severe" | "sev1" | "p1" => Self::Critical,
            "high" | "important" | "major" | "sev2" | "p2" => Self::High,
            "medium" | "med" | "moderate" | "warning" | "warn" | "sev3" | "p3" => Self::Medium,
            "low" | "minor" | "sev4" | "p4" => Self::Low,
            "informational" | "information" | "info" | "notice" | "none" | "sev5" | "p5" => {
                Self::Informational
            }
            _ => Self::Unknown,
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Informational => "informational",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
            Self::Unknown => "unknown",
        })
    }
}

/// Delivery metadata owned by the durable outbox.
///
/// `idempotency_key` must remain stable across every retry of the same logical
/// delivery. `attempt` may change, but sinks must never use it to derive a new
/// idempotency key.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeliveryContext {
    /// Unique identifier for this logical delivery in the outbox.
    pub delivery_id: String,
    /// Stable idempotency key sent to downstream systems.
    pub idempotency_key: String,
    /// Related 1triage case identifier when one exists.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub case_id: Option<String>,
    /// Tenant that owns the case.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,
    /// Normalized severity used by priority scheduling.
    #[serde(default)]
    pub severity: Severity,
    /// Zero-based delivery attempt counter maintained by the outbox.
    #[serde(default)]
    pub attempt: u32,
    /// Time at which the delivery entered the outbox.
    pub enqueued_at: DateTime<Utc>,
    /// Small amount of non-secret structured metadata for adapters.
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
}

impl DeliveryContext {
    /// Construct context for a logical delivery.
    pub fn new(delivery_id: impl Into<String>, idempotency_key: impl Into<String>) -> Self {
        Self {
            delivery_id: delivery_id.into(),
            idempotency_key: idempotency_key.into(),
            case_id: None,
            tenant_id: None,
            severity: Severity::Unknown,
            attempt: 0,
            enqueued_at: Utc::now(),
            metadata: BTreeMap::new(),
        }
    }

    /// Attach a case id.
    pub fn with_case_id(mut self, case_id: impl Into<String>) -> Self {
        self.case_id = Some(case_id.into());
        self
    }

    /// Attach a tenant id.
    pub fn with_tenant_id(mut self, tenant_id: impl Into<String>) -> Self {
        self.tenant_id = Some(tenant_id.into());
        self
    }

    /// Set normalized severity.
    pub fn with_severity(mut self, severity: Severity) -> Self {
        self.severity = severity;
        self
    }

    /// Set the outbox attempt counter.
    pub fn with_attempt(mut self, attempt: u32) -> Self {
        self.attempt = attempt;
        self
    }

    /// Set the original enqueue time.
    pub fn with_enqueued_at(mut self, enqueued_at: DateTime<Utc>) -> Self {
        self.enqueued_at = enqueued_at;
        self
    }

    /// Add non-secret metadata.
    pub fn with_metadata(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.metadata.insert(key.into(), value.into());
        self
    }
}

/// Machine-readable terminal delivery status represented by a receipt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReceiptStatus {
    /// The downstream endpoint returned a 2xx response. This means accepted,
    /// not necessarily that downstream work has completed.
    Accepted,
}

/// Machine-readable receipt for an accepted at-least-once delivery attempt.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Receipt {
    /// Sink that accepted the delivery.
    pub sink: String,
    /// Outbox logical delivery id.
    pub delivery_id: String,
    /// Stable idempotency key used for this delivery.
    pub idempotency_key: String,
    /// Machine-readable status.
    pub status: ReceiptStatus,
    /// HTTP status returned by the remote endpoint when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_status: Option<u16>,
    /// Truncated, control-character-sanitized response body snippet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_snippet: Option<String>,
    /// Serialized request payload size in bytes.
    pub payload_bytes: usize,
    /// Time at which the accepting response was observed.
    pub accepted_at: DateTime<Utc>,
}

impl Receipt {
    /// Construct an accepted receipt.
    pub fn accepted(
        sink: impl Into<String>,
        context: &DeliveryContext,
        remote_status: Option<u16>,
        body_snippet: Option<String>,
        payload_bytes: usize,
    ) -> Self {
        Self {
            sink: sink.into(),
            delivery_id: context.delivery_id.clone(),
            idempotency_key: context.idempotency_key.clone(),
            status: ReceiptStatus::Accepted,
            remote_status,
            body_snippet,
            payload_bytes,
            accepted_at: Utc::now(),
        }
    }
}

/// Machine-readable classification for a delivery failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorClass {
    /// Local or remote rate limit. The caller should wait until the supplied
    /// retry time rather than immediately retrying.
    RateLimited,
    /// Remote 5xx or otherwise transient non-2xx response.
    RetryableRemote,
    /// Remote permanent non-2xx response. Retrying unchanged is not useful.
    PermanentRemote,
    /// The HTTP request timed out. The remote may or may not have accepted it.
    Timeout,
    /// A network/TLS/connection error occurred before a definitive response.
    Transport,
    /// Payload exceeded the configured serialized byte cap.
    PayloadTooLarge,
    /// Payload or template serialization failed.
    Serialization,
    /// Static sink configuration is invalid.
    InvalidConfig,
    /// Caller-supplied delivery metadata cannot be represented safely on the wire.
    InvalidDelivery,
    /// A writeback template references unavailable data or is malformed.
    Template,
}

impl ErrorClass {
    /// Whether an error in this class is generally safe for the outbox to retry.
    ///
    /// Retries use the same idempotency key because HTTP delivery is inherently
    /// at-least-once: a timeout can occur after the receiver has processed the
    /// request.
    pub fn is_retryable(self) -> bool {
        matches!(
            self,
            Self::RateLimited | Self::RetryableRemote | Self::Timeout | Self::Transport
        )
    }
}

/// Errors returned by sinks. No variant contains credentials or signatures.
#[derive(Debug, Error)]
pub enum SinkError {
    /// The sink-local token bucket has no available permit.
    #[error("sink rate limited; next send allowed in {retry_after:?} at {next_allowed_at}")]
    RateLimited {
        /// Duration the caller should wait before scheduling another attempt.
        retry_after: Duration,
        /// Approximate wall-clock time at which a token becomes available.
        next_allowed_at: DateTime<Utc>,
    },
    /// Serialized payload exceeded the configured cap.
    #[error("payload is {size} bytes, exceeding configured cap of {max} bytes")]
    PayloadTooLarge {
        /// Actual serialized payload size.
        size: usize,
        /// Configured cap.
        max: usize,
    },
    /// Remote endpoint completed the HTTP exchange with a non-2xx status.
    #[error("remote endpoint returned HTTP {status} ({class:?})")]
    RemoteStatus {
        /// Numeric HTTP status.
        status: u16,
        /// Retryability classification.
        class: ErrorClass,
        /// Truncated, sanitized response body snippet.
        body_snippet: Option<String>,
        /// Remote `Retry-After` hint when present and parseable.
        retry_after: Option<Duration>,
        /// Serialized request payload size.
        payload_bytes: usize,
    },
    /// HTTP request timed out.
    #[error("request timed out after {timeout:?}")]
    Timeout {
        /// Configured timeout.
        timeout: Duration,
    },
    /// Transport failed before a definitive response was received.
    #[error("transport failure before a delivery receipt could be produced")]
    Transport,
    /// Static sink configuration is invalid.
    #[error("invalid sink configuration: {0}")]
    InvalidConfig(String),
    /// Caller-supplied delivery metadata cannot safely be represented in transport headers.
    #[error("invalid delivery metadata: {0}")]
    InvalidDelivery(String),
    /// JSON serialization or deserialization failed.
    #[error("payload serialization failed: {0}")]
    Serialization(String),
    /// Writeback template rendering failed.
    #[error("writeback template render failed: {0}")]
    Template(String),
}

impl SinkError {
    /// Machine-readable class for this error.
    pub fn class(&self) -> ErrorClass {
        match self {
            Self::RateLimited { .. } => ErrorClass::RateLimited,
            Self::PayloadTooLarge { .. } => ErrorClass::PayloadTooLarge,
            Self::RemoteStatus { class, .. } => *class,
            Self::Timeout { .. } => ErrorClass::Timeout,
            Self::Transport => ErrorClass::Transport,
            Self::InvalidConfig(_) => ErrorClass::InvalidConfig,
            Self::InvalidDelivery(_) => ErrorClass::InvalidDelivery,
            Self::Serialization(_) => ErrorClass::Serialization,
            Self::Template(_) => ErrorClass::Template,
        }
    }

    /// Whether the outbox should normally retry this delivery.
    pub fn is_retryable(&self) -> bool {
        self.class().is_retryable()
    }

    /// Retry delay explicitly supplied by a local or remote rate limiter.
    pub fn retry_after(&self) -> Option<Duration> {
        match self {
            Self::RateLimited { retry_after, .. } => Some(*retry_after),
            Self::RemoteStatus { retry_after, .. } => *retry_after,
            _ => None,
        }
    }

    /// Helper for classifying remote status responses in callers that persist
    /// errors without storing the whole error value.
    pub fn remote_is_retryable(class: ErrorClass) -> bool {
        class.is_retryable()
    }
}

impl From<serde_json::Error> for SinkError {
    fn from(value: serde_json::Error) -> Self {
        Self::Serialization(value.to_string())
    }
}

/// Common asynchronous contract implemented by every delivery sink.
///
/// Implementations must perform at most one remote transmission per call. They
/// must not implement retry loops or sleep until a local rate limiter refills;
/// retry scheduling belongs to the durable outbox. Because a timeout can occur
/// after a remote system processes a request, delivery semantics are
/// at-least-once and callers must keep `DeliveryContext::idempotency_key`
/// stable across retries.
#[async_trait]
pub trait Sink: Send + Sync {
    /// Stable configured sink name.
    fn name(&self) -> &str;

    /// Attempt one delivery of a JSON payload.
    ///
    /// A `Receipt` is returned only when the sink can report acceptance. Remote
    /// non-2xx responses, timeouts, transport failures, local rate limits, and
    /// validation failures are returned as machine-classified `SinkError`s.
    async fn deliver(&self, payload: Value, context: DeliveryContext)
        -> Result<Receipt, SinkError>;
}
