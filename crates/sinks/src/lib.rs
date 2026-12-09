//! Delivery sinks for 1triage.
//!
//! This crate intentionally implements only single-attempt delivery mechanics.
//! Durable storage, retry backoff, dead-lettering, and catch-up scheduling are
//! owned by the server outbox. All network sinks therefore share these rules:
//!
//! - at most one HTTP transmission per `deliver` call;
//! - at-least-once semantics with a stable caller-supplied idempotency key;
//! - no retry loops or indefinite sleeping inside a sink;
//! - a per-sink token bucket that reports when another send is allowed;
//! - hard serialized payload caps before a network request is made;
//! - redacted debug/error handling for bearer tokens, webhook keys, HMAC
//!   secrets, and signatures.

mod generic_webhook;
mod grok;
mod grouping;
mod http;
mod payload;
mod priority;
mod rate_limit;
mod siem_writeback;
mod types;

pub use generic_webhook::{
    GenericWebhookConfig, GenericWebhookSink, DELIVERY_ID_HEADER, IDEMPOTENCY_KEY_HEADER,
    SIGNATURE_HEADER, TIMESTAMP_HEADER,
};
pub use grok::{GrokConfig, GrokSink};
pub use grouping::{group_alerts, AlertGroup, GroupingConfig, GroupingStrategy};
pub use payload::{CaseDecision, CaseInput, CasePayloadBuilder, PayloadBuildError};
pub use priority::{compare_outbox_priority, DeliveryPriority, PrioritizedDelivery};
pub use rate_limit::{
    RateLimit, TokenBucket, DEFAULT_RATE_LIMIT_PERIOD, DEFAULT_RATE_LIMIT_PERMITS,
};
pub use siem_writeback::{
    GenericHttpWriteback, GenericHttpWritebackConfig, SiemWriteback, SiemWritebackInput,
    WritebackOperation, WritebackTemplate, WritebackTemplates,
};
pub use types::{
    DeliveryContext, ErrorClass, Receipt, ReceiptStatus, SecretString, Severity, Sink, SinkError,
    DEFAULT_MAX_PAYLOAD_BYTES,
};
