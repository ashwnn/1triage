//! Ingest normalization and deterministic pre-filtering for 1triage.
//!
//! This crate converts SIEM-specific payloads — including the plugin
//! envelopes produced by the artifacts in `plugins/` — into the canonical
//! [`triage_core::Alert`] model, and provides the deterministic pre-filter
//! helpers (fingerprint dedupe, time-window grouping, allow/suppress matching,
//! hash-based sampling) that run before any model call.
//!
//! # Security contract
//!
//! Alert content is attacker-controlled data. Normalizers copy values; they
//! never evaluate, execute, or interpret payload strings as instructions,
//! queries, code, or path expressions. Field mappings for the generic
//! normalizer come from operator configuration, never from the payload, and
//! use only the safe dot-path subset documented in [`dotpath`] — deliberately
//! not JMESPath. If richer mapping is ever required, adopt a maintained
//! JMESPath crate rather than growing the mini-language.

mod dotpath;
mod entities;
mod generic;
mod prefilter;
mod siem;
mod timeparse;

pub use dotpath::{resolve_path, DotPath, DotPathError};
pub use entities::{
    classify_value, extract_entities_from_text, normalize_entity_value, EntitySet, MAX_ENTITY_LEN,
    MAX_EXTRACTED_ENTITIES,
};
pub use generic::FieldMap;
pub use prefilter::{
    window_group_key, DedupeCache, ListAction, MatchEntry, MatchList, PreFilter, PreFilterDecision,
    Sampler,
};
pub use timeparse::{parse_time_str, parse_time_value, TimeWarning};

use chrono::{DateTime, Utc};
use serde_json::Value;
use sha2::{Digest, Sha256};
use thiserror::Error;
use triage_core::{Alert, EntityType, RuleRef, Source};

/// Ingest errors.
#[derive(Debug, Error)]
pub enum IngestError {
    /// Payload cannot yield alert content (wrong shape, empty plugin envelope).
    #[error("invalid payload: {0}")]
    InvalidPayload(String),
    /// Source is unsupported.
    #[error("unsupported source `{0}`")]
    UnsupportedSource(String),
}

/// Result alias.
pub type Result<T> = std::result::Result<T, IngestError>;

/// Payload normalizer interface.
///
/// One implementation per SIEM source. Because some SIEM payloads carry
/// multiple detections (Sentinel incident alert arrays, Splunk result rows,
/// OpenSearch findings, Elastic rule-action batches), normalization returns
/// zero or more alerts rather than exactly one.
///
/// The simple two-argument [`Normalizer::normalize`] uses the current receipt
/// time as ingest time, which is the natural behavior at the HTTP edge.
/// [`Normalizer::normalize_at`] accepts the ingest time explicitly and is the
/// deterministic entry point used by replay, evaluation, and tests.
pub trait Normalizer {
    /// Source name, for example `wazuh` or `sentinel`.
    fn source(&self) -> &'static str;

    /// Normalize one plugin/SIEM payload into zero or more alerts.
    fn normalize(&self, tenant_id: &str, payload: Value) -> Result<Vec<Alert>> {
        self.normalize_at(tenant_id, payload, Utc::now())
    }

    /// Normalize with an explicit ingest timestamp. The ingest timestamp is
    /// the deterministic fallback for missing or invalid alert times.
    fn normalize_at(
        &self,
        tenant_id: &str,
        payload: Value,
        ingest_time: DateTime<Utc>,
    ) -> Result<Vec<Alert>>;
}

/// Generic dot-path normalizer.
#[derive(Debug, Clone, Default)]
pub struct GenericNormalizer {
    pub(crate) map: Option<FieldMap>,
}
/// Wazuh normalizer.
#[derive(Debug, Clone, Copy, Default)]
pub struct WazuhNormalizer;
/// Sentinel normalizer.
#[derive(Debug, Clone, Copy, Default)]
pub struct SentinelNormalizer;
/// Elastic normalizer.
#[derive(Debug, Clone, Copy, Default)]
pub struct ElasticNormalizer;
/// Splunk normalizer.
#[derive(Debug, Clone, Copy, Default)]
pub struct SplunkNormalizer;
/// OpenSearch normalizer.
#[derive(Debug, Clone, Copy, Default)]
pub struct OpenSearchNormalizer;
/// Graylog normalizer.
#[derive(Debug, Clone, Copy, Default)]
pub struct GraylogNormalizer;

/// Return a built-in normalizer by SIEM source name, or `None` for unknown
/// sources. The generic normalizer uses the documented default field map;
/// construct [`GenericNormalizer`] with a custom [`FieldMap`] for
/// operator-configured mappings.
pub fn normalizer_for(source: &str) -> Option<Box<dyn Normalizer>> {
    match source {
        "generic" => Some(Box::new(GenericNormalizer::default())),
        "wazuh" => Some(Box::new(WazuhNormalizer)),
        "sentinel" => Some(Box::new(SentinelNormalizer)),
        "elastic" => Some(Box::new(ElasticNormalizer)),
        "splunk" => Some(Box::new(SplunkNormalizer)),
        "opensearch" => Some(Box::new(OpenSearchNormalizer)),
        "graylog" => Some(Box::new(GraylogNormalizer)),
        _ => None,
    }
}

/// Normalize a supported source with the built-in normalizers, using an
/// explicit ingest timestamp. This is the ingest pipeline entry point.
pub fn normalize_source(
    tenant_id: &str,
    source: &str,
    payload: Value,
    received_at: DateTime<Utc>,
) -> Result<Vec<Alert>> {
    if is_canonical_envelope(&payload) {
        return normalize_canonical_envelope(tenant_id, source, payload, received_at);
    }
    match normalizer_for(source) {
        Some(normalizer) => normalizer.normalize_at(tenant_id, payload, received_at),
        None => Err(IngestError::UnsupportedSource(source.to_string())),
    }
}

fn is_canonical_envelope(payload: &Value) -> bool {
    payload.get("schema").and_then(Value::as_str) == Some("1triage.ingest/v1")
        && payload.get("raw").is_some()
        && payload.get("external_id").is_some()
        && payload.get("title").is_some()
}

/// Normalize the canonical top-level `1triage.ingest/v1` envelope produced by
/// the integration artifacts. This form is deliberately distinct from the
/// older thin-plugin wrapper (`payload.alert`): canonical fields are already
/// SIEM-independent, so normalization preserves them directly instead of
/// guessing at a native alert shape inside `raw`.
fn normalize_canonical_envelope(
    tenant_id: &str,
    endpoint_source: &str,
    payload: Value,
    received_at: DateTime<Utc>,
) -> Result<Vec<Alert>> {
    let mut warnings = Vec::new();
    let occurred = payload.get("occurred_at").cloned().unwrap_or(Value::Null);
    let (time, warning) = parse_time_value(&occurred, received_at);
    if let Some(warning) = warning {
        warnings.push(warning.reason());
    }
    if occurred.is_null() {
        warnings.push("time_missing".into());
    }

    let id = payload
        .get("external_id")
        .and_then(value_to_string)
        .unwrap_or_else(|| stable_id(&payload));
    let title = payload
        .get("title")
        .and_then(value_to_string)
        .unwrap_or_else(|| "untitled alert".into());
    let rule = payload.get("rule").cloned().unwrap_or(Value::Null);
    let rule_id = rule
        .get("id")
        .and_then(value_to_string)
        .unwrap_or_else(|| title.clone());
    let rule_name = rule
        .get("name")
        .and_then(value_to_string)
        .unwrap_or_else(|| title.clone());
    let severity = payload
        .get("severity")
        .and_then(value_to_string)
        .map(|s| s.to_lowercase());

    let mut entities = EntitySet::new();
    if let Some(map) = payload.get("entities").and_then(Value::as_object) {
        for (key, values) in map {
            let singular = key.strip_suffix('s').unwrap_or(key);
            let kind = match singular {
                "host" => Some(EntityType::Host),
                "user" => Some(EntityType::User),
                "ip" => Some(EntityType::Ip),
                "domain" => Some(EntityType::Domain),
                "url" => Some(EntityType::Url),
                "hash" => Some(EntityType::Hash),
                "process" => Some(EntityType::Process),
                "file" => Some(EntityType::Other),
                "cloud_resource" => Some(EntityType::CloudAccount),
                _ => None,
            };
            if let Some(kind) = kind {
                if let Some(items) = values.as_array() {
                    for value in items.iter().filter_map(Value::as_str) {
                        entities.push(kind, value);
                    }
                } else if let Some(value) = values.as_str() {
                    entities.push(kind, value);
                }
            }
        }
    }

    let mut mitre = Vec::new();
    if let Some(value) = rule.pointer("/mitre/techniques") {
        collect_strings(value, &mut mitre);
    }
    if let Some(value) = rule.get("tags") {
        collect_strings(value, &mut mitre);
    }
    mitre.sort();
    mitre.dedup();

    let envelope_source = payload
        .get("source")
        .and_then(value_to_string)
        .unwrap_or_else(|| endpoint_source.to_string());
    let mut metadata = serde_json::Map::new();
    metadata.insert(
        "normalizer".into(),
        Value::String("canonical-envelope".into()),
    );
    if envelope_source != endpoint_source {
        metadata.insert(
            "envelope.source_mismatch".into(),
            Value::String(format!(
                "endpoint={endpoint_source},envelope={envelope_source}"
            )),
        );
    }
    if let Some(meta) = payload.get("metadata").and_then(Value::as_object) {
        for (key, value) in meta {
            metadata.insert(format!("envelope.{key}"), value.clone());
        }
    }
    if let Some(status) = payload.get("status").and_then(value_to_string) {
        metadata.insert("envelope.status".into(), Value::String(status));
    }
    if !warnings.is_empty() {
        warnings.sort();
        warnings.dedup();
        metadata.insert(
            "normalization_warnings".into(),
            Value::Array(warnings.into_iter().map(Value::String).collect()),
        );
    }

    Ok(vec![Alert {
        id,
        tenant_id: tenant_id.into(),
        source: Source {
            siem: envelope_source,
            instance: payload
                .pointer("/metadata/collector_host")
                .and_then(value_to_string),
            workspace: payload
                .pointer("/metadata/workspace")
                .and_then(value_to_string),
            url: payload.get("url").and_then(value_to_string),
        },
        rule: RuleRef {
            id: rule_id,
            name: rule_name,
            description: rule.get("description").and_then(value_to_string),
        },
        severity,
        time,
        entities: entities.into_vec(),
        mitre,
        raw: payload.get("raw").cloned().unwrap_or(payload.clone()),
        metadata,
    }])
}

/// Result of recognizing and unwrapping a `1triage.ingest/v1` envelope.
#[derive(Debug, Clone)]
pub struct EnvelopeParts {
    /// Whether the payload carried the ingest envelope schema marker.
    pub is_envelope: bool,
    /// The inner SIEM payload (alert content), or the original value when
    /// this is not an envelope.
    pub inner: Value,
    /// Plugin-reported installation id, when present.
    pub installation_id: Option<String>,
    /// Plugin metadata object (`name`/`version`/`kind`), when present.
    pub plugin: Option<Value>,
    /// Transport mechanism string, when present.
    pub mechanism: Option<String>,
    /// Plugin-side parse error, when the SIEM payload could not be parsed.
    pub parse_error: Option<String>,
    /// Envelope send time string, when present.
    pub sent_at: Option<String>,
}

/// Unwrap schema-marked `1triage.ingest/v1` envelopes; all other payloads
/// pass through unchanged. Only the exact schema marker triggers unwrapping:
/// payloads cannot smuggle envelope semantics into unrelated shapes.
pub fn unwrap_envelope(payload: Value) -> EnvelopeParts {
    let is_envelope = payload.get("schema").and_then(Value::as_str) == Some("1triage.ingest/v1");
    if !is_envelope {
        return EnvelopeParts {
            is_envelope: false,
            inner: payload,
            installation_id: None,
            plugin: None,
            mechanism: None,
            parse_error: None,
            sent_at: None,
        };
    }
    let inner = payload
        .pointer("/payload/alert")
        .cloned()
        .or_else(|| payload.get("payload").cloned())
        .unwrap_or(Value::Null);
    EnvelopeParts {
        is_envelope,
        inner,
        installation_id: payload.get("installation_id").and_then(value_to_string),
        plugin: payload.get("plugin").cloned(),
        mechanism: payload
            .pointer("/transport/mechanism")
            .and_then(value_to_string),
        parse_error: payload
            .pointer("/transport/parse_error")
            .or_else(|| payload.pointer("/payload/parse_error"))
            .and_then(value_to_string),
        sent_at: payload.get("sent_at").and_then(value_to_string),
    }
}

/// Convert a scalar JSON value to a string. Strings pass through, numbers and
/// booleans render in their canonical scalar form; anything else is absent.
pub(crate) fn value_to_string(value: &Value) -> Option<String> {
    match value {
        Value::String(text) if !text.is_empty() => Some(text.clone()),
        Value::Number(number) => Some(number.to_string()),
        Value::Bool(value) => Some(value.to_string()),
        _ => None,
    }
}

/// Collect every string in a nested value (arrays/objects flattened), in
/// document order. Used for MITRE tag arrays with tolerant shapes.
pub(crate) fn collect_strings(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::String(text) => out.push(text.clone()),
        Value::Array(items) => {
            for item in items {
                collect_strings(item, out);
            }
        }
        Value::Object(map) => {
            for item in map.values() {
                collect_strings(item, out);
            }
        }
        _ => {}
    }
}

/// Content-derived deterministic alert id fragment. Identical payloads yield
/// identical ids, which is exactly what dedupe wants for source payloads that
/// carry no id of their own.
pub(crate) fn stable_id(value: &Value) -> String {
    let mut hasher = Sha256::new();
    hasher.update(serde_json::to_string(value).unwrap_or_default().as_bytes());
    format!("a_{}", &hex::encode(hasher.finalize())[..16])
}
