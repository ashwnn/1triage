//! SIEM payload normalization, entity extraction, and deterministic pre-filtering.

mod dotpath;
mod entities;
mod timeparse;

pub use dotpath::{resolve_path, DotPath, DotPathError};
pub use entities::{
    classify_value, extract_entities_from_text, normalize_entity_value, EntitySet, MAX_ENTITY_LEN,
    MAX_EXTRACTED_ENTITIES,
};
pub use timeparse::{parse_time_str, parse_time_value, TimeWarning};

use chrono::{DateTime, Utc};
use once_cell::sync::Lazy;
use regex::Regex;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use thiserror::Error;
use triage_core::{Alert, Entity, EntityType, RuleRef, Source};

/// Ingest errors.
#[derive(Debug, Error)]
pub enum IngestError {
    /// Payload does not look like an object/event.
    #[error("invalid payload: {0}")]
    InvalidPayload(String),
    /// Source is unsupported.
    #[error("unsupported source `{0}`")]
    UnsupportedSource(String),
}

/// Result alias.
pub type Result<T> = std::result::Result<T, IngestError>;

/// Payload normalizer interface.
pub trait Normalizer {
    /// Source name.
    fn source(&self) -> &'static str;
    /// Normalize one plugin/SIEM payload into one or more alerts.
    fn normalize(
        &self,
        tenant_id: &str,
        payload: Value,
        received_at: DateTime<Utc>,
    ) -> Result<Vec<Alert>>;
}

/// Normalize a supported source with built-in heuristics.
pub fn normalize_source(
    tenant_id: &str,
    source: &str,
    payload: Value,
    received_at: DateTime<Utc>,
) -> Result<Vec<Alert>> {
    match source {
        "generic" => GenericNormalizer.normalize(tenant_id, payload, received_at),
        "wazuh" => WazuhNormalizer.normalize(tenant_id, payload, received_at),
        "sentinel" => SentinelNormalizer.normalize(tenant_id, payload, received_at),
        "elastic" => ElasticNormalizer.normalize(tenant_id, payload, received_at),
        "splunk" => SplunkNormalizer.normalize(tenant_id, payload, received_at),
        "opensearch" => OpenSearchNormalizer.normalize(tenant_id, payload, received_at),
        "graylog" => GraylogNormalizer.normalize(tenant_id, payload, received_at),
        other => Err(IngestError::UnsupportedSource(other.to_string())),
    }
}

/// Generic dot-path normalizer.
pub struct GenericNormalizer;
/// Wazuh normalizer.
pub struct WazuhNormalizer;
/// Sentinel normalizer.
pub struct SentinelNormalizer;
/// Elastic normalizer.
pub struct ElasticNormalizer;
/// Splunk normalizer.
pub struct SplunkNormalizer;
/// OpenSearch normalizer.
pub struct OpenSearchNormalizer;
/// Graylog normalizer.
pub struct GraylogNormalizer;

impl Normalizer for GenericNormalizer {
    fn source(&self) -> &'static str {
        "generic"
    }
    fn normalize(
        &self,
        tenant_id: &str,
        payload: Value,
        received_at: DateTime<Utc>,
    ) -> Result<Vec<Alert>> {
        Ok(vec![build_alert(
            tenant_id,
            "generic",
            &payload,
            received_at,
        )])
    }
}

impl Normalizer for WazuhNormalizer {
    fn source(&self) -> &'static str {
        "wazuh"
    }
    fn normalize(
        &self,
        tenant_id: &str,
        payload: Value,
        received_at: DateTime<Utc>,
    ) -> Result<Vec<Alert>> {
        let raw = unwrap_plugin_payload(payload);
        Ok(vec![build_alert(tenant_id, "wazuh", &raw, received_at)])
    }
}

impl Normalizer for SentinelNormalizer {
    fn source(&self) -> &'static str {
        "sentinel"
    }
    fn normalize(
        &self,
        tenant_id: &str,
        payload: Value,
        received_at: DateTime<Utc>,
    ) -> Result<Vec<Alert>> {
        let raw = unwrap_plugin_payload(payload);
        if let Some(alerts) = raw
            .get("alerts")
            .or_else(|| raw.pointer("/properties/alerts"))
            .and_then(Value::as_array)
        {
            if !alerts.is_empty() {
                return Ok(alerts
                    .iter()
                    .map(|item| {
                        let mut merged = item.clone();
                        if let Some(obj) = merged.as_object_mut() {
                            obj.insert("incident".into(), raw.clone());
                        }
                        build_alert(tenant_id, "sentinel", &merged, received_at)
                    })
                    .collect());
            }
        }
        Ok(vec![build_alert(tenant_id, "sentinel", &raw, received_at)])
    }
}

impl Normalizer for ElasticNormalizer {
    fn source(&self) -> &'static str {
        "elastic"
    }
    fn normalize(
        &self,
        tenant_id: &str,
        payload: Value,
        received_at: DateTime<Utc>,
    ) -> Result<Vec<Alert>> {
        let raw = unwrap_plugin_payload(payload);
        if let Some(alerts) = raw.get("alerts").and_then(Value::as_array) {
            if !alerts.is_empty() {
                return Ok(alerts
                    .iter()
                    .cloned()
                    .map(|item| build_alert(tenant_id, "elastic", &item, received_at))
                    .collect());
            }
        }
        Ok(vec![build_alert(tenant_id, "elastic", &raw, received_at)])
    }
}

impl Normalizer for SplunkNormalizer {
    fn source(&self) -> &'static str {
        "splunk"
    }
    fn normalize(
        &self,
        tenant_id: &str,
        payload: Value,
        received_at: DateTime<Utc>,
    ) -> Result<Vec<Alert>> {
        let raw = unwrap_plugin_payload(payload);
        if let Some(rows) = raw
            .get("results")
            .or_else(|| raw.get("rows"))
            .and_then(Value::as_array)
        {
            if !rows.is_empty() {
                return Ok(rows
                    .iter()
                    .map(|row| {
                        let mut merged = row.clone();
                        if let Some(obj) = merged.as_object_mut() {
                            obj.insert("splunk".into(), raw.clone());
                        }
                        build_alert(tenant_id, "splunk", &merged, received_at)
                    })
                    .collect());
            }
        }
        Ok(vec![build_alert(tenant_id, "splunk", &raw, received_at)])
    }
}

impl Normalizer for OpenSearchNormalizer {
    fn source(&self) -> &'static str {
        "opensearch"
    }
    fn normalize(
        &self,
        tenant_id: &str,
        payload: Value,
        received_at: DateTime<Utc>,
    ) -> Result<Vec<Alert>> {
        let raw = unwrap_plugin_payload(payload);
        Ok(vec![build_alert(
            tenant_id,
            "opensearch",
            &raw,
            received_at,
        )])
    }
}

impl Normalizer for GraylogNormalizer {
    fn source(&self) -> &'static str {
        "graylog"
    }
    fn normalize(
        &self,
        tenant_id: &str,
        payload: Value,
        received_at: DateTime<Utc>,
    ) -> Result<Vec<Alert>> {
        let raw = unwrap_plugin_payload(payload);
        Ok(vec![build_alert(tenant_id, "graylog", &raw, received_at)])
    }
}

fn unwrap_plugin_payload(payload: Value) -> Value {
    payload
        .get("alert")
        .or_else(|| payload.get("payload"))
        .or_else(|| payload.get("body"))
        .cloned()
        .unwrap_or(payload)
}

fn build_alert(tenant_id: &str, siem: &str, value: &Value, received_at: DateTime<Utc>) -> Alert {
    let id = first_string(
        value,
        &[
            "id",
            "_id",
            "alert_id",
            "event.id",
            "event.id",
            "properties.incidentId",
            "incident_id",
            "sid",
            "event_definition_id",
        ],
    )
    .unwrap_or_else(|| stable_id(value));
    let rule_id = first_string(
        value,
        &[
            "rule.id",
            "rule_id",
            "kibana.alert.rule.rule_id",
            "properties.additionalData.alertRuleId",
            "detector_id",
            "event_definition_id",
            "savedsearch_name",
        ],
    )
    .unwrap_or_else(|| "unknown".into());
    let rule_name = first_string(
        value,
        &[
            "rule.description",
            "rule.name",
            "kibana.alert.rule.name",
            "title",
            "properties.title",
            "event_definition_title",
            "savedsearch_name",
            "detector.name",
            "trigger.name",
        ],
    )
    .unwrap_or_else(|| rule_id.clone());
    let severity = first_string(
        value,
        &[
            "rule.level",
            "severity",
            "properties.severity",
            "kibana.alert.severity",
            "priority",
            "trigger.severity",
        ],
    );
    let time = first_string(
        value,
        &[
            "timestamp",
            "@timestamp",
            "time",
            "_time",
            "createdTimeUtc",
            "properties.createdTimeUtc",
            "event.timestamp",
            "triggered_date",
        ],
    )
    .and_then(|s| parse_time(&s))
    .unwrap_or(received_at);
    let mut metadata = serde_json::Map::new();
    metadata.insert("normalizer".into(), Value::String(siem.into()));
    let mut alert = Alert {
        id,
        tenant_id: tenant_id.to_string(),
        source: Source {
            siem: siem.into(),
            instance: first_string(
                value,
                &[
                    "manager.name",
                    "agent.name",
                    "server_host",
                    "workspace",
                    "properties.workspaceName",
                ],
            ),
            workspace: first_string(
                value,
                &["workspace", "properties.workspaceName", "workspaceName"],
            ),
            url: first_string(
                value,
                &[
                    "url",
                    "incidentUrl",
                    "properties.incidentUrl",
                    "results_link",
                ],
            ),
        },
        rule: RuleRef {
            id: rule_id,
            name: rule_name,
            description: first_string(
                value,
                &[
                    "rule.description",
                    "description",
                    "event_definition_description",
                ],
            ),
        },
        severity,
        time,
        entities: extract_entities(value),
        mitre: extract_strings(
            value,
            &[
                "rule.mitre.id",
                "mitre",
                "techniques",
                "properties.additionalData.techniques",
            ],
        ),
        raw: value.clone(),
        metadata,
    };
    if alert.entities.is_empty() {
        alert.metadata.insert(
            "entity_extraction".into(),
            Value::String("none_found".into()),
        );
    }
    alert
}

fn stable_id(value: &Value) -> String {
    let mut hasher = Sha256::new();
    hasher.update(serde_json::to_string(value).unwrap_or_default().as_bytes());
    format!("a_{}", hex::encode(hasher.finalize())[..16].to_string())
}

fn first_string(value: &Value, paths: &[&str]) -> Option<String> {
    paths.iter().find_map(|path| {
        let v = dot(value, path)?;
        match v {
            Value::String(s) if !s.is_empty() => Some(s.clone()),
            Value::Number(n) => Some(n.to_string()),
            Value::Bool(b) => Some(b.to_string()),
            _ => None,
        }
    })
}

fn dot<'a>(value: &'a Value, path: &str) -> Option<&'a Value> {
    let mut current = value;
    for part in path.split('.') {
        if let Some(array) = current.as_array() {
            let index = part.parse::<usize>().ok()?;
            current = array.get(index)?;
        } else {
            current = current.get(part)?;
        }
    }
    Some(current)
}

fn parse_time(input: &str) -> Option<DateTime<Utc>> {
    if let Ok(dt) = DateTime::parse_from_rfc3339(input) {
        return Some(dt.with_timezone(&Utc));
    }
    if let Ok(ts) = input.parse::<i64>() {
        let millis = if ts.abs() > 10_000_000_000 {
            ts
        } else {
            ts * 1000
        };
        return DateTime::from_timestamp_millis(millis);
    }
    chrono::NaiveDateTime::parse_from_str(input, "%Y-%m-%d %H:%M:%S")
        .ok()
        .map(|dt| dt.and_utc())
}

fn extract_strings(value: &Value, paths: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    for path in paths {
        if let Some(v) = dot(value, path) {
            match v {
                Value::String(s) => out.push(s.clone()),
                Value::Array(items) => out.extend(
                    items
                        .iter()
                        .filter_map(|item| item.as_str().map(str::to_string)),
                ),
                _ => {}
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

static IPV4_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"\b(?:\d{1,3}\.){3}\d{1,3}\b").unwrap());
static DOMAIN_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,63}\b").unwrap());
static URL_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r#"https?://[^\s\"']+"#).unwrap());
static EMAIL_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b").unwrap());
static HASH_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\b(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})\b").unwrap());
static CVE_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"\bCVE-\d{4}-\d{4,7}\b").unwrap());

/// Extract typed entities recursively from selected strings and common fields.
pub fn extract_entities(value: &Value) -> Vec<Entity> {
    let mut entities = HashSet::new();
    insert_field_entity(
        value,
        &[
            "host",
            "host.name",
            "agent.name",
            "computer",
            "src_host",
            "dest_host",
        ],
        EntityType::Host,
        &mut entities,
    );
    insert_field_entity(
        value,
        &[
            "user",
            "user.name",
            "dstuser",
            "account",
            "user_principal_name",
            "sender",
        ],
        EntityType::User,
        &mut entities,
    );
    insert_field_entity(
        value,
        &[
            "srcip",
            "source.ip",
            "src_ip",
            "destination.ip",
            "dest_ip",
            "ip",
            "dst_ip",
        ],
        EntityType::Ip,
        &mut entities,
    );
    insert_field_entity(
        value,
        &["process.name", "process", "Image", "process.executable"],
        EntityType::Process,
        &mut entities,
    );
    insert_field_entity(
        value,
        &["file.hash", "file_hash", "sha256", "hash"],
        EntityType::Hash,
        &mut entities,
    );
    let text = serde_json::to_string(value).unwrap_or_default();
    for cap in IPV4_RE.find_iter(&text).take(10) {
        entities.insert((EntityType::Ip, cap.as_str().to_string()));
    }
    for cap in URL_RE.find_iter(&text).take(10) {
        entities.insert((
            EntityType::Url,
            cap.as_str()
                .trim_end_matches([',', ')', ']', '}'])
                .to_string(),
        ));
    }
    for cap in EMAIL_RE.find_iter(&text).take(10) {
        entities.insert((EntityType::Email, cap.as_str().to_lowercase()));
    }
    for cap in HASH_RE.find_iter(&text).take(10) {
        entities.insert((EntityType::Hash, cap.as_str().to_lowercase()));
    }
    for cap in CVE_RE.find_iter(&text).take(10) {
        entities.insert((EntityType::Cve, cap.as_str().to_uppercase()));
    }
    // Domains are noisy inside JSON keys; only scan explicit full_log/message strings plus URLs.
    for key in ["full_log", "message", "event.original"] {
        if let Some(text) = dot(value, key).and_then(Value::as_str) {
            for cap in DOMAIN_RE.find_iter(text).take(10) {
                entities.insert((EntityType::Domain, cap.as_str().to_lowercase()));
            }
        }
    }
    entities
        .into_iter()
        .map(|(kind, value)| Entity::new(kind, value))
        .collect()
}

fn insert_field_entity(
    value: &Value,
    paths: &[&str],
    kind: EntityType,
    out: &mut HashSet<(EntityType, String)>,
) {
    for path in paths {
        if let Some(v) = dot(value, path).and_then(Value::as_str) {
            if !v.is_empty() {
                let normalized = if matches!(
                    kind,
                    EntityType::Ip | EntityType::Domain | EntityType::Url | EntityType::Hash
                ) {
                    v.to_lowercase()
                } else {
                    v.to_string()
                };
                out.insert((kind, normalized));
            }
        }
    }
}

/// Deterministic pre-filter helper.
pub struct PreFilter {
    /// Suppressed fingerprints.
    pub suppress: HashSet<String>,
    /// Allowed fingerprints. Empty means all allowed.
    pub allow: HashSet<String>,
    /// Raw log sampling numerator out of denominator.
    pub sample_numerator: u32,
    /// Raw log sampling denominator.
    pub sample_denominator: u32,
}

impl PreFilter {
    /// Whether an alert should proceed.
    pub fn allow_alert(&self, alert: &Alert, raw_log_mode: bool) -> bool {
        let fp = alert.fingerprint();
        if self.suppress.contains(&fp) {
            return false;
        }
        if !self.allow.is_empty() && !self.allow.contains(&fp) {
            return false;
        }
        if raw_log_mode && self.sample_denominator > 0 {
            return deterministic_sample(&fp, self.sample_numerator, self.sample_denominator);
        }
        true
    }
}

/// Deterministic hash-based sampling.
pub fn deterministic_sample(key: &str, numerator: u32, denominator: u32) -> bool {
    if denominator == 0 || numerator == 0 {
        return false;
    }
    if numerator >= denominator {
        return true;
    }
    let mut hasher = Sha256::new();
    hasher.update(key.as_bytes());
    let digest = hasher.finalize();
    let bucket = u64::from_be_bytes(digest[..8].try_into().expect("slice length fixed"))
        % denominator as u64;
    bucket < numerator as u64
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn wazuh_payload_normalizes_entities() {
        let payload = json!({"rule":{"id":"100","description":"Suspicious login","level":10},"timestamp":"2026-01-01T00:00:00Z","agent":{"name":"web01"},"data":{"srcip":"203.0.113.7","dstuser":"alice"},"full_log":"login from evil.example for alice@example.com hash e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"});
        let alerts = normalize_source("t", "wazuh", payload, Utc::now()).unwrap();
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].rule.id, "100");
        assert!(alerts[0]
            .entities
            .iter()
            .any(|e| e.kind == EntityType::Ip && e.value == "203.0.113.7"));
        assert!(alerts[0]
            .entities
            .iter()
            .any(|e| e.kind == EntityType::Host && e.value == "web01"));
    }

    #[test]
    fn splunk_results_expand() {
        let payload = json!({"savedsearch_name":"Notable","sid":"scheduler_1","results":[{"host":"web01","src_ip":"198.51.100.2"},{"host":"db01"}]});
        let alerts = normalize_source("t", "splunk", payload, Utc::now()).unwrap();
        assert_eq!(alerts.len(), 2);
    }

    #[test]
    fn deterministic_sampling_is_stable() {
        assert_eq!(
            deterministic_sample("same", 3, 10),
            deterministic_sample("same", 3, 10)
        );
        assert!(deterministic_sample("anything", 0, 10) == false);
        assert!(deterministic_sample("anything", 10, 10));
    }
}
