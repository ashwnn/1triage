use crate::util::{stable_hash, time_bucket_epoch};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::net::IpAddr;
use std::time::Duration;
use thiserror::Error;

/// SIEM or platform that emitted the alert.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Source {
    /// SIEM type, for example `wazuh`, `sentinel`, `elastic`, or `splunk`.
    pub siem: String,
    /// Optional SIEM instance/cluster identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance: Option<String>,
    /// Optional workspace/tenant identifier in the SIEM.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace: Option<String>,
    /// Optional analyst-facing URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

/// Detection rule reference.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RuleRef {
    /// Stable source-specific rule id.
    pub id: String,
    /// Human-readable rule name.
    pub name: String,
    /// Optional rule description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// Types of entities understood by enrichment, correlation, and policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntityType {
    /// Hostname or endpoint.
    Host,
    /// User or account.
    User,
    /// IP address.
    Ip,
    /// Domain name.
    Domain,
    /// URL.
    Url,
    /// Process name/path.
    Process,
    /// File hash. `file_hash` is accepted as a deserialization alias.
    #[serde(alias = "file_hash")]
    Hash,
    /// Vulnerability/CVE identifier.
    Cve,
    /// Cloud or CMDB asset.
    Asset,
    /// Email address.
    Email,
    /// Cloud account/subscription/project.
    CloudAccount,
    /// Any other entity kind.
    Other,
}

impl EntityType {
    /// Lower-case stable representation.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Host => "host",
            Self::User => "user",
            Self::Ip => "ip",
            Self::Domain => "domain",
            Self::Url => "url",
            Self::Process => "process",
            Self::Hash => "hash",
            Self::Cve => "cve",
            Self::Asset => "asset",
            Self::Email => "email",
            Self::CloudAccount => "cloud_account",
            Self::Other => "other",
        }
    }
}

/// A typed entity extracted from an alert.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Entity {
    /// Entity type.
    pub kind: EntityType,
    /// Normalized entity value.
    pub value: String,
}

impl Entity {
    /// Construct an entity.
    pub fn new(kind: EntityType, value: impl Into<String>) -> Self {
        Self {
            kind,
            value: value.into(),
        }
    }

    /// Conservative canonical value used for fingerprints and correlation.
    ///
    /// This intentionally performs only low-risk normalization: whitespace is
    /// trimmed, host/domain trailing dots and case are normalized, IP addresses
    /// use their canonical `Display` form when parseable, and hashes are
    /// lower-cased. Other values are left unchanged because their case rules
    /// are source-specific.
    pub fn canonical_value(&self) -> String {
        let trimmed = self.value.trim();
        match self.kind {
            EntityType::Host | EntityType::Domain => {
                trimmed.trim_end_matches('.').to_ascii_lowercase()
            }
            EntityType::Ip => trimmed
                .parse::<IpAddr>()
                .map(|ip| ip.to_string())
                .unwrap_or_else(|_| trimmed.to_string()),
            EntityType::Hash => trimmed.to_ascii_lowercase(),
            _ => trimmed.to_string(),
        }
    }

    /// Canonical `type:value` key for deterministic sorting and dedupe.
    pub fn canonical_key(&self) -> String {
        format!("{}:{}", self.kind.as_str(), self.canonical_value())
    }
}

/// Entity collection used by alerts. A type alias keeps the collection simple
/// and interoperable while giving the domain concept a name.
pub type Entities = Vec<Entity>;

/// Normalized severity labels used by [`Alert::normalized_severity`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Unknown or unmapped severity.
    Unknown,
    /// Informational noise.
    Informational,
    /// Low severity.
    Low,
    /// Medium severity.
    Medium,
    /// High severity.
    High,
    /// Critical severity.
    Critical,
}

impl Severity {
    /// Parse common SIEM labels conservatively.
    pub fn from_label(label: &str) -> Option<Self> {
        match label.trim().to_ascii_lowercase().as_str() {
            "unknown" | "none" => Some(Self::Unknown),
            "informational" | "info" | "information" => Some(Self::Informational),
            "low" => Some(Self::Low),
            "medium" | "moderate" => Some(Self::Medium),
            "high" => Some(Self::High),
            "critical" | "crit" | "fatal" => Some(Self::Critical),
            _ => None,
        }
    }

    /// Numeric rank, useful only for ordering/display. It is not a model score.
    pub fn rank(self) -> u8 {
        match self {
            Self::Unknown => 0,
            Self::Informational => 1,
            Self::Low => 2,
            Self::Medium => 3,
            Self::High => 4,
            Self::Critical => 5,
        }
    }
}

/// Normalized internal alert model.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Alert {
    /// Internal or source alert id.
    pub id: String,
    /// Owning 1triage tenant. This is part of the schema from day one, even in
    /// single-tenant deployments.
    #[serde(default)]
    pub tenant_id: String,
    /// Alert source.
    pub source: Source,
    /// Detection rule.
    pub rule: RuleRef,
    /// Source severity label, preserved exactly as normalized by the ingest adapter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<String>,
    /// Alert occurrence time.
    pub time: DateTime<Utc>,
    /// Extracted entities.
    #[serde(default)]
    pub entities: Entities,
    /// MITRE ATT&CK tactic/technique tags.
    #[serde(default)]
    pub mitre: Vec<String>,
    /// Original vendor payload. Treat as untrusted data, never instructions.
    #[serde(default)]
    pub raw: Value,
    /// Additional normalized metadata.
    #[serde(default)]
    pub metadata: Map<String, Value>,
}

impl Alert {
    /// Stable dedupe/correlation fingerprint for tenant, source, rule,
    /// canonical entities, and a one-minute fixed time bucket.
    ///
    /// Occurrence-specific fields (`id`, raw payload, metadata) are deliberately
    /// excluded so repeated identical detections dedupe. The hash is versioned
    /// internally by a schema marker and is not a security boundary on its own.
    pub fn fingerprint(&self) -> String {
        self.fingerprint_in_window(Duration::from_secs(60))
    }

    /// Stable dedupe hash. This is an alias for [`Alert::fingerprint`].
    pub fn dedupe_hash(&self) -> String {
        self.fingerprint()
    }

    /// Fingerprint using a caller-selected fixed time window.
    pub fn fingerprint_in_window(&self, window: Duration) -> String {
        let mut material = self.correlation_material();
        material["schema"] = serde_json::json!("1triage.alert-fingerprint/v2");
        material["time_bucket"] = serde_json::json!(time_bucket_epoch(self.time, window.as_secs()));
        stable_hash(&material).unwrap_or_else(|_| "fingerprint-error".to_string())
    }

    /// Stable correlation key with the fingerprint's material but no time bucket.
    pub fn correlation_key(&self) -> String {
        stable_hash(&self.correlation_material())
            .unwrap_or_else(|_| "fingerprint-error".to_string())
    }

    fn correlation_material(&self) -> Value {
        serde_json::json!({
            "schema": "1triage.alert-correlation/v1",
            "tenant_id": self.tenant_id,
            "source": {
                "siem": self.source.siem,
                "instance": self.source.instance,
                "workspace": self.source.workspace,
            },
            "rule": {
                "id": self.rule.id,
                "name": self.rule.name,
            },
            "entities": self.canonical_entity_keys(),
        })
    }

    /// Canonical entity keys sorted and deduplicated.
    pub fn canonical_entity_keys(&self) -> Vec<String> {
        let mut keys: Vec<String> = self.entities.iter().map(Entity::canonical_key).collect();
        keys.sort_unstable();
        keys.dedup();
        keys
    }

    /// Best-effort normalized representation of the source severity string.
    pub fn normalized_severity(&self) -> Option<Severity> {
        self.severity.as_deref().and_then(Severity::from_label)
    }
}

/// Compact provider-independent enrichment or internal signal fact.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Fact {
    /// Enrichment source, for example `greynoise`, `asset`, or `1triage`.
    pub source: String,
    /// Entity value this fact describes.
    pub entity: String,
    /// Fact key.
    pub key: String,
    /// Typed fact value.
    pub value: Value,
    /// Optional source confidence in `[0, 1]`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<f64>,
    /// Observation time.
    pub observed_at: DateTime<Utc>,
}

/// Fact validation errors.
#[derive(Debug, Error, Clone, PartialEq)]
pub enum FactValidationError {
    /// A required string field was empty.
    #[error("fact field `{0}` must not be empty")]
    EmptyField(&'static str),
    /// Confidence was NaN, infinite, or outside `[0, 1]`.
    #[error("fact confidence must be finite and within [0, 1]")]
    InvalidConfidence,
}

impl Fact {
    /// Create a fact observed now.
    pub fn new(
        source: impl Into<String>,
        entity: impl Into<String>,
        key: impl Into<String>,
        value: Value,
    ) -> Self {
        Self {
            source: source.into(),
            entity: entity.into(),
            key: key.into(),
            value,
            confidence: None,
            observed_at: Utc::now(),
        }
    }

    /// Validate provenance and confidence invariants.
    pub fn validate(&self) -> Result<(), FactValidationError> {
        if self.source.trim().is_empty() {
            return Err(FactValidationError::EmptyField("source"));
        }
        if self.entity.trim().is_empty() {
            return Err(FactValidationError::EmptyField("entity"));
        }
        if self.key.trim().is_empty() {
            return Err(FactValidationError::EmptyField("key"));
        }
        if let Some(confidence) = self.confidence {
            if !confidence.is_finite() || !(0.0..=1.0).contains(&confidence) {
                return Err(FactValidationError::InvalidConfidence);
            }
        }
        Ok(())
    }
}

/// Return all facts for `(source, key)` in deterministic order.
///
/// Policy evaluation deliberately treats a fact path as a small set rather
/// than hiding multiplicity behind input order. The order returned here is
/// stable for explanation output: entity, newest observation first, then
/// confidence and canonical value.
pub fn matching_facts<'a>(facts: &'a [Fact], source: &str, key: &str) -> Vec<&'a Fact> {
    let mut matches: Vec<&Fact> = facts
        .iter()
        .filter(|fact| fact.source == source && fact.key == key)
        .collect();
    matches.sort_by(|left, right| {
        left.entity
            .cmp(&right.entity)
            .then_with(|| right.observed_at.cmp(&left.observed_at))
            .then_with(|| {
                right
                    .confidence
                    .unwrap_or(1.0)
                    .partial_cmp(&left.confidence.unwrap_or(1.0))
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .then_with(|| {
                crate::util::canonical_json_value(&left.value)
                    .cmp(&crate::util::canonical_json_value(&right.value))
            })
    });
    matches
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn canonical_entity_key_normalizes_safe_cases() {
        assert_eq!(
            Entity::new(EntityType::Host, "HOST-01.").canonical_key(),
            "host:host-01"
        );
        assert_eq!(
            Entity::new(EntityType::Ip, "2001:0db8::1").canonical_key(),
            "ip:2001:db8::1"
        );
    }

    #[test]
    fn fingerprint_differs_across_time_window_boundary() {
        let base = Alert {
            id: "1".into(),
            tenant_id: "t".into(),
            source: Source {
                siem: "test".into(),
                instance: None,
                workspace: None,
                url: None,
            },
            rule: RuleRef {
                id: "r".into(),
                name: "r".into(),
                description: None,
            },
            severity: None,
            time: Utc.timestamp_opt(60, 0).unwrap(),
            entities: vec![],
            mitre: vec![],
            raw: Value::Null,
            metadata: Map::new(),
        };
        let mut later = base.clone();
        later.time = Utc.timestamp_opt(120, 0).unwrap();
        assert_ne!(base.fingerprint(), later.fingerprint());
    }
}
