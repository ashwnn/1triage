use crate::util::stable_hash;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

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
    /// File hash.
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
}

/// Normalized internal alert model.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Alert {
    /// Internal or source alert id.
    pub id: String,
    /// Owning 1triage tenant.
    #[serde(default)]
    pub tenant_id: String,
    /// Alert source.
    pub source: Source,
    /// Detection rule.
    pub rule: RuleRef,
    /// Source severity label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<String>,
    /// Alert occurrence time.
    pub time: DateTime<Utc>,
    /// Extracted entities.
    #[serde(default)]
    pub entities: Vec<Entity>,
    /// MITRE ATT&CK tactic/technique tags.
    #[serde(default)]
    pub mitre: Vec<String>,
    /// Original vendor payload. Treat as untrusted data.
    #[serde(default)]
    pub raw: Value,
    /// Additional normalized metadata.
    #[serde(default)]
    pub metadata: Map<String, Value>,
}

impl Alert {
    /// Stable dedupe/correlation fingerprint for source, rule, entities, and minute bucket.
    pub fn fingerprint(&self) -> String {
        let mut entities = self.entities.clone();
        entities.sort_by(|a, b| (a.kind.as_str(), &a.value).cmp(&(b.kind.as_str(), &b.value)));
        entities.dedup();
        let minute_bucket = self.time.timestamp() / 60;
        let material = serde_json::json!({
            "source": self.source.siem,
            "rule": self.rule.id,
            "entities": entities,
            "minute_bucket": minute_bucket,
        });
        stable_hash(&material).unwrap_or_else(|_| "fingerprint-error".to_string())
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
    /// Optional source confidence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<f64>,
    /// Observation time.
    pub observed_at: DateTime<Utc>,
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
}
