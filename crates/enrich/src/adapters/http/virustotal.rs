use super::client::{interpolate_encoded, json_headers, HttpJsonClient};
use crate::{EgressClass, Enricher, EnrichmentTier, Result};
use async_trait::async_trait;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use reqwest::header::HeaderValue;
use serde::Deserialize;
use serde_json::Value;
use std::collections::HashMap;
use triage_core::{Entity, EntityType, Fact};

/// Tier-2 VirusTotal v3 adapter.
///
/// This adapter performs only read-only HTTP GET lookups. For file indicators
/// the hash is placed in `/files/{hash}`; file bytes are never uploaded.
pub struct VirusTotalEnricher {
    api_key: String,
    endpoint_templates: HashMap<EntityType, String>,
    tier: EnrichmentTier,
    http: HttpJsonClient,
}

impl VirusTotalEnricher {
    /// Construct with an API key and standard v3 endpoint templates.
    pub fn new(api_key: impl Into<String>) -> Self {
        let endpoint_templates = HashMap::from([
            (
                EntityType::Hash,
                "https://www.virustotal.com/api/v3/files/{value}".to_string(),
            ),
            (
                EntityType::Domain,
                "https://www.virustotal.com/api/v3/domains/{value}".to_string(),
            ),
            (
                EntityType::Ip,
                "https://www.virustotal.com/api/v3/ip_addresses/{value}".to_string(),
            ),
            (
                EntityType::Url,
                "https://www.virustotal.com/api/v3/urls/{value}".to_string(),
            ),
        ]);
        Self {
            api_key: api_key.into(),
            endpoint_templates,
            tier: EnrichmentTier::Tier2,
            http: HttpJsonClient::new(),
        }
    }

    /// Opt into a different execution tier.
    pub fn with_tier(mut self, tier: EnrichmentTier) -> Self {
        self.tier = tier;
        self
    }

    /// Override the exact endpoint template for one entity type.
    pub fn with_endpoint_template(
        mut self,
        entity_type: EntityType,
        endpoint: impl Into<String>,
    ) -> Self {
        self.endpoint_templates.insert(entity_type, endpoint.into());
        self
    }
}

#[async_trait]
impl Enricher for VirusTotalEnricher {
    fn name(&self) -> &str {
        "virustotal"
    }

    fn supports(&self, entity_type: EntityType) -> bool {
        self.endpoint_templates.contains_key(&entity_type)
    }

    fn tier(&self) -> EnrichmentTier {
        self.tier
    }

    fn egress_class(&self) -> EgressClass {
        EgressClass::External
    }

    async fn enrich(&self, entity: &Entity) -> Result<Vec<Fact>> {
        let Some(template) = self.endpoint_templates.get(&entity.kind) else {
            return Ok(Vec::new());
        };
        let mut headers = json_headers();
        headers.insert(
            "x-apikey",
            HeaderValue::from_str(&self.api_key).map_err(|error| {
                crate::EnrichError::config(format!("invalid API key header: {error}"))
            })?,
        );
        let lookup_value = virus_total_lookup_value(entity);
        let url = interpolate_encoded(template, &lookup_value);
        let response: VirusTotalResponse = self.http.get_json(&url, headers).await?;
        let attributes = response.data.attributes;
        let stats = attributes.last_analysis_stats;
        let mut facts = Vec::new();
        if let Some(stats) = stats {
            push(&mut facts, entity, "detections", stats.malicious.into());
            push(&mut facts, entity, "positives", stats.malicious.into());
            let total = stats
                .harmless
                .saturating_add(stats.malicious)
                .saturating_add(stats.suspicious)
                .saturating_add(stats.undetected)
                .saturating_add(stats.timeout);
            push(
                &mut facts,
                entity,
                "vt_malicious_votes",
                stats.malicious.into(),
            );
            push(
                &mut facts,
                entity,
                "vt_suspicious_votes",
                stats.suspicious.into(),
            );
            push(&mut facts, entity, "vt_total_engines", total.into());
            if total > 0 {
                let ratio = f64::from(stats.malicious) / f64::from(total);
                if let Some(ratio) = serde_json::Number::from_f64(ratio) {
                    push(
                        &mut facts,
                        entity,
                        "vt_detection_ratio",
                        Value::Number(ratio),
                    );
                }
            }
        }
        if let Some(reputation) = attributes.reputation {
            push(&mut facts, entity, "vt_reputation", reputation.into());
        }
        if let Some(date) = attributes.last_analysis_date {
            push(&mut facts, entity, "vt_last_analysis_date", date.into());
        }
        if let Some(name) = attributes.meaningful_name.filter(|name| !name.is_empty()) {
            push(&mut facts, entity, "vt_meaningful_name", name.into());
        }
        Ok(facts)
    }
}

fn virus_total_lookup_value(entity: &Entity) -> String {
    match entity.kind {
        EntityType::Hash => entity.value.trim().to_ascii_lowercase(),
        EntityType::Domain => entity
            .value
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase(),
        // VirusTotal URL object ids are base64url(URL) without padding.
        EntityType::Url => URL_SAFE_NO_PAD.encode(entity.value.trim().as_bytes()),
        _ => entity.value.trim().to_string(),
    }
}

#[derive(Debug, Deserialize)]
struct VirusTotalResponse {
    data: VirusTotalData,
}

#[derive(Debug, Deserialize)]
struct VirusTotalData {
    attributes: VirusTotalAttributes,
}

#[derive(Debug, Deserialize)]
struct VirusTotalAttributes {
    #[serde(default)]
    last_analysis_stats: Option<VirusTotalStats>,
    #[serde(default)]
    reputation: Option<i64>,
    #[serde(default)]
    last_analysis_date: Option<u64>,
    #[serde(default)]
    meaningful_name: Option<String>,
}

#[derive(Debug, Deserialize)]
struct VirusTotalStats {
    #[serde(default)]
    harmless: u32,
    #[serde(default)]
    malicious: u32,
    #[serde(default)]
    suspicious: u32,
    #[serde(default)]
    undetected: u32,
    #[serde(default)]
    timeout: u32,
}

fn push(facts: &mut Vec<Fact>, entity: &Entity, key: &str, value: Value) {
    let mut fact = Fact::new("virustotal", entity.value.clone(), key, value);
    fact.confidence = Some(0.8);
    facts.push(fact);
}
