use super::client::{interpolate_encoded, json_headers, HttpJsonClient};
use crate::{EgressClass, Enricher, EnrichmentTier, Result};
use async_trait::async_trait;
use reqwest::header::HeaderValue;
use serde::Deserialize;
use serde_json::Value;
use triage_core::{Entity, EntityType, Fact};

/// Default AbuseIPDB v2 check endpoint. `{value}` is replaced with the encoded IP.
pub const ABUSEIPDB_DEFAULT_ENDPOINT: &str =
    "https://api.abuseipdb.com/api/v2/check?ipAddress={value}&maxAgeInDays=90";

/// Minimal typed AbuseIPDB response.
#[derive(Debug, Deserialize)]
struct AbuseResponse {
    data: AbuseData,
}

#[derive(Debug, Deserialize)]
struct AbuseData {
    #[serde(default, rename = "abuseConfidenceScore")]
    abuse_confidence_score: Option<u32>,
    #[serde(default, rename = "isWhitelisted")]
    is_whitelisted: Option<bool>,
    #[serde(default, rename = "totalReports")]
    total_reports: Option<u32>,
    #[serde(default, rename = "countryCode")]
    country_code: Option<String>,
    #[serde(default, rename = "usageType")]
    usage_type: Option<String>,
    #[serde(default)]
    isp: Option<String>,
    #[serde(default)]
    domain: Option<String>,
    #[serde(default, rename = "lastReportedAt")]
    last_reported_at: Option<String>,
}

/// Tier-1 AbuseIPDB adapter. It performs HTTP GET lookups only.
pub struct AbuseIpDbEnricher {
    api_key: String,
    endpoint: String,
    http: HttpJsonClient,
}

impl AbuseIpDbEnricher {
    /// Construct with an API key and the default endpoint.
    pub fn new(api_key: impl Into<String>) -> Self {
        Self {
            api_key: api_key.into(),
            endpoint: ABUSEIPDB_DEFAULT_ENDPOINT.to_string(),
            http: HttpJsonClient::new(),
        }
    }

    /// Override the exact endpoint template. `{value}` or `{{value}}` is replaced.
    pub fn with_endpoint(mut self, endpoint: impl Into<String>) -> Self {
        self.endpoint = endpoint.into();
        self
    }
}

#[async_trait]
impl Enricher for AbuseIpDbEnricher {
    fn name(&self) -> &str {
        "abuseipdb"
    }

    fn supports(&self, entity_type: EntityType) -> bool {
        entity_type == EntityType::Ip
    }

    fn tier(&self) -> EnrichmentTier {
        EnrichmentTier::Tier1
    }

    fn egress_class(&self) -> EgressClass {
        EgressClass::External
    }

    async fn enrich(&self, entity: &Entity) -> Result<Vec<Fact>> {
        if entity.kind != EntityType::Ip {
            return Ok(Vec::new());
        }
        let mut headers = json_headers();
        headers.insert(
            "Key",
            HeaderValue::from_str(&self.api_key).map_err(|error| {
                crate::EnrichError::config(format!("invalid API key header: {error}"))
            })?,
        );
        let url = interpolate_encoded(&self.endpoint, entity.value.trim());
        let response: AbuseResponse = self.http.get_json(&url, headers).await?;
        let data = response.data;
        let mut facts = Vec::new();
        if let Some(score) = data.abuse_confidence_score {
            push(&mut facts, entity, "abuse_confidence_score", score.into());
            push(&mut facts, entity, "abuse_confidence", score.into());
        }
        if let Some(whitelisted) = data.is_whitelisted {
            push(
                &mut facts,
                entity,
                "abuseipdb_is_whitelisted",
                whitelisted.into(),
            );
        }
        if let Some(total) = data.total_reports {
            push(&mut facts, entity, "abuseipdb_total_reports", total.into());
        }
        for (key, value) in [
            ("country_code", data.country_code),
            ("usage_type", data.usage_type),
            ("isp", data.isp),
            ("network_domain", data.domain),
            ("abuseipdb_last_reported_at", data.last_reported_at),
        ] {
            if let Some(value) = value.filter(|value| !value.is_empty()) {
                push(&mut facts, entity, key, value.into());
            }
        }
        Ok(facts)
    }
}

fn push(facts: &mut Vec<Fact>, entity: &Entity, key: &str, value: Value) {
    let mut fact = Fact::new("abuseipdb", entity.value.clone(), key, value);
    fact.confidence = Some(0.9);
    facts.push(fact);
}
