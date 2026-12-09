use super::client::{interpolate_encoded, json_headers, HttpJsonClient};
use crate::{EgressClass, Enricher, EnrichmentTier, Result};
use async_trait::async_trait;
use reqwest::header::HeaderValue;
use serde::Deserialize;
use serde_json::Value;
use triage_core::{Entity, EntityType, Fact};

/// Default GreyNoise community endpoint. `{value}` is replaced with the encoded IP.
pub const GREYNOISE_DEFAULT_ENDPOINT: &str = "https://api.greynoise.io/v3/community/{value}";

/// Minimal typed GreyNoise response.
#[derive(Debug, Deserialize)]
struct GreyNoiseResponse {
    #[serde(default)]
    noise: Option<bool>,
    #[serde(default)]
    riot: Option<bool>,
    #[serde(default)]
    classification: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    last_seen: Option<String>,
    #[serde(default)]
    message: Option<String>,
}

/// Tier-1 GreyNoise adapter using a configurable HTTP GET endpoint.
pub struct GreyNoiseEnricher {
    api_key: String,
    endpoint: String,
    http: HttpJsonClient,
}

impl GreyNoiseEnricher {
    /// Construct with an API key and the default community endpoint.
    pub fn new(api_key: impl Into<String>) -> Self {
        Self {
            api_key: api_key.into(),
            endpoint: GREYNOISE_DEFAULT_ENDPOINT.to_string(),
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
impl Enricher for GreyNoiseEnricher {
    fn name(&self) -> &str {
        "greynoise"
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
            "key",
            HeaderValue::from_str(&self.api_key).map_err(|error| {
                crate::EnrichError::config(format!("invalid API key header: {error}"))
            })?,
        );
        let url = interpolate_encoded(&self.endpoint, entity.value.trim());
        let response: GreyNoiseResponse = self.http.get_json(&url, headers).await?;
        let mut facts = Vec::new();
        if let Some(classification) = response
            .classification
            .filter(|classification| !classification.is_empty())
        {
            push(&mut facts, entity, "classification", classification.into());
        }
        if let Some(noise) = response.noise {
            push(&mut facts, entity, "noise", noise.into());
        }
        if let Some(riot) = response.riot {
            push(&mut facts, entity, "riot", riot.into());
        }
        if let Some(actor) = response
            .name
            .filter(|actor| !actor.is_empty() && actor != "unknown")
        {
            push(&mut facts, entity, "actor", actor.into());
        }
        if let Some(last_seen) = response.last_seen.filter(|value| !value.is_empty()) {
            push(&mut facts, entity, "last_seen", last_seen.into());
        }
        if facts.is_empty() {
            if let Some(message) = response.message.filter(|value| !value.is_empty()) {
                push(&mut facts, entity, "lookup_message", message.into());
            }
        }
        Ok(facts)
    }
}

fn push(facts: &mut Vec<Fact>, entity: &Entity, key: &str, value: Value) {
    let mut fact = Fact::new("greynoise", entity.value.clone(), key, value);
    fact.confidence = Some(0.85);
    facts.push(fact);
}
