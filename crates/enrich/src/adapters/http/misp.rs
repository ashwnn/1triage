use super::client::{json_headers, HttpJsonClient};
use crate::{EgressClass, Enricher, EnrichmentTier, Result};
use async_trait::async_trait;
use reqwest::header::HeaderValue;
use serde::{Deserialize, Deserializer};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use triage_core::{Entity, EntityType, Fact};

/// Tier-1 MISP REST search adapter.
///
/// The exact endpoint is required/configurable because MISP is commonly hosted
/// inside the customer's trust boundary. By default this adapter is still
/// classified as external for privacy safety; call
/// [`MispEnricher::with_egress_class`] with [`EgressClass::Local`] only when the
/// endpoint is organization-internal and internal indicators are allowed.
pub struct MispEnricher {
    api_key: String,
    endpoint: String,
    http: HttpJsonClient,
    egress_class: EgressClass,
}

impl MispEnricher {
    /// Construct with an API key and exact restSearch endpoint.
    pub fn new(api_key: impl Into<String>, endpoint: impl Into<String>) -> Self {
        Self {
            api_key: api_key.into(),
            endpoint: endpoint.into(),
            http: HttpJsonClient::new(),
            egress_class: EgressClass::External,
        }
    }

    /// Override egress classification for an organization-internal MISP.
    pub fn with_egress_class(mut self, egress_class: EgressClass) -> Self {
        self.egress_class = egress_class;
        self
    }
}

#[async_trait]
impl Enricher for MispEnricher {
    fn name(&self) -> &str {
        "misp"
    }

    fn supports(&self, entity_type: EntityType) -> bool {
        matches!(
            entity_type,
            EntityType::Ip
                | EntityType::Domain
                | EntityType::Url
                | EntityType::Hash
                | EntityType::Email
                | EntityType::Host
        )
    }

    fn tier(&self) -> EnrichmentTier {
        EnrichmentTier::Tier1
    }

    fn egress_class(&self) -> EgressClass {
        self.egress_class
    }

    async fn enrich(&self, entity: &Entity) -> Result<Vec<Fact>> {
        if !self.supports(entity.kind) {
            return Ok(Vec::new());
        }
        let mut headers = json_headers();
        headers.insert(
            "Authorization",
            HeaderValue::from_str(&self.api_key).map_err(|error| {
                crate::EnrichError::config(format!("invalid API key header: {error}"))
            })?,
        );
        let body = json!({
            "returnFormat": "json",
            "value": entity.value.clone(),
            "to_ids": true,
        });
        let response: MispSearchResponse =
            self.http.post_json(&self.endpoint, headers, &body).await?;
        let attributes = response.attributes();
        if attributes.is_empty() {
            return Ok(Vec::new());
        }

        let mut facts = Vec::new();
        push(
            &mut facts,
            entity,
            "misp_match_count",
            (attributes.len() as u64).into(),
        );
        let mut event_ids = Vec::new();
        let mut categories = BTreeSet::new();
        let mut types = BTreeSet::new();
        let mut to_ids_count = 0u64;
        let mut exact_match_count = 0u64;
        for attribute in attributes {
            if attribute
                .value
                .as_deref()
                .is_some_and(|value| value.eq_ignore_ascii_case(entity.value.trim()))
            {
                exact_match_count += 1;
            }
            if let Some(event_id) = &attribute.event_id {
                if !event_ids.iter().any(|existing| existing == event_id) {
                    event_ids.push(event_id.clone());
                }
            }
            if let Some(category) = &attribute.category {
                categories.insert(category.clone());
            }
            if let Some(kind) = &attribute.kind {
                types.insert(kind.clone());
            }
            if attribute.to_ids.unwrap_or(false) {
                to_ids_count += 1;
            }
        }
        push(
            &mut facts,
            entity,
            "misp_event_ids",
            Value::Array(event_ids.into_iter().map(Value::String).collect()),
        );
        push(
            &mut facts,
            entity,
            "misp_categories",
            Value::Array(categories.into_iter().map(Value::String).collect()),
        );
        push(
            &mut facts,
            entity,
            "misp_types",
            Value::Array(types.into_iter().map(Value::String).collect()),
        );
        push(&mut facts, entity, "misp_to_ids_count", to_ids_count.into());
        push(
            &mut facts,
            entity,
            "misp_exact_match_count",
            exact_match_count.into(),
        );
        Ok(facts)
    }
}

#[derive(Debug, Deserialize)]
struct MispSearchResponse {
    #[serde(default)]
    response: Option<MispResponseBody>,
    #[serde(default, rename = "Attribute")]
    attributes: Vec<MispAttribute>,
}

impl MispSearchResponse {
    fn attributes(&self) -> &[MispAttribute] {
        if let Some(response) = &self.response {
            &response.attributes
        } else {
            &self.attributes
        }
    }
}

#[derive(Debug, Deserialize)]
struct MispResponseBody {
    #[serde(default, rename = "Attribute")]
    attributes: Vec<MispAttribute>,
}

#[derive(Debug, Deserialize)]
struct MispAttribute {
    #[serde(default, deserialize_with = "string_or_number")]
    event_id: Option<String>,
    #[serde(default)]
    category: Option<String>,
    #[serde(default, rename = "type")]
    kind: Option<String>,
    #[serde(default)]
    value: Option<String>,
    #[serde(default)]
    to_ids: Option<bool>,
}

fn string_or_number<'de, D>(deserializer: D) -> std::result::Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    let value = Option::<Value>::deserialize(deserializer)?;
    Ok(value.and_then(|value| match value {
        Value::String(text) => Some(text),
        Value::Number(number) => Some(number.to_string()),
        _ => None,
    }))
}

fn push(facts: &mut Vec<Fact>, entity: &Entity, key: &str, value: Value) {
    let mut fact = Fact::new("misp", entity.value.clone(), key, value);
    fact.confidence = Some(0.85);
    facts.push(fact);
}
