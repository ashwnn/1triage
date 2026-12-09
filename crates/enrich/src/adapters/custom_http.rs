use super::http::client::{interpolate_literal, json_headers, HttpJsonClient};
use crate::{EgressClass, Enricher, EnrichmentTier, Result};
use async_trait::async_trait;
use reqwest::header::{HeaderName, HeaderValue};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::str::FromStr;
use triage_core::{Entity, EntityType, Fact};

/// HTTP method supported by the custom JSON adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum CustomHttpMethod {
    /// HTTP GET.
    Get,
    /// HTTP POST with a JSON body.
    Post,
}

/// Configuration for a simple custom HTTP JSON lookup.
///
/// **Intentional limitations** (this is a configuration convenience, not a
/// full JMESPath/template engine):
///
/// - The only substitution token is the exact string `{{value}}`. Substitution
///   is literal; no percent-encoding, HTML escaping, shell escaping, or type
///   conversion is performed. Operators should use it for normalized indicators
///   such as IPs, domains, and hashes. URL-sensitive characters must be avoided
///   or pre-encoded in the entity normalization layer.
/// - POST bodies are JSON. If the substituted body template parses as JSON it is
///   sent as that JSON value; otherwise it is sent as one JSON string. Raw XML,
///   form encoding, multipart, and binary bodies are unsupported.
/// - Response extraction supports only dot paths over JSON objects and numeric
///   array indexes, for example `data.attributes.score` or `items.0.kind`.
///   Keys containing dots, wildcard projections, filters, expressions, and
///   recursive descent are unsupported.
/// - Authentication is limited to static header templates. OAuth flows, request
///   signing, cookies, and mTLS are not implemented here.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomHttpConfig {
    /// Source/provider name emitted in facts.
    pub name: String,
    /// GET or POST.
    pub method: CustomHttpMethod,
    /// URL template using literal `{{value}}` substitution.
    pub url_template: String,
    /// Static or templated headers.
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// Optional JSON body template for POST.
    #[serde(default)]
    pub body_template: Option<String>,
    /// Mapping of output fact key to response dot path.
    #[serde(default)]
    pub response_paths: BTreeMap<String, String>,
    /// Supported entity types.
    pub entity_types: Vec<EntityType>,
    /// Adapter tier.
    pub tier: EnrichmentTier,
    /// Whether the endpoint is external. Defaults should remain external for safety.
    pub egress_class: EgressClass,
}

/// Config-defined custom HTTP JSON adapter.
pub struct CustomHttpEnricher {
    config: CustomHttpConfig,
    http: HttpJsonClient,
}

impl CustomHttpEnricher {
    /// Validate and construct the adapter.
    pub fn new(config: CustomHttpConfig) -> Result<Self> {
        if config.name.trim().is_empty() {
            return Err(crate::EnrichError::config(
                "custom_http name cannot be empty",
            ));
        }
        if config.url_template.trim().is_empty() {
            return Err(crate::EnrichError::config(
                "custom_http url_template cannot be empty",
            ));
        }
        if config.entity_types.is_empty() {
            return Err(crate::EnrichError::config(
                "custom_http must support at least one entity type",
            ));
        }
        for (name, value) in &config.headers {
            HeaderName::from_str(name).map_err(|error| {
                crate::EnrichError::config(format!(
                    "invalid custom_http header name `{name}`: {error}"
                ))
            })?;
            HeaderValue::from_str(value).map_err(|error| {
                crate::EnrichError::config(format!(
                    "invalid custom_http header value for `{name}`: {error}"
                ))
            })?;
        }
        if config.method == CustomHttpMethod::Get && config.body_template.is_some() {
            return Err(crate::EnrichError::config(
                "custom_http GET requests cannot have a body template",
            ));
        }
        Ok(Self {
            config,
            http: HttpJsonClient::new(),
        })
    }
}

#[async_trait]
impl Enricher for CustomHttpEnricher {
    fn name(&self) -> &str {
        &self.config.name
    }

    fn supports(&self, entity_type: EntityType) -> bool {
        self.config.entity_types.contains(&entity_type)
    }

    fn tier(&self) -> EnrichmentTier {
        self.config.tier
    }

    fn egress_class(&self) -> EgressClass {
        self.config.egress_class
    }

    async fn enrich(&self, entity: &Entity) -> Result<Vec<Fact>> {
        if !self.supports(entity.kind) {
            return Ok(Vec::new());
        }
        let url = interpolate_literal(&self.config.url_template, &entity.value);
        let mut headers = json_headers();
        for (name, template) in &self.config.headers {
            let value = interpolate_literal(template, &entity.value);
            let header_name = HeaderName::from_str(name).map_err(|error| {
                crate::EnrichError::config(format!(
                    "invalid custom_http header name `{name}`: {error}"
                ))
            })?;
            let header_value = HeaderValue::from_str(&value).map_err(|error| {
                crate::EnrichError::config(format!(
                    "custom_http header `{name}` is invalid after substitution: {error}"
                ))
            })?;
            headers.insert(header_name, header_value);
        }

        let response: Value = match self.config.method {
            CustomHttpMethod::Get => self.http.get_json(&url, headers).await?,
            CustomHttpMethod::Post => {
                let body = self
                    .config
                    .body_template
                    .as_deref()
                    .map(|template| interpolate_literal(template, &entity.value))
                    .map(|substituted| {
                        serde_json::from_str(&substituted).unwrap_or(Value::String(substituted))
                    })
                    .unwrap_or(Value::Null);
                self.http.post_json(&url, headers, &body).await?
            }
        };

        let mut facts = Vec::new();
        for (key, path) in &self.config.response_paths {
            if let Some(value) = extract_dot_path(&response, path) {
                if !value.is_null() {
                    let mut fact = Fact::new(
                        self.config.name.clone(),
                        entity.value.clone(),
                        key.clone(),
                        value.clone(),
                    );
                    fact.confidence = Some(crate::DEFAULT_FACT_CONFIDENCE);
                    facts.push(fact);
                }
            }
        }
        Ok(facts)
    }
}

/// Extract a value using the intentionally small custom-HTTP dot-path language.
///
/// Numeric segments index arrays (`items.0.kind`); all other segments index
/// object keys literally. There is no escaping for keys containing dots.
pub fn extract_dot_path<'a>(value: &'a Value, path: &str) -> Option<&'a Value> {
    if path.is_empty() {
        return Some(value);
    }
    let mut current = value;
    for segment in path.split('.') {
        match current {
            Value::Object(object) => current = object.get(segment)?,
            Value::Array(items) => {
                let index = segment.parse::<usize>().ok()?;
                current = items.get(index)?;
            }
            _ => return None,
        }
    }
    Some(current)
}
