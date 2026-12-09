//! OpenRouter Decisions API adapter.
//!
//! Verified public contract (OpenRouter docs, December 2026):
//!
//! - `POST {base}/api/alpha/decisions` with `Authorization: Bearer <key>`.
//! - Request: `model`, `state` (string/object/array), and a `questions`
//!   object keyed by question name. Questions use `instructions` and
//!   `criteria`: a `noul` carries instructions (criteria optional), `choice`
//!   criteria is an object mapping option keys to descriptions, and `score`
//!   criteria is an array of ordered scale labels, lowest first.
//! - Response: `answers` keyed by question name. A noul answer carries its
//!   probability in the `noul` field; choice answers carry `choice`,
//!   `probabilities`, `confidence`; score answers carry `score`,
//!   `probabilities`, `legend`, `confidence`. A `refusal` answer is data, not
//!   an error. `usage` carries `input_tokens`/`output_tokens`/optional
//!   `cost` in USD. `model` is the exact build that served the request.
//! - Decision-capable models are discoverable through
//!   `GET {base}/api/v1/models?output_modalities=decisions`.
//!
//! The alpha API shape may change upstream; the parser is tolerant of missing
//! optional fields and ignores unknown fields, but treats missing answers and
//! unexpected answer types as schema errors, per the API's own guidance.

use crate::capabilities::ProviderCapabilities;
use crate::error::ProviderError;
use crate::http::{build_client, http_status_error, join_url, map_reqwest_error, post_json, Auth};
use crate::provider::DecisionProvider;
use crate::secret::SecretString;
use crate::wire::{parse_systemone_response, systemone_body};
use async_trait::async_trait;
use std::time::Duration;
use triage_core::{DecisionRequest, DecisionResponse, ModelInfo};

/// Default OpenRouter base URL.
pub const DEFAULT_BASE_URL: &str = "https://openrouter.ai";

/// Configuration for the OpenRouter adapter.
#[derive(Debug, Clone)]
pub struct OpenRouterConfig {
    /// API root; the adapter posts to `/api/alpha/decisions` beneath it.
    pub base_url: String,
    /// OpenRouter API key (secret-ref).
    pub api_key: Option<SecretString>,
    /// Decision model slug, for example `typesafe/jev-1.14`.
    pub model: String,
    /// Total request timeout. There are no retries inside the adapter.
    pub timeout: Duration,
    /// Context window in tokens when known for the configured model.
    pub context_window: Option<u64>,
}

impl OpenRouterConfig {
    /// Minimal configuration with defaults.
    pub fn new(model: impl Into<String>) -> Self {
        Self {
            base_url: DEFAULT_BASE_URL.to_string(),
            api_key: None,
            model: model.into(),
            timeout: Duration::from_secs(4),
            context_window: None,
        }
    }
}

/// One decision-capable model from the OpenRouter catalog.
#[derive(Debug, Clone, PartialEq)]
pub struct DiscoveredModel {
    /// Model slug usable as `model` in decision requests.
    pub id: String,
    /// Human display name when reported.
    pub name: Option<String>,
    /// Context window in tokens when reported.
    pub context_length: Option<u64>,
}

/// OpenRouter Decisions API adapter.
#[derive(Debug)]
pub struct OpenRouterProvider {
    client: reqwest::Client,
    config: OpenRouterConfig,
}

impl OpenRouterProvider {
    /// Construct the adapter. Missing or empty API keys fail fast here so
    /// startup validation catches them rather than the first alert.
    pub fn new(config: OpenRouterConfig) -> Result<Self, ProviderError> {
        match &config.api_key {
            Some(key) if !key.is_empty() => {}
            _ => return Err(ProviderError::UnconfiguredCredentials(
                "openrouter api_key is not set (expected env reference such as OPENROUTER_API_KEY)"
                    .to_string(),
            )),
        }
        if config.model.trim().is_empty() {
            return Err(ProviderError::Configuration(
                "openrouter model must not be empty".to_string(),
            ));
        }
        Ok(Self {
            client: build_client(config.timeout)?,
            config,
        })
    }

    /// Decisions endpoint URL.
    fn decisions_url(&self) -> String {
        join_url(&self.config.base_url, "/api/alpha/decisions")
    }

    /// List decision-capable models from the catalog.
    ///
    /// Uses the documented discovery query
    /// `GET /api/v1/models?output_modalities=decisions`. Parsing is tolerant:
    /// entries missing optional fields are kept, entries without an `id` are
    /// skipped.
    pub async fn list_decision_models(&self) -> Result<Vec<DiscoveredModel>, ProviderError> {
        let url = join_url(
            &self.config.base_url,
            "/api/v1/models?output_modalities=decisions",
        );
        let api_key = self.api_key()?;
        let response = self
            .client
            .get(&url)
            .bearer_auth(api_key.expose())
            .send()
            .await
            .map_err(|err| map_reqwest_error(&err, &url, self.config.timeout))?;
        if !response.status().is_success() {
            return Err(http_status_error(response, &url).await);
        }
        let body: serde_json::Value =
            response.json().await.map_err(|err| ProviderError::Schema {
                endpoint: url.clone(),
                message: format!("models response is not valid json: {err}"),
            })?;
        let mut models = Vec::new();
        if let Some(entries) = body.get("data").and_then(serde_json::Value::as_array) {
            for entry in entries {
                let Some(id) = entry.get("id").and_then(serde_json::Value::as_str) else {
                    continue;
                };
                models.push(DiscoveredModel {
                    id: id.to_string(),
                    name: entry
                        .get("name")
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_string),
                    context_length: entry
                        .get("context_length")
                        .and_then(serde_json::Value::as_u64),
                });
            }
        } else {
            return Err(ProviderError::Schema {
                endpoint: url,
                message: "models response has no data array".to_string(),
            });
        }
        Ok(models)
    }

    fn api_key(&self) -> Result<&SecretString, ProviderError> {
        self.config
            .api_key
            .as_ref()
            .filter(|key| !key.is_empty())
            .ok_or_else(|| {
                ProviderError::UnconfiguredCredentials("openrouter api_key is not set".to_string())
            })
    }
}

#[async_trait]
impl DecisionProvider for OpenRouterProvider {
    fn capabilities(&self) -> ProviderCapabilities {
        let mut capabilities =
            ProviderCapabilities::full_text("openrouter", self.config.model.clone(), true);
        capabilities.context_window = self.config.context_window;
        capabilities
    }

    async fn decide(&self, request: &DecisionRequest) -> Result<DecisionResponse, ProviderError> {
        let url = self.decisions_url();
        let api_key = self.api_key()?;
        let body = systemone_body(&self.config.model, request);

        let payload = post_json(
            &self.client,
            &url,
            Auth::Bearer(api_key),
            &[],
            &body,
            self.config.timeout,
        )
        .await?;

        let (answers, served_model, usage) = parse_systemone_response(&payload, request, &url)?;

        Ok(DecisionResponse {
            answers,
            model: ModelInfo {
                provider: "openrouter".to_string(),
                model: self.config.model.clone(),
                // The response model is the exact build that served the
                // request, for example `typesafe/jev-1.13-20260917`.
                version: served_model,
            },
            usage,
        })
    }
}
