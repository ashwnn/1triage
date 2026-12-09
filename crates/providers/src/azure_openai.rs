//! Azure OpenAI Decisions API adapter.
//!
//! Verified public contract (Microsoft Learn, "Use the Azure OpenAI Decisions
//! API", December 2026):
//!
//! - `POST {endpoint}/openai/v1/decisions`, where `endpoint` is the Azure
//!   OpenAI resource root (for example
//!   `https://<resource>.openai.azure.com`). Authentication is an `api-key`
//!   header or Entra bearer token.
//! - Request: `model` (deployment name), `input` (a text string or user
//!   messages; this adapter sends text — JSON states are serialized to
//!   compact JSON text), and `questions` as an **array** of named objects:
//!   `{"type": "predicate", "name", "instructions"}`,
//!   `{"type": "choice", ..., "choices": [{"value", "description"}]}`, or
//!   `{"type": "score", ..., "levels": [{"label", "description"}]}`.
//! - Response: an ordered `answers` array in question order, each entry
//!   carrying `name` and `type` — `predicate` answers have `probability`,
//!   `choice` answers have `choice`, `probabilities` (array of
//!   `{value, probability}`) and `confidence`, `score` answers have `score`,
//!   `probabilities` (array of `{value, label, probability}`) and
//!   `confidence`. A `refusal` answer is data, not an error.
//!
//! Canonical `noul` questions map to azure `predicate` questions and back.
//! The parser tolerates minor schema variance: probabilities as a map or
//! array, `answers` as object or array, missing optional fields, and
//! OpenAI-style usage token names. This API is distinct from the Microsoft
//! SystemOne endpoint — see [`crate::foundry`] for the distinction.

use crate::capabilities::ProviderCapabilities;
use crate::error::ProviderError;
use crate::http::{build_client, join_url, post_json, Auth};
use crate::provider::DecisionProvider;
use crate::secret::SecretString;
use crate::wire::{azure_body, parse_azure_response};
use async_trait::async_trait;
use std::time::Duration;
use triage_core::{DecisionRequest, DecisionResponse, ModelInfo};

/// Authentication for the Azure OpenAI decisions endpoint.
#[derive(Debug, Clone)]
pub enum AzureOpenAiAuth {
    /// `api-key` header authentication.
    ApiKey(SecretString),
    /// `Authorization: Bearer` authentication, typically an Entra token.
    BearerToken(SecretString),
}

/// Configuration for the Azure OpenAI adapter.
#[derive(Debug, Clone)]
pub struct AzureOpenAiConfig {
    /// Resource root, for example `https://<resource>.openai.azure.com`.
    /// The adapter appends `/openai/v1/decisions` itself. Do not include
    /// `/openai/v1` in the endpoint.
    pub endpoint: String,
    /// Deployment name (sent as `model`).
    pub model: String,
    /// Credential material.
    pub auth: Option<AzureOpenAiAuth>,
    /// Total request timeout. There are no retries inside the adapter.
    pub timeout: Duration,
    /// Context window in tokens when known.
    pub context_window: Option<u64>,
}

impl AzureOpenAiConfig {
    /// Minimal configuration with defaults.
    pub fn new(endpoint: impl Into<String>, model: impl Into<String>) -> Self {
        Self {
            endpoint: endpoint.into(),
            model: model.into(),
            auth: None,
            timeout: Duration::from_secs(4),
            context_window: None,
        }
    }
}

/// Azure OpenAI Decisions API adapter.
#[derive(Debug)]
pub struct AzureOpenAiProvider {
    client: reqwest::Client,
    config: AzureOpenAiConfig,
}

impl AzureOpenAiProvider {
    /// Construct the adapter, failing fast on missing credentials.
    pub fn new(config: AzureOpenAiConfig) -> Result<Self, ProviderError> {
        match &config.auth {
            Some(AzureOpenAiAuth::ApiKey(key)) if !key.is_empty() => {}
            Some(AzureOpenAiAuth::BearerToken(token)) if !token.is_empty() => {}
            _ => {
                return Err(ProviderError::UnconfiguredCredentials(
                    "azure_openai auth is not set: configure an api-key credential or an Entra bearer token"
                        .to_string(),
                ))
            }
        }
        if config.model.trim().is_empty() {
            return Err(ProviderError::Configuration(
                "azure_openai model (deployment name) must not be empty".to_string(),
            ));
        }
        if config.endpoint.trim().is_empty() {
            return Err(ProviderError::Configuration(
                "azure_openai endpoint must not be empty".to_string(),
            ));
        }
        Ok(Self {
            client: build_client(config.timeout)?,
            config,
        })
    }

    fn decisions_url(&self) -> String {
        join_url(&self.config.endpoint, "/openai/v1/decisions")
    }

    fn auth(&self) -> Result<&AzureOpenAiAuth, ProviderError> {
        self.config.auth.as_ref().ok_or_else(|| {
            ProviderError::UnconfiguredCredentials("azure_openai auth is not set".to_string())
        })
    }
}

#[async_trait]
impl DecisionProvider for AzureOpenAiProvider {
    fn capabilities(&self) -> ProviderCapabilities {
        let mut capabilities =
            ProviderCapabilities::full_text("azure_openai", self.config.model.clone(), true);
        capabilities.context_window = self.config.context_window;
        capabilities
    }

    async fn decide(&self, request: &DecisionRequest) -> Result<DecisionResponse, ProviderError> {
        let url = self.decisions_url();
        let body = azure_body(&self.config.model, request);

        let auth = match self.auth()? {
            AzureOpenAiAuth::ApiKey(key) => Auth::Header("api-key", key),
            AzureOpenAiAuth::BearerToken(token) => Auth::Bearer(token),
        };

        let payload = post_json(&self.client, &url, auth, &[], &body, self.config.timeout).await?;

        let (answers, served_model, usage) = parse_azure_response(&payload, request, &url)?;

        Ok(DecisionResponse {
            answers,
            model: ModelInfo {
                provider: "azure_openai".to_string(),
                model: self.config.model.clone(),
                version: served_model,
            },
            usage,
        })
    }
}
