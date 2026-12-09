//! Microsoft Foundry adapter for Microsoft-Decision models (SystemOne wire).
//!
//! Verified public contract (Microsoft Learn, December 2026):
//!
//! - `POST {endpoint}/providers/microsoft/v1/systemone`, where `endpoint` is
//!   the **Foundry resource root** (for example
//!   `https://<resource>.services.ai.azure.com`) — *not* a project endpoint
//!   and not a path that already includes the provider suffix.
//! - The request/response shape is the SystemOne dialect: `model` (your
//!   **deployment name**, which may differ from the underlying model name),
//!   `state` (text or JSON), and a `questions` object using `instructions`
//!   and `criteria`, exactly like [`crate::openrouter`]. The response `model`
//!   field identifies the underlying model build.
//! - Authentication is either an `api-key: <key>` header **or**
//!   `Authorization: Bearer <entra-token>` (scope
//!   `https://cognitiveservices.azure.com`). This adapter accepts either as a
//!   static credential; acquiring and refreshing Entra tokens is the
//!   embedding application's job.
//!
//! **Config distinction — do not confuse the two Foundry decision APIs:**
//! Microsoft Decision models (`Microsoft-Decision-1`/`1.1`) live at
//! `/providers/microsoft/v1/systemone` (this adapter, SystemOne wire shape),
//! while Azure OpenAI decision-capable models (for example `gpt-6-luna`)
//! live at `/openai/v1/decisions` ([`crate::azure_openai`], a different
//! `input`/questions-array shape). They are not interchangeable.

use crate::capabilities::ProviderCapabilities;
use crate::error::ProviderError;
use crate::http::{build_client, join_url, post_json, Auth};
use crate::provider::DecisionProvider;
use crate::secret::SecretString;
use crate::wire::{parse_systemone_response, systemone_body};
use async_trait::async_trait;
use std::time::Duration;
use triage_core::{DecisionRequest, DecisionResponse, ModelInfo};

/// Authentication for the Foundry SystemOne endpoint.
#[derive(Debug, Clone)]
pub enum FoundryAuth {
    /// `api-key` header authentication with a resource key.
    ApiKey(SecretString),
    /// `Authorization: Bearer` authentication, typically a Microsoft Entra
    /// access token. Static configuration only suits long-lived service
    /// tokens; production Entra deployments should refresh tokens outside
    /// this adapter.
    BearerToken(SecretString),
}

/// Configuration for the Foundry adapter.
#[derive(Debug, Clone)]
pub struct FoundryConfig {
    /// Foundry resource root, for example
    /// `https://<resource>.services.ai.azure.com`. The adapter appends
    /// `/providers/microsoft/v1/systemone` itself.
    pub endpoint: String,
    /// Deployment name (sent as `model`; may differ from the underlying
    /// model name such as `Microsoft-Decision-1.1`).
    pub model: String,
    /// Credential material.
    pub auth: Option<FoundryAuth>,
    /// Total request timeout. There are no retries inside the adapter.
    pub timeout: Duration,
    /// Context window in tokens when known.
    pub context_window: Option<u64>,
}

impl FoundryConfig {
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

/// Microsoft Foundry SystemOne adapter.
#[derive(Debug)]
pub struct FoundryProvider {
    client: reqwest::Client,
    config: FoundryConfig,
}

impl FoundryProvider {
    /// Construct the adapter, failing fast on missing credentials.
    pub fn new(config: FoundryConfig) -> Result<Self, ProviderError> {
        match &config.auth {
            Some(FoundryAuth::ApiKey(key)) if !key.is_empty() => {}
            Some(FoundryAuth::BearerToken(token)) if !token.is_empty() => {}
            _ => return Err(ProviderError::UnconfiguredCredentials(
                "foundry auth is not set: configure an api-key credential or an Entra bearer token"
                    .to_string(),
            )),
        }
        if config.model.trim().is_empty() {
            return Err(ProviderError::Configuration(
                "foundry model (deployment name) must not be empty".to_string(),
            ));
        }
        if config.endpoint.trim().is_empty() {
            return Err(ProviderError::Configuration(
                "foundry endpoint must not be empty".to_string(),
            ));
        }
        Ok(Self {
            client: build_client(config.timeout)?,
            config,
        })
    }

    fn systemone_url(&self) -> String {
        join_url(&self.config.endpoint, "/providers/microsoft/v1/systemone")
    }

    fn auth(&self) -> Result<&FoundryAuth, ProviderError> {
        self.config.auth.as_ref().ok_or_else(|| {
            ProviderError::UnconfiguredCredentials("foundry auth is not set".to_string())
        })
    }
}

#[async_trait]
impl DecisionProvider for FoundryProvider {
    fn capabilities(&self) -> ProviderCapabilities {
        let mut capabilities =
            ProviderCapabilities::full_text("foundry", self.config.model.clone(), true);
        capabilities.context_window = self.config.context_window;
        capabilities
    }

    async fn decide(&self, request: &DecisionRequest) -> Result<DecisionResponse, ProviderError> {
        let url = self.systemone_url();
        let body = systemone_body(&self.config.model, request);

        let auth = match self.auth()? {
            FoundryAuth::ApiKey(key) => Auth::Header("api-key", key),
            FoundryAuth::BearerToken(token) => Auth::Bearer(token),
        };

        let payload = post_json(&self.client, &url, auth, &[], &body, self.config.timeout).await?;

        let (answers, served_model, usage) = parse_systemone_response(&payload, request, &url)?;

        Ok(DecisionResponse {
            answers,
            model: ModelInfo {
                provider: "foundry".to_string(),
                model: self.config.model.clone(),
                // The response `model` identifies the underlying model build,
                // for example `microsoft-decision-1.1`, which can differ from
                // the deployment name sent in the request.
                version: served_model,
            },
            usage,
        })
    }
}
