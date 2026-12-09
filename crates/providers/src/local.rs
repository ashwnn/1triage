//! Self-hosted decision model adapter.
//!
//! `local` reaches open-weight System One-compatible decision models (for example Security-One or
//! Nemotron-class decision fine-tunes) running behind a configurable HTTP
//! endpoint — typically a small inference sidecar on the same host, which
//! covers air-gapped and data-residency deployments.
//!
//! Two wire formats are supported, selected by config:
//!
//! - `canonical` (default): the internal [`DecisionRequest`] contract
//!   verbatim (`state` plus `questions` as a map of `{prompt, kind}`), with
//!   answers in the canonical answer encoding (`{"type": "noul",
//!   "probability": ...}` etc.).
//! - `systemone`: the SystemOne dialect (`instructions`/`criteria` questions,
//!   `noul` answer field), useful when the serving shim already speaks the
//!   hosted decision-API shape.
//!
//! Response parsing is tolerant in both modes: either dialect's answers are
//! accepted, `model`/`model_version`/`version` are read when present, and
//! calibration is **not** assumed — self-hosted models are uncalibrated until
//! measured on local alert history (`calibrated` config flag, default
//! `false`).

use crate::capabilities::ProviderCapabilities;
use crate::error::ProviderError;
use crate::http::{build_client, post_json, Auth};
use crate::provider::DecisionProvider;
use crate::secret::SecretString;
use crate::wire::{canonical_body, parse_canonical_response, systemone_body};
use async_trait::async_trait;
use std::time::Duration;
use triage_core::{DecisionRequest, DecisionResponse, ModelInfo};

/// Wire dialect spoken by the self-hosted endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LocalWireFormat {
    /// Canonical internal contract (default).
    #[default]
    Canonical,
    /// SystemOne dialect (`instructions`/`criteria`, `noul` answer field).
    SystemOne,
}

/// Configuration for the local adapter.
#[derive(Debug, Clone)]
pub struct LocalConfig {
    /// Full URL of the decision endpoint, for example
    /// `http://127.0.0.1:9910/decide`. Unlike rooted adapters this is the
    /// complete path — local shims choose their own routes.
    pub endpoint: String,
    /// Model identifier sent in the request and recorded with decisions.
    pub model: String,
    /// Wire dialect to speak. Responses in either dialect are accepted
    /// regardless, so mixed shims still parse.
    pub wire_format: LocalWireFormat,
    /// Optional bearer token for shims that enforce authentication.
    pub auth_token: Option<SecretString>,
    /// Total request timeout. There are no retries inside the adapter.
    pub timeout: Duration,
    /// Whether the model's probabilities are calibrated. Honest default is
    /// `false` until measured on local data with `1triage eval`.
    pub calibrated: bool,
    /// Context window in tokens when known.
    pub context_window: Option<u64>,
}

impl LocalConfig {
    /// Minimal configuration with defaults.
    pub fn new(endpoint: impl Into<String>, model: impl Into<String>) -> Self {
        Self {
            endpoint: endpoint.into(),
            model: model.into(),
            wire_format: LocalWireFormat::Canonical,
            auth_token: None,
            timeout: Duration::from_secs(3),
            calibrated: false,
            context_window: None,
        }
    }
}

/// Self-hosted decision model adapter.
#[derive(Debug)]
pub struct LocalProvider {
    client: reqwest::Client,
    config: LocalConfig,
}

impl LocalProvider {
    /// Construct the adapter. No credentials are required; local endpoints
    /// are protected by network position, though an optional bearer token is
    /// supported.
    pub fn new(config: LocalConfig) -> Result<Self, ProviderError> {
        if config.endpoint.trim().is_empty() {
            return Err(ProviderError::Configuration(
                "local endpoint must not be empty".to_string(),
            ));
        }
        if config.model.trim().is_empty() {
            return Err(ProviderError::Configuration(
                "local model must not be empty".to_string(),
            ));
        }
        Ok(Self {
            client: build_client(config.timeout)?,
            config,
        })
    }
}

#[async_trait]
impl DecisionProvider for LocalProvider {
    fn capabilities(&self) -> ProviderCapabilities {
        let mut capabilities = ProviderCapabilities::full_text(
            "local",
            self.config.model.clone(),
            self.config.calibrated,
        );
        capabilities.context_window = self.config.context_window;
        capabilities
    }

    async fn decide(&self, request: &DecisionRequest) -> Result<DecisionResponse, ProviderError> {
        let url = self.config.endpoint.clone();
        let body = match self.config.wire_format {
            LocalWireFormat::Canonical => canonical_body(&self.config.model, request),
            LocalWireFormat::SystemOne => systemone_body(&self.config.model, request),
        };

        let auth = match &self.config.auth_token {
            Some(token) => Auth::Bearer(token),
            None => Auth::None,
        };

        let payload = post_json(&self.client, &url, auth, &[], &body, self.config.timeout).await?;

        let (answers, served_model, version, usage) =
            parse_canonical_response(&payload, request, &url)?;

        Ok(DecisionResponse {
            answers,
            model: ModelInfo {
                provider: "local".to_string(),
                // Prefer the server-reported model id when present; fall back
                // to the configured name.
                model: served_model.unwrap_or_else(|| self.config.model.clone()),
                version,
            },
            usage,
        })
    }
}
