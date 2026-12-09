//! Config-driven HTTP adapter for endpoints not covered by a built-in adapter.
//!
//! The custom adapter maps the canonical request onto a user-defined JSON
//! envelope using **simple dotted paths**, and extracts answers the same way.
//! It is sufficient for endpoints speaking the canonical contract or a
//! SystemOne-compatible dialect under a different envelope.
//!
//! **Stated limitations — this is deliberately not JMESPath:**
//!
//! - Paths are dot-separated object keys only: `data.results.answers`.
//! - There are no array indices, wildcards, filters, projections, or string
//!   functions. Keys containing literal dots cannot be addressed.
//! - Request construction places `state`, `questions`, and `model` at fixed
//!   configured paths inside a JSON object; it cannot build arrays or
//!   restructure values.
//! - Question serialization is either `canonical` or `systemone`; arbitrary
//!   per-field question mapping is out of scope.
//!
//! If an endpoint needs reshaping beyond that, the intended answer is a small
//! proxy shim or a purpose-built adapter crate, not more mapping machinery.

use crate::capabilities::ProviderCapabilities;
use crate::error::ProviderError;
use crate::http::{build_client, post_json, Auth as HttpAuth};
use crate::provider::DecisionProvider;
use crate::secret::SecretString;
use crate::wire::{canonical_body, systemone_body};
use async_trait::async_trait;
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::time::Duration;
use triage_core::{DecisionRequest, DecisionResponse, ModelInfo};

use crate::local::LocalWireFormat;

/// Authentication for the custom adapter.
#[derive(Debug, Clone)]
pub enum CustomAuth {
    /// `Authorization: Bearer <token>`.
    Bearer(SecretString),
    /// Arbitrary single header, for example `X-API-Key`.
    Header {
        /// Header name.
        name: String,
        /// Header value (secret).
        value: SecretString,
    },
}

/// Simple dotted-path request/response field mapping.
///
/// Paths are dot-separated object keys with an optional leading `$.`
/// (stripped). Empty path segments are rejected at construction.
#[derive(Debug, Clone)]
pub struct CustomMapping {
    /// Where to place `state` in the outgoing body. Default `$.state`.
    pub request_state: String,
    /// Where to place `questions` in the outgoing body. Default `$.questions`.
    pub request_questions: String,
    /// Where to place `model` in the outgoing body. Default `$.model`.
    pub request_model: String,
    /// Where to read the answers object from the response. Default `$.answers`.
    pub response_answers: String,
    /// Where to read the served model id. Default `$.model`.
    pub response_model: String,
    /// Where to read the model version. Default `$.model_version`.
    pub response_model_version: String,
    /// Where to read usage. Default `$.usage`.
    pub response_usage: String,
}

impl Default for CustomMapping {
    fn default() -> Self {
        Self {
            request_state: "$.state".to_string(),
            request_questions: "$.questions".to_string(),
            request_model: "$.model".to_string(),
            response_answers: "$.answers".to_string(),
            response_model: "$.model".to_string(),
            response_model_version: "$.model_version".to_string(),
            response_usage: "$.usage".to_string(),
        }
    }
}

/// Configuration for the custom adapter.
#[derive(Debug, Clone)]
pub struct CustomConfig {
    /// Full endpoint URL.
    pub endpoint: String,
    /// Model identifier placed at the configured request path.
    pub model: String,
    /// Question serialization dialect.
    pub wire_format: LocalWireFormat,
    /// Optional authentication.
    pub auth: Option<CustomAuth>,
    /// Extra static headers (non-secret values only; secrets belong in
    /// `auth` so they are redacted in debug output).
    pub headers: Vec<(String, String)>,
    /// Total request timeout. There are no retries inside the adapter.
    pub timeout: Duration,
    /// Field mapping.
    pub mapping: CustomMapping,
    /// Whether probabilities are calibrated. Honest default: `false`.
    pub calibrated: bool,
    /// Context window in tokens when known.
    pub context_window: Option<u64>,
}

impl CustomConfig {
    /// Minimal configuration with defaults.
    pub fn new(endpoint: impl Into<String>, model: impl Into<String>) -> Self {
        Self {
            endpoint: endpoint.into(),
            model: model.into(),
            wire_format: LocalWireFormat::Canonical,
            auth: None,
            headers: Vec::new(),
            timeout: Duration::from_secs(4),
            mapping: CustomMapping::default(),
            calibrated: false,
            context_window: None,
        }
    }
}

/// Validate a dotted path: non-empty, no empty segments after stripping an
/// optional leading `$.`.
fn validate_path(path: &str) -> Result<Vec<String>, ProviderError> {
    let stripped = path.strip_prefix("$.").unwrap_or(path);
    if stripped.trim().is_empty() {
        return Err(ProviderError::Configuration(
            "custom mapping path must not be empty".to_string(),
        ));
    }
    let segments: Vec<String> = stripped.split('.').map(str::to_string).collect();
    if segments.iter().any(|segment| segment.is_empty()) {
        return Err(ProviderError::Configuration(format!(
            "custom mapping path {path:?} contains an empty segment (array indices and filters are not supported)"
        )));
    }
    Ok(segments)
}

/// Set a value at a dotted object path, creating intermediate objects.
fn set_path(root: &mut Value, segments: &[String], value: Value) {
    if segments.is_empty() {
        *root = value;
        return;
    }
    if !root.is_object() {
        *root = Value::Object(Map::new());
    }
    let mut cursor = root;
    for segment in &segments[..segments.len() - 1] {
        let object = cursor.as_object_mut().expect("object ensured");
        let entry = object
            .entry(segment.clone())
            .or_insert_with(|| Value::Object(Map::new()));
        if !entry.is_object() {
            *entry = Value::Object(Map::new());
        }
        cursor = entry;
    }
    let object = cursor.as_object_mut().expect("object ensured");
    object.insert(segments[segments.len() - 1].clone(), value);
}

/// Get a value at a dotted object path.
fn get_path<'a>(root: &'a Value, segments: &[String]) -> Option<&'a Value> {
    let mut cursor = root;
    for segment in segments {
        cursor = cursor.as_object()?.get(segment)?;
    }
    Some(cursor)
}

/// Config-driven HTTP adapter.
#[derive(Debug)]
pub struct CustomProvider {
    client: reqwest::Client,
    config: CustomConfig,
    paths: CompiledPaths,
}

#[derive(Debug)]
struct CompiledPaths {
    request_state: Vec<String>,
    request_questions: Vec<String>,
    request_model: Vec<String>,
    response_answers: Vec<String>,
    response_model: Vec<String>,
    response_model_version: Vec<String>,
    response_usage: Vec<String>,
}

impl CustomProvider {
    /// Construct the adapter, validating the mapping paths eagerly.
    pub fn new(config: CustomConfig) -> Result<Self, ProviderError> {
        if config.endpoint.trim().is_empty() {
            return Err(ProviderError::Configuration(
                "custom endpoint must not be empty".to_string(),
            ));
        }
        if config.model.trim().is_empty() {
            return Err(ProviderError::Configuration(
                "custom model must not be empty".to_string(),
            ));
        }
        let mapping = &config.mapping;
        let paths = CompiledPaths {
            request_state: validate_path(&mapping.request_state)?,
            request_questions: validate_path(&mapping.request_questions)?,
            request_model: validate_path(&mapping.request_model)?,
            response_answers: validate_path(&mapping.response_answers)?,
            response_model: validate_path(&mapping.response_model)?,
            response_model_version: validate_path(&mapping.response_model_version)?,
            response_usage: validate_path(&mapping.response_usage)?,
        };
        if let Some(CustomAuth::Header { name, .. }) = &config.auth {
            if name.trim().is_empty() {
                return Err(ProviderError::Configuration(
                    "custom auth header name must not be empty".to_string(),
                ));
            }
        }
        Ok(Self {
            client: build_client(config.timeout)?,
            config,
            paths,
        })
    }

    fn build_body(&self, request: &DecisionRequest) -> Value {
        let mut root = Value::Object(Map::new());
        set_path(&mut root, &self.paths.request_state, request.state.clone());
        let questions = match self.config.wire_format {
            LocalWireFormat::Canonical => canonical_body(&self.config.model, request)
                .get("questions")
                .cloned()
                .unwrap_or(Value::Null),
            LocalWireFormat::SystemOne => systemone_body(&self.config.model, request)
                .get("questions")
                .cloned()
                .unwrap_or(Value::Null),
        };
        set_path(&mut root, &self.paths.request_questions, questions);
        set_path(
            &mut root,
            &self.paths.request_model,
            Value::String(self.config.model.clone()),
        );
        root
    }
}

#[async_trait]
impl DecisionProvider for CustomProvider {
    fn capabilities(&self) -> ProviderCapabilities {
        let mut capabilities = ProviderCapabilities::full_text(
            "custom",
            self.config.model.clone(),
            self.config.calibrated,
        );
        capabilities.context_window = self.config.context_window;
        capabilities
    }

    async fn decide(&self, request: &DecisionRequest) -> Result<DecisionResponse, ProviderError> {
        let url = self.config.endpoint.clone();
        let body = self.build_body(request);

        let auth = match &self.config.auth {
            Some(CustomAuth::Bearer(token)) => HttpAuth::Bearer(token),
            Some(CustomAuth::Header { name, value }) => HttpAuth::Header(name, value),
            None => HttpAuth::None,
        };

        let payload = post_json(
            &self.client,
            &url,
            auth,
            &self.config.headers,
            &body,
            self.config.timeout,
        )
        .await?;

        let answers_value = get_path(&payload, &self.paths.response_answers)
            .and_then(Value::as_object)
            .ok_or_else(|| ProviderError::Schema {
                endpoint: url.clone(),
                message: format!(
                    "no answers object at configured path {:?}",
                    self.config.mapping.response_answers
                ),
            })?;

        let mut answers = BTreeMap::new();
        for (name, spec) in &request.questions {
            let raw = answers_value
                .get(name)
                .ok_or_else(|| ProviderError::Schema {
                    endpoint: url.clone(),
                    message: format!("response is missing an answer for question {name}"),
                })?;
            answers.insert(
                name.clone(),
                crate::wire::parse_answer(name, raw, Some(spec), &url)?,
            );
        }

        let model = get_path(&payload, &self.paths.response_model)
            .and_then(Value::as_str)
            .map(str::to_string);
        let version = get_path(&payload, &self.paths.response_model_version)
            .and_then(Value::as_str)
            .map(str::to_string);
        let usage = crate::wire::parse_usage(get_path(&payload, &self.paths.response_usage));

        Ok(DecisionResponse {
            answers,
            model: ModelInfo {
                provider: "custom".to_string(),
                model: model.unwrap_or_else(|| self.config.model.clone()),
                version,
            },
            usage,
        })
    }
}
