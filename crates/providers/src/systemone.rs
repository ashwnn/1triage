//! HTTP adapters for SystemOne-compatible and related decision APIs.

use crate::{
    parse_systemone_answers, post_json, usage_from_wire, DecisionProvider, ProviderCapabilities,
    ProviderError, Result,
};
use async_trait::async_trait;
use std::time::Duration;
use triage_core::{DecisionRequest, DecisionResponse, ModelInfo};

/// Shared configuration for SystemOne-like HTTP endpoints.
#[derive(Debug, Clone)]
pub struct SystemOneConfig {
    /// Base endpoint or exact decision URL depending on adapter.
    pub endpoint: String,
    /// Provider model/deployment name.
    pub model: String,
    /// Bearer token.
    pub bearer_token: Option<String>,
    /// API key for `api-key` header.
    pub api_key: Option<String>,
    /// Request timeout.
    pub timeout: Duration,
    /// Whether provider is calibrated.
    pub calibrated: bool,
}

impl SystemOneConfig {
    fn headers(&self) -> Result<Vec<(String, String)>> {
        if let Some(token) = &self.bearer_token {
            return Ok(vec![("Authorization".into(), format!("Bearer {token}"))]);
        }
        if let Some(key) = &self.api_key {
            return Ok(vec![("api-key".into(), key.clone())]);
        }
        Err(ProviderError::Unconfigured(
            "missing bearer token or api key".into(),
        ))
    }
}

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .user_agent(concat!("1triage/", env!("CARGO_PKG_VERSION")))
        .build()
        .expect("reqwest client builder is infallible with rustls")
}

async fn systemone_decide(
    provider_name: &str,
    decision_url: String,
    config: &SystemOneConfig,
    request: &DecisionRequest,
) -> Result<DecisionResponse> {
    let body = serde_json::json!({
        "model": config.model,
        "state": request.state,
        "questions": crate::systemone_questions(request),
    });
    let wire = post_json(
        &client(),
        &decision_url,
        config.headers()?,
        body,
        config.timeout,
    )
    .await?;
    let answers = parse_systemone_answers(
        wire.get("answers")
            .ok_or_else(|| ProviderError::Schema("response missing answers".into()))?,
    )?;
    Ok(DecisionResponse {
        answers,
        model: ModelInfo {
            provider: provider_name.to_string(),
            model: wire
                .get("model")
                .and_then(|v| v.as_str())
                .unwrap_or(&config.model)
                .to_string(),
            version: wire
                .get("model_version")
                .or_else(|| wire.get("version"))
                .and_then(|v| v.as_str())
                .map(str::to_string),
        },
        usage: usage_from_wire(wire.get("usage")),
    })
}

macro_rules! systemone_adapter {
    ($name:ident, $provider:literal, $path:literal) => {
        /// SystemOne-compatible HTTP adapter.
        pub struct $name {
            config: SystemOneConfig,
        }

        impl $name {
            /// Construct an adapter.
            pub fn new(config: SystemOneConfig) -> Self {
                Self { config }
            }
        }

        #[async_trait]
        impl DecisionProvider for $name {
            fn name(&self) -> &str {
                $provider
            }

            fn capabilities(&self) -> ProviderCapabilities {
                ProviderCapabilities::decisions(self.config.calibrated)
            }

            async fn decide(&self, request: &DecisionRequest) -> Result<DecisionResponse> {
                let endpoint = self.config.endpoint.trim_end_matches('/');
                systemone_decide(
                    $provider,
                    format!("{endpoint}{}", $path),
                    &self.config,
                    request,
                )
                .await
            }
        }
    };
}

systemone_adapter!(OpenRouterProvider, "openrouter", "/api/alpha/decisions");
systemone_adapter!(
    FoundryProvider,
    "foundry",
    "/providers/microsoft/v1/systemone"
);
systemone_adapter!(LocalProvider, "local", "");
systemone_adapter!(CustomProvider, "custom", "");

/// Azure OpenAI Decisions API adapter. This uses the documented v1 shape and
/// normalizes it into the canonical response.
pub struct AzureOpenAiProvider {
    config: SystemOneConfig,
}

impl AzureOpenAiProvider {
    /// Construct an adapter.
    pub fn new(config: SystemOneConfig) -> Self {
        Self { config }
    }
}

#[async_trait]
impl DecisionProvider for AzureOpenAiProvider {
    fn name(&self) -> &str {
        "azure_openai"
    }

    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities::decisions(self.config.calibrated)
    }

    async fn decide(&self, request: &DecisionRequest) -> Result<DecisionResponse> {
        let endpoint = self.config.endpoint.trim_end_matches('/');
        let url = format!("{endpoint}/openai/v1/decisions");
        let questions = request
            .questions
            .iter()
            .map(|(name, spec)| {
                let (kind, extra) = match &spec.kind {
                    triage_core::QuestionKind::Noul => ("predicate", serde_json::json!({})),
                    triage_core::QuestionKind::Choice { options } => {
                        ("choice", serde_json::json!({"choices": options}))
                    }
                    triage_core::QuestionKind::Score { scale } => {
                        ("score", serde_json::json!({"levels": scale}))
                    }
                };
                let mut value =
                    serde_json::json!({"name": name, "type": kind, "instructions": spec.prompt});
                if let Some(obj) = value.as_object_mut() {
                    if let Some(extra_obj) = extra.as_object() {
                        for (k, v) in extra_obj {
                            obj.insert(k.clone(), v.clone());
                        }
                    }
                }
                value
            })
            .collect::<Vec<_>>();
        let wire = post_json(
            &client(),
            &url,
            self.config.headers()?,
            serde_json::json!({"model": self.config.model, "input": request.state, "questions": questions}),
            self.config.timeout,
        )
        .await?;
        // Azure returns an array in question order. Tolerate both array and object shapes.
        let mut answers = std::collections::BTreeMap::new();
        if let Some(array) = wire.get("answers").and_then(|v| v.as_array()) {
            for item in array {
                let name = item
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_string();
                let normalized = match item.get("type").and_then(|v| v.as_str()).unwrap_or("") {
                    "predicate" | "noul" => {
                        serde_json::json!({"type":"noul","noul":item.get("probability").or(item.get("noul")).cloned().unwrap_or(serde_json::json!(0.0)),"confidence":item.get("confidence")})
                    }
                    "choice" => {
                        serde_json::json!({"type":"choice","choice":item.get("choice"),"probabilities":item.get("probabilities"),"confidence":item.get("confidence")})
                    }
                    "score" => {
                        serde_json::json!({"type":"score","score":item.get("score"),"probabilities":item.get("probabilities"),"confidence":item.get("confidence")})
                    }
                    other => {
                        serde_json::json!({"type":"refusal","reason":format!("unsupported azure answer type {other}")})
                    }
                };
                let parsed =
                    parse_systemone_answers(&serde_json::json!({name.clone(): normalized}))?;
                answers.extend(parsed);
            }
        } else {
            answers = parse_systemone_answers(
                wire.get("answers")
                    .ok_or_else(|| ProviderError::Schema("response missing answers".into()))?,
            )?;
        }
        Ok(DecisionResponse {
            answers,
            model: ModelInfo {
                provider: "azure_openai".into(),
                model: wire
                    .get("model")
                    .and_then(|v| v.as_str())
                    .unwrap_or(&self.config.model)
                    .to_string(),
                version: None,
            },
            usage: usage_from_wire(wire.get("usage")),
        })
    }
}
