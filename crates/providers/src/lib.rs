//! Decision provider abstraction, adapters, capability negotiation, and routing.

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::time::Duration;
use thiserror::Error;
use triage_core::{Answer, DecisionRequest, DecisionResponse, QuestionKind, QuestionPack, Usage};

/// Errors returned by decision providers.
#[derive(Debug, Error)]
pub enum ProviderError {
    /// Required credential or endpoint is missing.
    #[error("provider is not configured: {0}")]
    Unconfigured(String),
    /// Network transport failed.
    #[error("transport error: {0}")]
    Transport(#[from] reqwest::Error),
    /// Provider returned an HTTP error.
    #[error("provider HTTP {status}: {body}")]
    Http {
        /// HTTP status.
        status: u16,
        /// Response body snippet.
        body: String,
    },
    /// Response did not match the expected schema.
    #[error("schema error: {0}")]
    Schema(String),
    /// Provider cannot answer one or more question types.
    #[error("capability error: {0}")]
    Capability(String),
    /// Operation timed out.
    #[error("provider timeout")]
    Timeout,
    /// Fallback cannot be represented accurately.
    #[error("unsupported: {0}")]
    Unsupported(String),
}

/// Result alias.
pub type Result<T> = std::result::Result<T, ProviderError>;

/// Provider capabilities used for startup validation and routing.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProviderCapabilities {
    /// Supported question type names (`noul`, `choice`, `score`).
    pub question_types: Vec<String>,
    /// Approximate context tokens if known.
    pub context_tokens: Option<u32>,
    /// Input modalities, normally `text`/`json`.
    pub modalities: Vec<String>,
    /// Whether probabilities are vendor-calibrated.
    pub calibrated: bool,
}

impl ProviderCapabilities {
    /// Decision model capabilities for noul/choice/score text+JSON.
    pub fn decisions(calibrated: bool) -> Self {
        Self {
            question_types: vec!["noul".into(), "choice".into(), "score".into()],
            context_tokens: None,
            modalities: vec!["text".into(), "json".into()],
            calibrated,
        }
    }

    /// Whether a question kind is supported.
    pub fn supports(&self, kind: &QuestionKind) -> bool {
        let name = match kind {
            QuestionKind::Noul => "noul",
            QuestionKind::Choice { .. } => "choice",
            QuestionKind::Score { .. } => "score",
        };
        self.question_types.iter().any(|item| item == name)
    }
}

/// Common asynchronous decision provider interface.
#[async_trait]
pub trait DecisionProvider: Send + Sync {
    /// Provider name.
    fn name(&self) -> &str;
    /// Capability metadata.
    fn capabilities(&self) -> ProviderCapabilities;
    /// Evaluate typed questions once.
    async fn decide(&self, request: &DecisionRequest) -> Result<DecisionResponse>;
}

/// Validate a pack against provider capabilities. Returns down-conversion warnings.
pub fn validate_pack(
    provider: &dyn DecisionProvider,
    pack: &QuestionPack,
    downconvert_score: bool,
) -> Result<Vec<String>> {
    let capabilities = provider.capabilities();
    let mut warnings = Vec::new();
    for question in &pack.questions {
        if capabilities.supports(&question.kind) {
            continue;
        }
        if matches!(question.kind, QuestionKind::Score { .. })
            && capabilities.supports(&QuestionKind::Choice { options: vec![] })
            && downconvert_score
        {
            warnings.push(format!(
                "question `{}` score will be down-converted to choice",
                question.name
            ));
            continue;
        }
        return Err(ProviderError::Capability(format!(
            "provider `{}` does not support question `{}`",
            provider.name(),
            question.name
        )));
    }
    Ok(warnings)
}

pub mod mock;
pub mod router;
pub mod systemone;

pub use mock::MockProvider;
pub use router::{RoutedProvider, RoutingStrategy};
pub use systemone::{
    AzureOpenAiProvider, CustomProvider, FoundryProvider, LocalProvider, OpenRouterProvider,
    SystemOneConfig,
};

/// Convert internal canonical questions to the SystemOne/OpenRouter wire shape.
pub fn systemone_questions(request: &DecisionRequest) -> serde_json::Value {
    let mut map = serde_json::Map::new();
    for (name, spec) in &request.questions {
        let mut q = serde_json::Map::new();
        match &spec.kind {
            QuestionKind::Noul => {
                q.insert("type".into(), serde_json::json!("noul"));
            }
            QuestionKind::Choice { options } => {
                q.insert("type".into(), serde_json::json!("choice"));
                let criteria = options
                    .iter()
                    .map(|option| {
                        (
                            option.clone(),
                            serde_json::Value::String(option.replace('_', " ")),
                        )
                    })
                    .collect::<serde_json::Map<_, _>>();
                q.insert("criteria".into(), serde_json::Value::Object(criteria));
            }
            QuestionKind::Score { scale } => {
                q.insert("type".into(), serde_json::json!("score"));
                q.insert("criteria".into(), serde_json::json!(scale));
            }
        }
        q.insert(
            "instructions".into(),
            serde_json::Value::String(spec.prompt.clone()),
        );
        map.insert(name.clone(), serde_json::Value::Object(q));
    }
    serde_json::Value::Object(map)
}

/// Parse SystemOne/OpenRouter `answers` into canonical answers.
pub fn parse_systemone_answers(value: &serde_json::Value) -> Result<BTreeMap<String, Answer>> {
    let object = value
        .as_object()
        .ok_or_else(|| ProviderError::Schema("answers must be an object".into()))?;
    let mut answers = BTreeMap::new();
    for (name, raw) in object {
        let kind = raw.get("type").and_then(|v| v.as_str()).unwrap_or("");
        let answer = match kind {
            "noul" => Answer::Noul {
                probability: raw
                    .get("noul")
                    .or_else(|| raw.get("probability"))
                    .and_then(|v| v.as_f64())
                    .ok_or_else(|| {
                        ProviderError::Schema(format!("answer `{name}` missing noul"))
                    })?,
                confidence: raw.get("confidence").and_then(|v| v.as_f64()),
            },
            "choice" => Answer::Choice {
                choice: raw
                    .get("choice")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| {
                        ProviderError::Schema(format!("answer `{name}` missing choice"))
                    })?
                    .to_string(),
                probabilities: parse_probability_map(raw.get("probabilities")),
                confidence: raw.get("confidence").and_then(|v| v.as_f64()),
            },
            "score" => Answer::Score {
                score: raw.get("score").and_then(|v| v.as_f64()).ok_or_else(|| {
                    ProviderError::Schema(format!("answer `{name}` missing score"))
                })?,
                label: raw
                    .get("legend")
                    .and_then(|legend| {
                        let score = raw.get("score").and_then(|v| v.as_f64())?;
                        let idx = score.round() as i64;
                        legend.get(idx.to_string()).and_then(|v| v.as_str())
                    })
                    .map(str::to_string),
                probabilities: parse_probability_map(raw.get("probabilities")),
                confidence: raw.get("confidence").and_then(|v| v.as_f64()),
            },
            "refusal" => Answer::Refusal {
                reason: raw
                    .get("reason")
                    .and_then(|v| v.as_str())
                    .map(str::to_string),
            },
            other => {
                return Err(ProviderError::Schema(format!(
                    "answer `{name}` has unknown type `{other}`"
                )))
            }
        };
        answers.insert(name.clone(), answer);
    }
    Ok(answers)
}

fn parse_probability_map(value: Option<&serde_json::Value>) -> BTreeMap<String, f64> {
    value
        .and_then(|v| v.as_object())
        .map(|object| {
            object
                .iter()
                .filter_map(|(key, value)| value.as_f64().map(|v| (key.clone(), v)))
                .collect()
        })
        .unwrap_or_default()
}

pub(crate) fn usage_from_wire(value: Option<&serde_json::Value>) -> Usage {
    Usage {
        input_tokens: value
            .and_then(|v| v.get("input_tokens"))
            .and_then(|v| v.as_u64())
            .unwrap_or_default(),
        output_tokens: value
            .and_then(|v| v.get("output_tokens"))
            .and_then(|v| v.as_u64())
            .unwrap_or_default(),
        cost: value.and_then(|v| v.get("cost")).and_then(|v| v.as_f64()),
    }
}

pub(crate) async fn post_json(
    client: &reqwest::Client,
    url: &str,
    headers: Vec<(String, String)>,
    body: serde_json::Value,
    timeout: Duration,
) -> Result<serde_json::Value> {
    let mut request = client.post(url).json(&body);
    for (key, value) in headers {
        request = request.header(key, value);
    }
    let response = tokio::time::timeout(timeout, request.send())
        .await
        .map_err(|_| ProviderError::Timeout)??;
    let status = response.status();
    let text = response.text().await.unwrap_or_default();
    if !status.is_success() {
        return Err(ProviderError::Http {
            status: status.as_u16(),
            body: text.chars().take(1000).collect(),
        });
    }
    serde_json::from_str(&text).map_err(|err| ProviderError::Schema(err.to_string()))
}
