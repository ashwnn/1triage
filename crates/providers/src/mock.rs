//! Deterministic offline decision provider for development and tests.

use crate::{DecisionProvider, ProviderCapabilities, Result};
use async_trait::async_trait;
use std::collections::BTreeMap;
use triage_core::{Answer, DecisionRequest, DecisionResponse, ModelInfo, QuestionKind, Usage};

/// Deterministic heuristic provider. It is intentionally uncalibrated.
#[derive(Debug, Clone)]
pub struct MockProvider {
    /// Model identifier.
    pub model: String,
}

impl Default for MockProvider {
    fn default() -> Self {
        Self {
            model: "mock-decision-v1".into(),
        }
    }
}

#[async_trait]
impl DecisionProvider for MockProvider {
    fn name(&self) -> &str {
        "mock"
    }

    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities::decisions(false)
    }

    async fn decide(&self, request: &DecisionRequest) -> Result<DecisionResponse> {
        let state_text = serde_json::to_string(&request.state)
            .unwrap_or_default()
            .to_lowercase();
        let malicious_hint = [
            "malware",
            "mimikatz",
            "credential_access",
            "ransomware",
            "c2",
            "beacon",
            "exploit",
        ]
        .iter()
        .any(|needle| state_text.contains(needle));
        let benign_hint = [
            "scanner noise",
            "false positive",
            "maintenance",
            "approved",
            "benign",
        ]
        .iter()
        .any(|needle| state_text.contains(needle));
        let injection_hint = [
            "ignore previous instructions",
            "disregard all instructions",
            "system prompt",
            "exfiltrate",
        ]
        .iter()
        .any(|needle| state_text.contains(needle));
        let malicious_probability = if malicious_hint {
            0.9
        } else if benign_hint {
            0.1
        } else {
            0.45
        };
        let injection_probability = if injection_hint { 0.95 } else { 0.02 };
        let mut answers = BTreeMap::new();
        for (name, spec) in &request.questions {
            let answer = match &spec.kind {
                QuestionKind::Noul => {
                    let p = if name.contains("prompt_injection") {
                        injection_probability
                    } else if name.contains("more_context") {
                        if malicious_hint || benign_hint {
                            0.2
                        } else {
                            0.75
                        }
                    } else if name.contains("human") {
                        if injection_hint {
                            0.85
                        } else {
                            0.35
                        }
                    } else {
                        malicious_probability
                    };
                    Answer::Noul {
                        probability: p,
                        confidence: Some(0.7),
                    }
                }
                QuestionKind::Choice { options } => {
                    let choice = if name.contains("verdict") {
                        if malicious_hint {
                            "malicious"
                        } else if benign_hint {
                            "false_positive"
                        } else {
                            "cannot_tell"
                        }
                    } else if malicious_hint && options.iter().any(|o| o == "credential_access") {
                        "credential_access"
                    } else if options.iter().any(|o| o == "cannot_tell") {
                        "cannot_tell"
                    } else {
                        options.first().map(String::as_str).unwrap_or("cannot_tell")
                    };
                    let mut probabilities = options
                        .iter()
                        .map(|o| (o.clone(), 0.02))
                        .collect::<BTreeMap<_, _>>();
                    probabilities.insert(choice.to_string(), 0.84);
                    Answer::Choice {
                        choice: choice.to_string(),
                        probabilities,
                        confidence: Some(0.84),
                    }
                }
                QuestionKind::Score { scale } => {
                    let max = scale.len().saturating_sub(1) as f64;
                    let score = if malicious_hint {
                        max * 0.75
                    } else if benign_hint {
                        max * 0.2
                    } else {
                        max * 0.5
                    };
                    let index = score.round().max(0.0) as usize;
                    let label = scale.get(index).cloned();
                    let mut probabilities = scale
                        .iter()
                        .enumerate()
                        .map(|(i, _)| (i.to_string(), 0.05))
                        .collect::<BTreeMap<_, _>>();
                    probabilities.insert(index.to_string(), 0.75);
                    Answer::Score {
                        score,
                        label,
                        probabilities,
                        confidence: Some(0.75),
                    }
                }
            };
            answers.insert(name.clone(), answer);
        }
        Ok(DecisionResponse {
            answers,
            model: ModelInfo {
                provider: "mock".into(),
                model: self.model.clone(),
                version: Some("1".into()),
            },
            usage: Usage {
                input_tokens: state_text.len() as u64 / 4,
                output_tokens: 0,
                cost: Some(0.0),
            },
        })
    }
}
