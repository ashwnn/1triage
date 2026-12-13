use crate::{QuestionPack, QuestionSpec};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use thiserror::Error;

/// Canonical request sent to every decision provider after adaptation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DecisionRequest {
    /// Compact state evaluated by the decision model. This may be a JSON object
    /// or a JSON string for providers that accept text state.
    pub state: serde_json::Value,
    /// Named typed questions.
    pub questions: BTreeMap<String, QuestionSpec>,
}

impl DecisionRequest {
    /// Build a canonical request from a validated question pack.
    pub fn from_pack(state: serde_json::Value, pack: &QuestionPack) -> Self {
        Self {
            state,
            questions: pack.question_map(),
        }
    }
}

/// Provider/model identity recorded with every decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelInfo {
    /// Provider adapter name.
    pub provider: String,
    /// Provider model or deployment name.
    pub model: String,
    /// Model version when reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

impl ModelInfo {
    /// Canonical `<provider>/<model>@<version>` identifier used in audit records.
    pub fn qualified_name(&self) -> String {
        match &self.version {
            Some(version) if !version.is_empty() => {
                format!("{}/{}@{}", self.provider, self.model, version)
            }
            _ => format!("{}/{}", self.provider, self.model),
        }
    }
}

/// Token/cost accounting returned by a provider.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Usage {
    /// Input tokens.
    #[serde(default)]
    pub input_tokens: u64,
    /// Output tokens.
    #[serde(default)]
    pub output_tokens: u64,
    /// Provider-reported cost in credits or USD depending on provider.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost: Option<f64>,
    /// Whether every contributing request reported cost.
    #[serde(default = "cost_complete_default")]
    pub cost_complete: bool,
    /// Tokens from contributing requests without a reported cost.
    #[serde(default)]
    pub unpriced_tokens: u64,
    /// Estimated HTTP calls that failed without returning usage.
    #[serde(default)]
    pub unknown_cost_calls: usize,
}

fn cost_complete_default() -> bool {
    true
}

impl Default for Usage {
    fn default() -> Self {
        Self {
            input_tokens: 0,
            output_tokens: 0,
            cost: None,
            cost_complete: true,
            unpriced_tokens: 0,
            unknown_cost_calls: 0,
        }
    }
}

impl Usage {
    /// Total tokens when both sides are reported. Saturates rather than wrapping
    /// in audit telemetry.
    pub fn total_tokens(&self) -> u64 {
        self.input_tokens.saturating_add(self.output_tokens)
    }

    /// Merge usage while preserving the tokens whose cost must be estimated.
    pub fn merge(&mut self, other: &Self) {
        self.input_tokens = self.input_tokens.saturating_add(other.input_tokens);
        self.output_tokens = self.output_tokens.saturating_add(other.output_tokens);
        self.unknown_cost_calls = self
            .unknown_cost_calls
            .saturating_add(other.unknown_cost_calls);
        if let Some(cost) = other.cost.filter(|cost| cost.is_finite() && *cost >= 0.0) {
            self.cost = Some(self.cost.unwrap_or(0.0) + cost);
            if !other.cost_complete {
                self.cost_complete = false;
                self.unpriced_tokens = self.unpriced_tokens.saturating_add(other.unpriced_tokens);
            }
        } else {
            self.cost_complete = false;
            self.unpriced_tokens = self.unpriced_tokens.saturating_add(other.total_tokens());
        }
    }
}

/// Answer validation error.
#[derive(Debug, Error, Clone, PartialEq)]
pub enum AnswerValidationError {
    /// Probability or confidence was NaN, infinite, or outside `[0, 1]`.
    #[error("answer field `{0}` must be finite and within [0, 1]")]
    InvalidProbability(&'static str),
    /// Choice answers need a non-empty selected key.
    #[error("choice answer selected key must not be empty")]
    EmptyChoice,
    /// Score answers must be finite numbers.
    #[error("score answer must be finite")]
    InvalidScore,
}

/// One typed answer. This is data only and is never interpreted as instructions.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Answer {
    /// Probability that a yes/no predicate is true.
    Noul {
        /// Probability in `[0, 1]`.
        probability: f64,
        /// Optional provider confidence.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        confidence: Option<f64>,
    },
    /// Selection from a fixed option set.
    Choice {
        /// Winning option key.
        choice: String,
        /// Per-option probabilities.
        #[serde(default)]
        probabilities: BTreeMap<String, f64>,
        /// Optional provider confidence.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        confidence: Option<f64>,
    },
    /// Expected position on an ordered scale.
    Score {
        /// Probability-weighted score, normally `0..N-1`.
        score: f64,
        /// Human-readable nearest label.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        label: Option<String>,
        /// Per-level probabilities indexed by ordinal or label.
        #[serde(default)]
        probabilities: BTreeMap<String, f64>,
        /// Optional provider confidence.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        confidence: Option<f64>,
    },
    /// Provider refused or could not answer.
    Refusal {
        /// Optional machine-readable reason.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
}

impl Answer {
    /// Construct a yes/no probability answer.
    pub fn noul(probability: f64) -> Self {
        Self::Noul {
            probability,
            confidence: None,
        }
    }

    /// Construct a yes/no probability answer with provider confidence.
    pub fn noul_with_confidence(probability: f64, confidence: f64) -> Self {
        Self::Noul {
            probability,
            confidence: Some(confidence),
        }
    }

    /// Construct a typed choice answer.
    pub fn choice(
        choice: impl Into<String>,
        probabilities: BTreeMap<String, f64>,
        confidence: Option<f64>,
    ) -> Self {
        Self::Choice {
            choice: choice.into(),
            probabilities,
            confidence,
        }
    }

    /// Construct an ordered-scale answer.
    pub fn score(
        score: f64,
        label: Option<String>,
        probabilities: BTreeMap<String, f64>,
        confidence: Option<f64>,
    ) -> Self {
        Self::Score {
            score,
            label,
            probabilities,
            confidence,
        }
    }

    /// Yes/no probability when this is a `noul` answer.
    pub fn probability(&self) -> Option<f64> {
        match self {
            Self::Noul { probability, .. } => Some(*probability),
            _ => None,
        }
    }

    /// Provider confidence when present.
    pub fn confidence(&self) -> Option<f64> {
        match self {
            Self::Noul { confidence, .. }
            | Self::Choice { confidence, .. }
            | Self::Score { confidence, .. } => *confidence,
            Self::Refusal { .. } => None,
        }
    }

    /// Selected key when this is a choice answer.
    pub fn choice_key(&self) -> Option<&str> {
        match self {
            Self::Choice { choice, .. } => Some(choice),
            _ => None,
        }
    }

    /// Probability for one choice option or scale level.
    pub fn option_probability(&self, key: &str) -> Option<f64> {
        match self {
            Self::Choice { probabilities, .. } | Self::Score { probabilities, .. } => {
                probabilities.get(key).copied()
            }
            _ => None,
        }
    }

    /// Numeric position when this is a score answer.
    pub fn score_value(&self) -> Option<f64> {
        match self {
            Self::Score { score, .. } => Some(*score),
            _ => None,
        }
    }

    /// Whether the provider explicitly refused or could not answer.
    pub fn is_refusal(&self) -> bool {
        matches!(self, Self::Refusal { .. })
    }

    /// Validate probability/confidence ranges and finite numeric values.
    pub fn validate(&self) -> Result<(), AnswerValidationError> {
        fn probability_ok(value: f64, field: &'static str) -> Result<(), AnswerValidationError> {
            if value.is_finite() && (0.0..=1.0).contains(&value) {
                Ok(())
            } else {
                Err(AnswerValidationError::InvalidProbability(field))
            }
        }

        match self {
            Self::Noul {
                probability,
                confidence,
            } => {
                probability_ok(*probability, "probability")?;
                if let Some(confidence) = confidence {
                    probability_ok(*confidence, "confidence")?;
                }
            }
            Self::Choice {
                choice,
                probabilities,
                confidence,
            } => {
                if choice.trim().is_empty() {
                    return Err(AnswerValidationError::EmptyChoice);
                }
                for value in probabilities.values() {
                    probability_ok(*value, "probabilities")?;
                }
                if let Some(confidence) = confidence {
                    probability_ok(*confidence, "confidence")?;
                }
            }
            Self::Score {
                score,
                probabilities,
                confidence,
                ..
            } => {
                if !score.is_finite() {
                    return Err(AnswerValidationError::InvalidScore);
                }
                for value in probabilities.values() {
                    probability_ok(*value, "probabilities")?;
                }
                if let Some(confidence) = confidence {
                    probability_ok(*confidence, "confidence")?;
                }
            }
            Self::Refusal { .. } => {}
        }
        Ok(())
    }

    /// Resolve a limited dotted path against this answer for policy evaluation.
    ///
    /// A bare `noul` path is its probability, a bare `choice` path is its
    /// selected key, and a bare `score` path is its numeric score. Subpaths
    /// expose `.confidence`, `.choice`, `.score`, `.label`, and per-option or
    /// per-level probabilities such as `verdict.false_positive`.
    pub fn path_value(&self, path: &str) -> Option<PolicyValue> {
        let mut parts = path.split('.');
        let _name = parts.next()?;
        let rest = parts.collect::<Vec<_>>().join(".");
        if rest.is_empty() {
            return match self {
                Self::Noul { probability, .. } => Some(PolicyValue::Number(*probability)),
                Self::Choice { choice, .. } => Some(PolicyValue::String(choice.clone())),
                Self::Score { score, .. } => Some(PolicyValue::Number(*score)),
                Self::Refusal { .. } => None,
            };
        }
        match self {
            Self::Noul {
                probability,
                confidence,
            } => match rest.as_str() {
                "probability" => Some(PolicyValue::Number(*probability)),
                "confidence" => confidence.map(PolicyValue::Number),
                _ => None,
            },
            Self::Choice {
                choice,
                probabilities,
                confidence,
            } => match rest.as_str() {
                "choice" => Some(PolicyValue::String(choice.clone())),
                "confidence" => confidence.map(PolicyValue::Number),
                option => probabilities.get(option).copied().map(PolicyValue::Number),
            },
            Self::Score {
                score,
                label,
                probabilities,
                confidence,
            } => match rest.as_str() {
                "score" => Some(PolicyValue::Number(*score)),
                "label" => label.clone().map(PolicyValue::String),
                "confidence" => confidence.map(PolicyValue::Number),
                level => probabilities.get(level).copied().map(PolicyValue::Number),
            },
            Self::Refusal { .. } => None,
        }
    }

    /// Numeric helper used by tests and simple policy paths.
    pub fn numeric_path(&self, path: &str) -> Option<f64> {
        match self.path_value(path) {
            Some(PolicyValue::Number(value)) => Some(value),
            _ => None,
        }
    }
}

/// JSON-like scalar values supported by policy expressions.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum PolicyValue {
    /// Numeric value.
    Number(f64),
    /// Boolean value.
    Bool(bool),
    /// String value.
    String(String),
}

/// Canonical response returned by every provider adapter.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DecisionResponse {
    /// Typed answers keyed by question name.
    pub answers: BTreeMap<String, Answer>,
    /// Serving model identity.
    pub model: ModelInfo,
    /// Token/cost accounting.
    pub usage: Usage,
}
