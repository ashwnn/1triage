use crate::QuestionSpec;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Canonical request sent to every decision provider after adaptation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DecisionRequest {
    /// Compact state evaluated by the decision model.
    pub state: serde_json::Value,
    /// Named typed questions.
    pub questions: BTreeMap<String, QuestionSpec>,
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

/// Token/cost accounting returned by a provider.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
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
    /// Resolve a limited dotted path against this answer for policy evaluation.
    pub fn path_value(&self, path: &str) -> Option<PolicyValue> {
        let mut parts = path.split('.');
        let _name = parts.next()?;
        let rest = parts.collect::<Vec<_>>().join(".");
        if rest.is_empty() {
            return match self {
                Self::Noul { probability, .. } => Some(PolicyValue::Number(*probability)),
                Self::Choice { confidence, .. } => confidence.map(PolicyValue::Number),
                Self::Score { score, .. } => Some(PolicyValue::Number(*score)),
                Self::Refusal { .. } => None,
            };
        }
        match self {
            Self::Noul { confidence, .. } if rest == "confidence" => {
                confidence.map(PolicyValue::Number)
            }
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
            _ => None,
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
#[derive(Debug, Clone, PartialEq)]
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
