//! Capability negotiation between question packs and providers.
//!
//! At startup the server validates every selected pack against the chosen
//! provider's declared capabilities. The rules are:
//!
//! - A question type the provider supports passes unchanged.
//! - A `score` question against a provider without score support **may** be
//!   down-converted to `choice` when explicitly configured
//!   (`allow_score_downconvert`). The conversion is bidirectional: the wire
//!   question becomes a choice over the scale labels, and the answer is
//!   reconstructed into an approximate score (probability-weighted ordinal).
//! - Anything else unsupported is a clear startup error naming the pack, the
//!   question, the missing type, and the provider — never a silent skip.

use crate::capabilities::{ProviderCapabilities, QuestionType};
use crate::error::ProviderError;
use crate::provider::DecisionProvider;
use async_trait::async_trait;
use std::collections::BTreeMap;
use triage_core::{
    Answer, DecisionRequest, DecisionResponse, Question, QuestionKind, QuestionPack, QuestionSpec,
};

/// Validate a pack against provider capabilities.
///
/// `allow_score_downconvert` permits `score` questions when the provider
/// lacks [`QuestionType::Score`], on the understanding that they will be
/// converted to choice questions on the wire (see
/// [`DownconvertingProvider`]). Returns a [`ProviderError::Capability`]
/// listing every unsupported question at once so operators fix configuration
/// in one pass.
pub fn validate_pack(
    pack: &QuestionPack,
    capabilities: &ProviderCapabilities,
    allow_score_downconvert: bool,
) -> Result<(), ProviderError> {
    let mut problems = Vec::new();
    for question in &pack.questions {
        let required = match &question.kind {
            QuestionKind::Noul => QuestionType::Noul,
            QuestionKind::Choice { .. } => QuestionType::Choice,
            QuestionKind::Score { .. } => QuestionType::Score,
        };
        if capabilities.supports(required) {
            continue;
        }
        let downconvertible = required == QuestionType::Score
            && allow_score_downconvert
            && capabilities.supports(QuestionType::Choice);
        if downconvertible {
            continue;
        }
        let remedy =
            if required == QuestionType::Score && !capabilities.supports(QuestionType::Choice) {
                "the provider supports neither score nor choice questions".to_string()
            } else if required == QuestionType::Score {
                "enable score down-conversion or choose a score-capable provider".to_string()
            } else {
                "choose a provider that supports this question type".to_string()
            };
        problems.push(format!(
            "question {} (type {required}) is not supported by provider {} ({}); {remedy}",
            question.name, capabilities.provider, capabilities.model,
        ));
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(ProviderError::Capability(format!(
            "pack {}/{} is incompatible: {}",
            pack.id,
            pack.version,
            problems.join("; ")
        )))
    }
}

/// Validate a request's questions the same way, for ad-hoc decision calls.
pub fn validate_request(
    request: &DecisionRequest,
    capabilities: &ProviderCapabilities,
    allow_score_downconvert: bool,
) -> Result<(), ProviderError> {
    let mut questions = Vec::new();
    for (name, spec) in &request.questions {
        questions.push(Question::new(name, &spec.prompt, spec.kind.clone()));
    }
    let pack = QuestionPack {
        id: "ad-hoc".to_string(),
        version: "0".to_string(),
        description: String::new(),
        questions,
    };
    validate_pack(&pack, capabilities, allow_score_downconvert)
}

/// Convert a score question spec into a choice question over the same scale
/// labels. The prompt passes through verbatim: the choice options themselves
/// carry the scale semantics. Returns `None` for non-score questions.
pub fn score_to_choice_spec(spec: &QuestionSpec) -> Option<QuestionSpec> {
    match &spec.kind {
        QuestionKind::Score { scale } => Some(QuestionSpec {
            prompt: spec.prompt.clone(),
            kind: QuestionKind::Choice {
                options: scale.clone(),
            },
        }),
        _ => None,
    }
}

/// Reconstruct an approximate score answer from a choice answer over the
/// scale labels.
///
/// The score is the probability-weighted mean ordinal; per-level
/// probabilities are keyed by ordinal string, matching what score-native
/// providers return. Probability mass on keys outside the scale (should not
/// happen with a conforming provider) is ignored and the remainder is
/// renormalized. If no mass lands on scale labels at all, all weight goes on
/// the winning choice's ordinal. Returns `None` when `answer` is not a
/// choice answer.
pub fn choice_answer_to_score(scale: &[String], answer: &Answer) -> Option<Answer> {
    let Answer::Choice {
        choice,
        probabilities,
        confidence,
    } = answer
    else {
        return None;
    };
    let mut mass: Vec<f64> = vec![0.0; scale.len()];
    let mut total = 0.0;
    for (index, label) in scale.iter().enumerate() {
        let probability = probabilities.get(label).copied().unwrap_or(0.0);
        mass[index] = probability;
        total += probability;
    }
    if total <= 0.0 {
        // Fallback: all mass on the winning choice's ordinal.
        let index = scale.iter().position(|label| label == choice)?;
        mass[index] = 1.0;
        total = 1.0;
    }
    let mut score = 0.0;
    let mut ordinal_probabilities = BTreeMap::new();
    for (index, value) in mass.iter().enumerate() {
        let normalized = value / total;
        ordinal_probabilities.insert(index.to_string(), normalized);
        score += index as f64 * normalized;
    }
    let winner = mass
        .iter()
        .enumerate()
        .max_by(|(left_index, left), (right_index, right)| {
            left.total_cmp(right).then(right_index.cmp(left_index))
        })
        .map(|(index, _)| index)
        .unwrap_or(0);
    Some(Answer::Score {
        score,
        label: scale.get(winner).cloned(),
        probabilities: ordinal_probabilities,
        confidence: *confidence,
    })
}

/// A provider wrapper that transparently down-converts unsupported `score`
/// questions to `choice` on the wire and reconstructs score answers.
///
/// Question kinds the inner provider does support pass through untouched.
/// The wrapper is constructed only after startup validation has confirmed
/// score is the *only* gap requiring conversion; anything else should have
/// failed fast.
pub struct DownconvertingProvider<P> {
    inner: P,
}

impl<P> DownconvertingProvider<P> {
    /// Wrap a provider.
    pub fn new(inner: P) -> Self {
        Self { inner }
    }

    /// Access the wrapped provider.
    pub fn inner(&self) -> &P {
        &self.inner
    }
}

#[async_trait]
impl<P> DecisionProvider for DownconvertingProvider<P>
where
    P: DecisionProvider,
{
    fn capabilities(&self) -> ProviderCapabilities {
        let mut capabilities = self.inner.capabilities();
        // The wrapper effectively serves score questions through conversion,
        // but probabilities remain only as good as the inner provider's.
        capabilities.question_types.insert(QuestionType::Score);
        capabilities
    }

    async fn decide(&self, request: &DecisionRequest) -> Result<DecisionResponse, ProviderError> {
        let capabilities = self.inner.capabilities();
        let mut converted_questions: BTreeMap<String, QuestionSpec> = BTreeMap::new();
        let mut scales: BTreeMap<String, Vec<String>> = BTreeMap::new();

        for (name, spec) in &request.questions {
            let needs_conversion = matches!(&spec.kind, QuestionKind::Score { .. })
                && !capabilities.supports(QuestionType::Score)
                && capabilities.supports(QuestionType::Choice);
            if needs_conversion {
                if let QuestionKind::Score { scale } = &spec.kind {
                    scales.insert(name.clone(), scale.clone());
                }
                let converted = score_to_choice_spec(spec).expect("score spec converts");
                converted_questions.insert(name.clone(), converted);
            } else {
                converted_questions.insert(name.clone(), spec.clone());
            }
        }

        if scales.is_empty() {
            return self.inner.decide(request).await;
        }

        let converted_request = DecisionRequest {
            state: request.state.clone(),
            questions: converted_questions,
        };
        let mut response = self.inner.decide(&converted_request).await?;

        for (name, scale) in scales {
            if let Some(answer) = response.answers.get(&name).cloned() {
                if let Answer::Refusal { .. } = answer {
                    // Refusals are data and pass through unchanged.
                    continue;
                }
                if let Some(score_answer) = choice_answer_to_score(&scale, &answer) {
                    response.answers.insert(name, score_answer);
                } else {
                    return Err(ProviderError::Schema {
                        endpoint: format!(
                            "{}:{}",
                            capabilities.provider, capabilities.model
                        ),
                        message: format!(
                            "could not reconstruct score answer for question {name} from choice answer"
                        ),
                    });
                }
            }
        }
        Ok(response)
    }
}
