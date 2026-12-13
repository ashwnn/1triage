//! Deterministic decision routing across providers.
//!
//! Four strategies, all simple by design:
//!
//! - **single**: one provider, metadata records only the selection.
//! - **fallback**: an ordered chain; the first success wins. *Any* provider
//!   error (transport, HTTP status, schema, timeout, unsupported,
//!   credentials) moves to the next provider, because different providers
//!   fail differently. If every provider fails, the error reports the last
//!   failure and the metadata lists them all.
//! - **cascade**: a cheap provider answers first; a stronger provider is
//!   consulted only when the reference answer falls inside the configured
//!   uncertainty band. If the cheap provider errors outright, the strong
//!   provider is used directly — a strictly stronger model is the safe
//!   fallback, consistent with fail-open posture.
//! - **ensemble**: every member answers (sequentially, in configured order);
//!   answers are combined per question by probability averaging, and
//!   per-question divergence is measured. Disagreement does not change the
//!   combined answer — it is emitted as metadata for the policy layer to
//!   escalate on, because uncertainty must escalate rather than drop.
//!
//! There are no retries anywhere in the router: each provider call is bounded
//! only by its own configured timeout.

use crate::error::ProviderError;
use crate::provider::DecisionProvider;
use std::collections::BTreeMap;
use std::sync::Arc;
use triage_core::{Answer, DecisionRequest, DecisionResponse, Usage};

/// Identity of a provider participating in routing.
#[derive(Debug, Clone, PartialEq)]
pub struct ProviderIdentity {
    /// Adapter type, for example `openrouter`.
    pub provider: String,
    /// Configured model or deployment.
    pub model: String,
}

impl ProviderIdentity {
    fn of(provider: &Arc<dyn DecisionProvider>) -> Self {
        let capabilities = provider.capabilities();
        Self {
            provider: capabilities.provider,
            model: capabilities.model,
        }
    }
}

/// Record of one failed provider attempt inside routing.
#[derive(Debug, Clone, PartialEq)]
pub struct AttemptFailure {
    /// Provider that failed.
    pub identity: ProviderIdentity,
    /// Stable error category (`transport`, `timeout`, `http_status`, ...).
    pub category: String,
    /// Sanitized error text. Provider errors never contain secrets.
    pub message: String,
}

/// Ensemble combination metadata.
#[derive(Debug, Clone, PartialEq)]
pub struct EnsembleMetadata {
    /// Providers whose answers were combined.
    pub members: Vec<ProviderIdentity>,
    /// Providers that failed and were excluded.
    pub failures: Vec<AttemptFailure>,
    /// Whether any question exceeded the divergence tolerance. The policy
    /// layer should escalate when this is true.
    pub disagreement: bool,
    /// Configured divergence tolerance.
    pub tolerance: f64,
    /// Worst per-question divergence observed.
    pub max_divergence: f64,
    /// Per-question divergence values.
    pub per_question_divergence: BTreeMap<String, f64>,
    /// Fewer members answered than were configured.
    pub degraded: bool,
}

/// Routing provenance attached to every routed decision.
#[derive(Debug, Clone, PartialEq)]
pub struct RoutingMetadata {
    /// Strategy that produced the response.
    pub strategy: &'static str,
    /// Provider whose answers form the response.
    pub selected: ProviderIdentity,
    /// Failed attempts along the way (fallback chain, cascade primary).
    pub failures: Vec<AttemptFailure>,
    /// Whether a cascade escalated to the strong provider.
    pub cascade_escalated: bool,
    /// Ensemble combination details when applicable.
    pub ensemble: Option<EnsembleMetadata>,
}

/// A decision plus its routing provenance.
#[derive(Debug, Clone)]
pub struct RoutedDecision {
    /// The decision response itself.
    pub response: DecisionResponse,
    /// How it was produced.
    pub routing: RoutingMetadata,
}

/// Router configuration and execution.
pub enum Router {
    /// One provider.
    Single(Arc<dyn DecisionProvider>),
    /// Ordered fallback chain.
    Fallback(Vec<Arc<dyn DecisionProvider>>),
    /// Cheap-then-strong cascade.
    Cascade {
        /// First, cheaper provider.
        first: Arc<dyn DecisionProvider>,
        /// Stronger provider consulted inside the uncertainty band.
        second: Arc<dyn DecisionProvider>,
        /// Inclusive `[low, high]` band on the reference answer value.
        band: (f64, f64),
        /// Question whose answer value drives the band decision. Defaults to
        /// the first `noul` question in the request (deterministic because
        /// question maps are ordered), falling back to the first question.
        band_question: Option<String>,
    },
    /// Multi-provider ensemble with disagreement detection.
    Ensemble {
        /// Providers queried in order. At least two are required for a
        /// non-degraded ensemble.
        members: Vec<Arc<dyn DecisionProvider>>,
        /// Divergence above this tolerance flags disagreement.
        tolerance: f64,
    },
}

fn failure(identity: &ProviderIdentity, error: &ProviderError) -> AttemptFailure {
    AttemptFailure {
        identity: identity.clone(),
        category: error.category().to_string(),
        message: error.to_string(),
    }
}

/// Extract the scalar cascade reference value from an answer.
///
/// - noul: the probability itself;
/// - choice: the winning option's probability (or confidence);
/// - score: normalized position `score / (levels - 1)` when level
///   probabilities are present, the raw score otherwise;
/// - refusal: `None` — treated as maximally uncertain.
fn cascade_value(answer: &Answer) -> Option<f64> {
    match answer {
        Answer::Noul { probability, .. } => Some(*probability),
        Answer::Choice {
            choice,
            probabilities,
            confidence,
        } => probabilities
            .get(choice)
            .copied()
            .or(*confidence)
            .or(Some(0.5)),
        Answer::Score {
            score,
            probabilities,
            ..
        } => {
            if probabilities.len() > 1 {
                Some(score / (probabilities.len() - 1) as f64)
            } else {
                Some(*score)
            }
        }
        Answer::Refusal { .. } => None,
    }
}

impl Router {
    /// Route a decision request according to the configured strategy.
    pub async fn decide(&self, request: &DecisionRequest) -> Result<RoutedDecision, ProviderError> {
        match self {
            Self::Single(provider) => {
                let identity = ProviderIdentity::of(provider);
                let response = provider.decide(request).await?;
                Ok(RoutedDecision {
                    response,
                    routing: RoutingMetadata {
                        strategy: "single",
                        selected: identity,
                        failures: Vec::new(),
                        cascade_escalated: false,
                        ensemble: None,
                    },
                })
            }
            Self::Fallback(chain) => Self::decide_fallback(chain, request).await,
            Self::Cascade {
                first,
                second,
                band,
                band_question,
            } => {
                Self::decide_cascade(first, second, *band, band_question.as_deref(), request).await
            }
            Self::Ensemble { members, tolerance } => {
                Self::decide_ensemble(members, *tolerance, request).await
            }
        }
    }

    async fn decide_fallback(
        chain: &[Arc<dyn DecisionProvider>],
        request: &DecisionRequest,
    ) -> Result<RoutedDecision, ProviderError> {
        if chain.is_empty() {
            return Err(ProviderError::Configuration(
                "fallback chain is empty".to_string(),
            ));
        }
        let mut failures = Vec::new();
        let mut last_error = None;
        let mut unknown_cost_calls: usize = 0;
        for provider in chain {
            let identity = ProviderIdentity::of(provider);
            match provider.decide(request).await {
                Ok(mut response) => {
                    if unknown_cost_calls > 0 {
                        response.usage.cost_complete = false;
                        response.usage.unknown_cost_calls = response
                            .usage
                            .unknown_cost_calls
                            .saturating_add(unknown_cost_calls);
                    }
                    return Ok(RoutedDecision {
                        response,
                        routing: RoutingMetadata {
                            strategy: "fallback",
                            selected: identity,
                            failures,
                            cascade_escalated: false,
                            ensemble: None,
                        },
                    });
                }
                Err(error) => {
                    unknown_cost_calls = unknown_cost_calls
                        .saturating_add(provider.reservation_calls(request.questions.len()));
                    failures.push(failure(&identity, &error));
                    last_error = Some(error);
                }
            }
        }
        // Every provider failed. Attach the failure chain to the final error
        // message so operators see the whole picture in one log line; the
        // structured metadata is unavailable because the call failed, so the
        // error text is the only carrier.
        let summary = failures
            .iter()
            .map(|attempt| {
                format!(
                    "{}:{} ({})",
                    attempt.identity.provider, attempt.identity.model, attempt.category
                )
            })
            .collect::<Vec<_>>()
            .join(", ");
        match last_error {
            Some(error) => Err(ProviderError::RoutingExhausted(format!(
                "all providers in the fallback chain failed [{summary}]; last error: {error}"
            ))),
            None => Err(ProviderError::Configuration(
                "fallback chain is empty".to_string(),
            )),
        }
    }

    async fn decide_cascade(
        first: &Arc<dyn DecisionProvider>,
        second: &Arc<dyn DecisionProvider>,
        band: (f64, f64),
        band_question: Option<&str>,
        request: &DecisionRequest,
    ) -> Result<RoutedDecision, ProviderError> {
        let first_identity = ProviderIdentity::of(first);
        let second_identity = ProviderIdentity::of(second);
        let mut failures = Vec::new();

        let first_response = match first.decide(request).await {
            Ok(response) => response,
            Err(error) => {
                // Cheap provider failed: the strong provider is strictly more
                // capable, so use it directly rather than erroring out.
                failures.push(failure(&first_identity, &error));
                let mut response = second.decide(request).await?;
                response.usage.cost_complete = false;
                response.usage.unknown_cost_calls = response
                    .usage
                    .unknown_cost_calls
                    .saturating_add(first.reservation_calls(request.questions.len()));
                return Ok(RoutedDecision {
                    response,
                    routing: RoutingMetadata {
                        strategy: "cascade",
                        selected: second_identity,
                        failures,
                        cascade_escalated: true,
                        ensemble: None,
                    },
                });
            }
        };

        let reference_name = band_question
            .map(str::to_string)
            .or_else(|| default_band_question(request));
        let value = reference_name
            .as_ref()
            .and_then(|name| first_response.answers.get(name))
            .and_then(cascade_value);

        let escalate = match value {
            Some(value) => value >= band.0 && value <= band.1,
            // Missing reference answer or refusal: maximally uncertain, so
            // escalate — uncertainty never goes to the cheap verdict.
            None => true,
        };

        if escalate {
            let mut response = second.decide(request).await?;
            let mut usage = Usage::default();
            usage.merge(&first_response.usage);
            usage.merge(&response.usage);
            response.usage = usage;
            Ok(RoutedDecision {
                response,
                routing: RoutingMetadata {
                    strategy: "cascade",
                    selected: second_identity,
                    failures,
                    cascade_escalated: true,
                    ensemble: None,
                },
            })
        } else {
            Ok(RoutedDecision {
                response: first_response,
                routing: RoutingMetadata {
                    strategy: "cascade",
                    selected: first_identity,
                    failures,
                    cascade_escalated: false,
                    ensemble: None,
                },
            })
        }
    }

    async fn decide_ensemble(
        members: &[Arc<dyn DecisionProvider>],
        tolerance: f64,
        request: &DecisionRequest,
    ) -> Result<RoutedDecision, ProviderError> {
        if members.len() < 2 {
            return Err(ProviderError::Configuration(
                "ensemble requires at least two members".to_string(),
            ));
        }
        let mut successes: Vec<(ProviderIdentity, DecisionResponse)> = Vec::new();
        let mut failures = Vec::new();
        let mut unknown_cost_calls: usize = 0;
        for member in members {
            let identity = ProviderIdentity::of(member);
            match member.decide(request).await {
                Ok(response) => successes.push((identity, response)),
                Err(error) => {
                    unknown_cost_calls = unknown_cost_calls
                        .saturating_add(member.reservation_calls(request.questions.len()));
                    failures.push(failure(&identity, &error));
                }
            }
        }
        if successes.is_empty() {
            let summary = failures
                .iter()
                .map(|attempt| format!("{}:{}", attempt.identity.provider, attempt.identity.model))
                .collect::<Vec<_>>()
                .join(", ");
            return Err(ProviderError::RoutingExhausted(format!(
                "all ensemble members failed [{summary}]"
            )));
        }

        let responses: Vec<&DecisionResponse> =
            successes.iter().map(|(_, response)| response).collect();
        let (answers, per_question_divergence) = combine_answers(request, &responses);
        let max_divergence = per_question_divergence
            .values()
            .copied()
            .fold(0.0_f64, f64::max);
        let disagreement = max_divergence > tolerance;

        let mut usage = Usage::default();
        for (_, response) in &successes {
            usage.merge(&response.usage);
        }
        if unknown_cost_calls > 0 {
            usage.cost_complete = false;
            usage.unknown_cost_calls = usage.unknown_cost_calls.saturating_add(unknown_cost_calls);
        }

        let degraded = successes.len() < members.len();
        let (selected_identity, primary_response) = &successes[0];
        let metadata = EnsembleMetadata {
            members: successes.iter().map(|(id, _)| id.clone()).collect(),
            failures: failures.clone(),
            disagreement,
            tolerance,
            max_divergence,
            per_question_divergence,
            degraded,
        };

        Ok(RoutedDecision {
            response: DecisionResponse {
                answers,
                model: primary_response.model.clone(),
                usage,
            },
            routing: RoutingMetadata {
                strategy: "ensemble",
                selected: selected_identity.clone(),
                failures,
                cascade_escalated: false,
                ensemble: Some(metadata),
            },
        })
    }
}

/// Default cascade reference question: the first noul question in request
/// order, else the first question of any kind.
fn default_band_question(request: &DecisionRequest) -> Option<String> {
    let mut first_any = None;
    for (name, spec) in &request.questions {
        if first_any.is_none() {
            first_any = Some(name.clone());
        }
        if matches!(spec.kind, triage_core::QuestionKind::Noul) {
            return Some(name.clone());
        }
    }
    first_any
}

/// Combine aligned answers across providers and measure per-question
/// divergence. Combination is plain probability averaging — deliberately
/// unweighted, because weighting requires calibration data operators fit
/// separately. Divergence semantics:
///
/// - noul: maximum pairwise probability difference;
/// - choice: maximum per-option spread across members;
/// - score: maximum pairwise normalized-score difference;
/// - type mismatch or partial refusal across members: divergence 1.0 and the
///   first member's answer is used — combining unlike types is meaningless.
fn combine_answers(
    request: &DecisionRequest,
    responses: &[&DecisionResponse],
) -> (BTreeMap<String, Answer>, BTreeMap<String, f64>) {
    let mut combined = BTreeMap::new();
    let mut divergences = BTreeMap::new();

    for name in request.questions.keys() {
        let collected: Vec<&Answer> = responses
            .iter()
            .filter_map(|response| response.answers.get(name))
            .collect();
        if collected.is_empty() {
            continue;
        }
        let first = collected[0];
        let type_mismatch = collected
            .iter()
            .any(|answer| answer_type_tag(answer) != answer_type_tag(first));
        let any_refusal = collected
            .iter()
            .any(|answer| matches!(answer, Answer::Refusal { .. }));
        let all_refusal = collected
            .iter()
            .all(|answer| matches!(answer, Answer::Refusal { .. }));

        if all_refusal {
            combined.insert(name.clone(), first.clone());
            divergences.insert(name.clone(), 0.0);
            continue;
        }
        if type_mismatch {
            combined.insert(name.clone(), first.clone());
            divergences.insert(name.clone(), 1.0);
            continue;
        }
        if any_refusal {
            // Combine only substantive answers, but count the refusal as
            // maximum divergence: one member declined where others answered.
            let substantive: Vec<&Answer> = collected
                .iter()
                .copied()
                .filter(|answer| !matches!(answer, Answer::Refusal { .. }))
                .collect();
            let (answer, _) = combine_aligned(&substantive);
            combined.insert(name.clone(), answer);
            divergences.insert(name.clone(), 1.0);
            continue;
        }
        let (answer, divergence) = combine_aligned(&collected);
        combined.insert(name.clone(), answer);
        divergences.insert(name.clone(), divergence);
    }

    (combined, divergences)
}

fn answer_type_tag(answer: &Answer) -> &'static str {
    match answer {
        Answer::Noul { .. } => "noul",
        Answer::Choice { .. } => "choice",
        Answer::Score { .. } => "score",
        Answer::Refusal { .. } => "refusal",
    }
}

fn combine_aligned(answers: &[&Answer]) -> (Answer, f64) {
    let count = answers.len() as f64;
    match answers[0] {
        Answer::Noul { .. } => {
            let mut sum = 0.0;
            let mut min = 1.0_f64;
            let mut max = 0.0_f64;
            let mut confidence_sum = 0.0;
            let mut confidence_count = 0u32;
            for answer in answers {
                if let Answer::Noul {
                    probability,
                    confidence,
                } = answer
                {
                    sum += probability;
                    min = min.min(*probability);
                    max = max.max(*probability);
                    if let Some(confidence) = confidence {
                        confidence_sum += confidence;
                        confidence_count += 1;
                    }
                }
            }
            let confidence =
                (confidence_count > 0).then_some(confidence_sum / f64::from(confidence_count));
            (
                Answer::Noul {
                    probability: sum / count,
                    confidence,
                },
                if answers.len() > 1 { max - min } else { 0.0 },
            )
        }
        Answer::Choice { .. } => {
            let mut totals: BTreeMap<String, f64> = BTreeMap::new();
            let mut mins: BTreeMap<String, f64> = BTreeMap::new();
            let mut maxes: BTreeMap<String, f64> = BTreeMap::new();
            let mut confidence_sum = 0.0;
            let mut confidence_count = 0u32;
            for answer in answers {
                if let Answer::Choice {
                    probabilities,
                    confidence,
                    ..
                } = answer
                {
                    for (option, probability) in probabilities {
                        *totals.entry(option.clone()).or_insert(0.0) += probability;
                        let entry_min = mins.entry(option.clone()).or_insert(1.0);
                        *entry_min = entry_min.min(*probability);
                        let entry_max = maxes.entry(option.clone()).or_insert(0.0);
                        *entry_max = entry_max.max(*probability);
                    }
                    if let Some(confidence) = confidence {
                        confidence_sum += confidence;
                        confidence_count += 1;
                    }
                }
            }
            // Options missing from one member count as zero there.
            let mut means: BTreeMap<String, f64> = BTreeMap::new();
            let mut divergence = 0.0_f64;
            for (option, total) in &totals {
                means.insert(option.clone(), total / count);
                let spread = maxes.get(option).copied().unwrap_or(0.0)
                    - mins.get(option).copied().unwrap_or(0.0);
                divergence = divergence.max(spread);
            }
            let mut winner = String::new();
            let mut best = -1.0_f64;
            for (option, mean) in &means {
                if *mean > best {
                    best = *mean;
                    winner = option.clone();
                }
            }
            let confidence =
                (confidence_count > 0).then_some(confidence_sum / f64::from(confidence_count));
            (
                Answer::Choice {
                    choice: winner,
                    probabilities: means,
                    confidence,
                },
                if answers.len() > 1 { divergence } else { 0.0 },
            )
        }
        Answer::Score { .. } => {
            let mut key_totals: BTreeMap<String, f64> = BTreeMap::new();
            let mut scores = Vec::new();
            let mut max_levels = 0usize;
            let mut confidence_sum = 0.0;
            let mut confidence_count = 0u32;
            let mut first_label = None;
            for answer in answers {
                if let Answer::Score {
                    score,
                    probabilities,
                    label,
                    confidence,
                } = answer
                {
                    scores.push(*score);
                    max_levels = max_levels.max(probabilities.len());
                    for (key, probability) in probabilities {
                        *key_totals.entry(key.clone()).or_insert(0.0) += probability;
                    }
                    if first_label.is_none() {
                        first_label = label.clone();
                    }
                    if let Some(confidence) = confidence {
                        confidence_sum += confidence;
                        confidence_count += 1;
                    }
                }
            }
            let mut probabilities = BTreeMap::new();
            for (key, total) in &key_totals {
                probabilities.insert(key.clone(), total / count);
            }
            let mean_score = scores.iter().sum::<f64>() / count;
            let divergence = if scores.len() > 1 {
                let min = scores.iter().copied().fold(f64::INFINITY, f64::min);
                let max = scores.iter().copied().fold(f64::NEG_INFINITY, f64::max);
                let denominator = (max_levels.saturating_sub(1)).max(1) as f64;
                ((max - min) / denominator).clamp(0.0, 1.0)
            } else {
                0.0
            };
            let confidence =
                (confidence_count > 0).then_some(confidence_sum / f64::from(confidence_count));
            (
                Answer::Score {
                    score: mean_score,
                    label: first_label,
                    probabilities,
                    confidence,
                },
                divergence,
            )
        }
        Answer::Refusal { .. } => (
            Answer::Refusal {
                reason: Some("combined refusal".to_string()),
            },
            0.0,
        ),
    }
}
