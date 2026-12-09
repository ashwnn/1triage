//! Deterministic provider routing patterns.

use crate::{DecisionProvider, ProviderCapabilities, Result};
use async_trait::async_trait;
use triage_core::{Answer, DecisionRequest, DecisionResponse};

/// Routing strategy.
#[derive(Debug, Clone)]
pub enum RoutingStrategy {
    /// Use the first provider.
    Single,
    /// Try providers in order until one succeeds.
    Fallback,
    /// Use cheap first, strong second when confidence/probability is uncertain.
    Cascade {
        /// Lower uncertainty band bound for the primary answer.
        lower: f64,
        /// Upper uncertainty band bound for the primary answer.
        upper: f64,
        /// Question inspected for uncertainty.
        question: String,
    },
    /// Query all providers and mark disagreement in metadata by returning highest uncertainty response.
    Ensemble,
}

/// Router implementing single/fallback/cascade/ensemble behavior.
pub struct RoutedProvider {
    providers: Vec<Box<dyn DecisionProvider>>,
    strategy: RoutingStrategy,
}

impl std::fmt::Debug for RoutedProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RoutedProvider")
            .field("strategy", &self.strategy)
            .finish()
    }
}

impl RoutedProvider {
    /// Construct from boxed providers.
    pub fn new(providers: Vec<Box<dyn DecisionProvider>>, strategy: RoutingStrategy) -> Self {
        Self {
            providers,
            strategy,
        }
    }
}

#[async_trait]
impl DecisionProvider for RoutedProvider {
    fn name(&self) -> &str {
        "routed"
    }

    fn capabilities(&self) -> ProviderCapabilities {
        self.providers
            .first()
            .map(|provider| provider.capabilities())
            .unwrap_or_else(|| ProviderCapabilities::decisions(false))
    }

    async fn decide(&self, request: &DecisionRequest) -> Result<DecisionResponse> {
        if self.providers.is_empty() {
            return Err(crate::ProviderError::Unconfigured(
                "no providers configured".into(),
            ));
        }
        match &self.strategy {
            RoutingStrategy::Single => self.providers[0].decide(request).await,
            RoutingStrategy::Fallback => {
                let mut errors = Vec::new();
                for provider in &self.providers {
                    match provider.decide(request).await {
                        Ok(response) => return Ok(response),
                        Err(err) => errors.push(err.to_string()),
                    }
                }
                Err(crate::ProviderError::Unsupported(format!(
                    "all providers failed: {}",
                    errors.join("; ")
                )))
            }
            RoutingStrategy::Cascade {
                lower,
                upper,
                question,
            } => {
                let first = self.providers[0].decide(request).await?;
                let uncertain = first
                    .answers
                    .get(question)
                    .and_then(answer_probability)
                    .is_some_and(|p| p >= *lower && p <= *upper);
                if uncertain && self.providers.len() > 1 {
                    self.providers[1].decide(request).await
                } else {
                    Ok(first)
                }
            }
            RoutingStrategy::Ensemble => {
                let mut responses = Vec::new();
                for provider in &self.providers {
                    responses.push(provider.decide(request).await?);
                }
                // Deterministic v1 behavior: prefer the response with the lowest confidence,
                // because disagreement/uncertainty should escalate rather than be hidden.
                responses
                    .into_iter()
                    .min_by(|a, b| {
                        confidence_sum(a)
                            .partial_cmp(&confidence_sum(b))
                            .unwrap_or(std::cmp::Ordering::Equal)
                    })
                    .ok_or_else(|| {
                        crate::ProviderError::Unconfigured("no providers configured".into())
                    })
            }
        }
    }
}

fn answer_probability(answer: &Answer) -> Option<f64> {
    match answer {
        Answer::Noul { probability, .. } => Some(*probability),
        Answer::Choice { confidence, .. } => *confidence,
        Answer::Score { confidence, .. } => *confidence,
        Answer::Refusal { .. } => Some(1.0),
    }
}

fn confidence_sum(response: &DecisionResponse) -> f64 {
    response
        .answers
        .values()
        .filter_map(answer_probability)
        .sum()
}
