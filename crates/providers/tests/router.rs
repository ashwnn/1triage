//! Routing tests: single, fallback chain, cascade, and ensemble strategies.

mod common;

use common::fixture_request;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use triage_core::{Answer, DecisionRequest, DecisionResponse, ModelInfo, Usage};
use triage_providers::{DecisionProvider, ProviderCapabilities, ProviderError, Router};

/// Configurable static test double.
struct StaticProvider {
    provider: String,
    model: String,
    answers: BTreeMap<String, Answer>,
    calls: Arc<AtomicUsize>,
    usage: Usage,
}

impl StaticProvider {
    fn new(provider: &str, model: &str, noul_probability: f64) -> Self {
        let mut answers = BTreeMap::new();
        answers.insert(
            "is_malicious".to_string(),
            Answer::Noul {
                probability: noul_probability,
                confidence: Some(0.8),
            },
        );
        answers.insert(
            "verdict".to_string(),
            Answer::Choice {
                choice: "malicious".to_string(),
                probabilities: [
                    ("malicious".to_string(), noul_probability),
                    ("suspicious".to_string(), (1.0 - noul_probability) * 0.5),
                    (
                        "benign_authorized".to_string(),
                        (1.0 - noul_probability) * 0.3,
                    ),
                    ("false_positive".to_string(), (1.0 - noul_probability) * 0.2),
                    ("cannot_tell".to_string(), 0.0),
                ]
                .into_iter()
                .collect(),
                confidence: Some(0.7),
            },
        );
        answers.insert(
            "severity".to_string(),
            Answer::Score {
                score: 3.0,
                label: Some("High".to_string()),
                probabilities: [
                    ("0".to_string(), 0.0),
                    ("1".to_string(), 0.0),
                    ("2".to_string(), 0.2),
                    ("3".to_string(), 0.6),
                    ("4".to_string(), 0.2),
                ]
                .into_iter()
                .collect(),
                confidence: Some(0.9),
            },
        );
        Self {
            provider: provider.to_string(),
            model: model.to_string(),
            answers,
            calls: Arc::new(AtomicUsize::new(0)),
            usage: Usage {
                input_tokens: 100,
                output_tokens: 10,
                cost: Some(0.001),
                ..Usage::default()
            },
        }
    }
}

#[async_trait::async_trait]
impl DecisionProvider for StaticProvider {
    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities::full_text(&self.provider, &self.model, true)
    }

    async fn decide(&self, _request: &DecisionRequest) -> Result<DecisionResponse, ProviderError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(DecisionResponse {
            answers: self.answers.clone(),
            model: ModelInfo {
                provider: self.provider.clone(),
                model: self.model.clone(),
                version: Some("v1".to_string()),
            },
            usage: self.usage.clone(),
        })
    }
}

/// Always-failing test double.
struct FailProvider {
    provider: String,
    model: String,
    error: ProviderError,
    calls: Arc<AtomicUsize>,
}

impl FailProvider {
    fn new(provider: &str, error: ProviderError) -> Self {
        Self {
            provider: provider.to_string(),
            model: "m".to_string(),
            error,
            calls: Arc::new(AtomicUsize::new(0)),
        }
    }
}

#[async_trait::async_trait]
impl DecisionProvider for FailProvider {
    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities::full_text(&self.provider, &self.model, true)
    }

    async fn decide(&self, _request: &DecisionRequest) -> Result<DecisionResponse, ProviderError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Err(self.error.clone())
    }
}

fn arc<P: DecisionProvider + 'static>(provider: P) -> Arc<dyn DecisionProvider> {
    Arc::new(provider)
}

#[tokio::test]
async fn cascade_and_ensemble_account_for_each_successful_provider() {
    let first = StaticProvider::new("first", "a", 0.5);
    let mut second = StaticProvider::new("second", "b", 0.8);
    second.usage.cost = None;
    let cascade = Router::Cascade {
        first: arc(first),
        second: arc(second),
        band: (0.4, 0.6),
        band_question: Some("is_malicious".into()),
    };
    let usage = cascade
        .decide(&fixture_request())
        .await
        .unwrap()
        .response
        .usage;
    assert_eq!((usage.input_tokens, usage.output_tokens), (200, 20));
    assert_eq!(usage.cost, Some(0.001));
    assert!(!usage.cost_complete);
    assert_eq!(usage.unpriced_tokens, 110);

    let first = StaticProvider::new("first", "a", 0.5);
    let mut second = StaticProvider::new("second", "b", 0.8);
    second.usage.cost = None;
    let ensemble = Router::Ensemble {
        members: vec![arc(first), arc(second)],
        tolerance: 0.1,
    };
    let usage = ensemble
        .decide(&fixture_request())
        .await
        .unwrap()
        .response
        .usage;
    assert_eq!((usage.input_tokens, usage.output_tokens), (200, 20));
    assert_eq!(usage.cost, Some(0.001));
    assert!(!usage.cost_complete);
    assert_eq!(usage.unpriced_tokens, 110);
}

#[tokio::test]
async fn single_router_records_selection() {
    let provider = StaticProvider::new("mock", "solo", 0.9);
    let router = Router::Single(arc(provider));
    let routed = router.decide(&fixture_request()).await.unwrap();
    assert_eq!(routed.routing.strategy, "single");
    assert_eq!(routed.routing.selected.provider, "mock");
    assert_eq!(routed.routing.selected.model, "solo");
    assert!(routed.routing.failures.is_empty());
    assert!(!routed.routing.cascade_escalated);
    assert!(routed.routing.ensemble.is_none());
}

#[tokio::test]
async fn fallback_uses_first_success_and_records_failures() {
    let failing = FailProvider::new(
        "openrouter",
        ProviderError::Timeout {
            endpoint: "x".to_string(),
            timeout_ms: 1,
        },
    );
    let failing_calls = failing.calls.clone();
    let healthy = StaticProvider::new("local", "fallback-model", 0.9);
    let router = Router::Fallback(vec![arc(failing), arc(healthy)]);

    let routed = router.decide(&fixture_request()).await.unwrap();
    assert_eq!(routed.routing.strategy, "fallback");
    assert_eq!(routed.routing.selected.provider, "local");
    assert_eq!(routed.routing.failures.len(), 1);
    assert_eq!(routed.routing.failures[0].identity.provider, "openrouter");
    assert_eq!(routed.routing.failures[0].category, "timeout");
    assert!(!routed.response.usage.cost_complete);
    assert_eq!(routed.response.usage.unknown_cost_calls, 1);
    assert_eq!(
        failing_calls.load(Ordering::SeqCst),
        1,
        "failed exactly once"
    );
}

#[tokio::test]
async fn fallback_first_success_short_circuits_chain() {
    let healthy = StaticProvider::new("openrouter", "primary", 0.9);
    let backup = StaticProvider::new("local", "backup", 0.9);
    let backup_calls = backup.calls.clone();
    let router = Router::Fallback(vec![arc(healthy), arc(backup)]);
    let routed = router.decide(&fixture_request()).await.unwrap();
    assert_eq!(routed.routing.selected.provider, "openrouter");
    assert_eq!(
        backup_calls.load(Ordering::SeqCst),
        0,
        "backup is never called when primary succeeds"
    );
}

#[tokio::test]
async fn fallback_all_failed_reports_whole_chain() {
    let first = FailProvider::new(
        "openrouter",
        ProviderError::Timeout {
            endpoint: "x".to_string(),
            timeout_ms: 1,
        },
    );
    let second = FailProvider::new(
        "foundry",
        ProviderError::Timeout {
            endpoint: "y".to_string(),
            timeout_ms: 1,
        },
    );
    let router = Router::Fallback(vec![arc(first), arc(second)]);
    let error = router.decide(&fixture_request()).await.unwrap_err();
    let text = error.to_string();
    assert!(text.contains("openrouter"), "names first failure: {text}");
    assert!(text.contains("foundry"), "names second failure: {text}");
    assert!(
        text.contains("fallback chain"),
        "identifies the chain: {text}"
    );
}

#[tokio::test]
async fn cascade_inside_band_escalates_to_strong() {
    // Cheap provider returns noul 0.5, inside the [0.45, 0.65] band.
    let cheap = StaticProvider::new("cheap", "clef-flash", 0.5);
    let strong = StaticProvider::new("strong", "jev-1.14", 0.95);
    let strong_calls = strong.calls.clone();
    let router = Router::Cascade {
        first: arc(cheap),
        second: arc(strong),
        band: (0.45, 0.65),
        band_question: Some("is_malicious".to_string()),
    };
    let routed = router.decide(&fixture_request()).await.unwrap();
    assert!(routed.routing.cascade_escalated);
    assert_eq!(routed.routing.selected.provider, "strong");
    assert_eq!(strong_calls.load(Ordering::SeqCst), 1);
    match &routed.response.answers["is_malicious"] {
        Answer::Noul { probability, .. } => {
            assert!(
                (probability - 0.95).abs() < 1e-9,
                "response is the strong one"
            )
        }
        other => panic!("expected noul, got {other:?}"),
    }
}

#[tokio::test]
async fn cascade_outside_band_stays_cheap() {
    // Cheap provider decisive at 0.9 — outside the band.
    let cheap = StaticProvider::new("cheap", "clef-flash", 0.9);
    let strong = StaticProvider::new("strong", "jev-1.14", 0.95);
    let strong_calls = strong.calls.clone();
    let router = Router::Cascade {
        first: arc(cheap),
        second: arc(strong),
        band: (0.45, 0.65),
        band_question: Some("is_malicious".to_string()),
    };
    let routed = router.decide(&fixture_request()).await.unwrap();
    assert!(!routed.routing.cascade_escalated);
    assert_eq!(routed.routing.selected.provider, "cheap");
    assert_eq!(
        strong_calls.load(Ordering::SeqCst),
        0,
        "strong provider is never consulted outside the band"
    );
}

#[tokio::test]
async fn cascade_uses_first_noul_by_default() {
    // No explicit band question: default is the first noul in sorted order.
    // `is_malicious` sorts first in the fixture and is a noul at 0.5.
    let cheap = StaticProvider::new("cheap", "clef-flash", 0.5);
    let strong = StaticProvider::new("strong", "jev-1.14", 0.95);
    let router = Router::Cascade {
        first: arc(cheap),
        second: arc(strong),
        band: (0.45, 0.65),
        band_question: None,
    };
    let routed = router.decide(&fixture_request()).await.unwrap();
    assert!(routed.routing.cascade_escalated, "0.5 is inside the band");
}

#[tokio::test]
async fn cascade_cheap_failure_uses_strong_directly() {
    let cheap = FailProvider::new(
        "cheap",
        ProviderError::Transport {
            endpoint: "x".to_string(),
            message: "connection refused".to_string(),
        },
    );
    let strong = StaticProvider::new("strong", "jev-1.14", 0.95);
    let router = Router::Cascade {
        first: arc(cheap),
        second: arc(strong),
        band: (0.45, 0.65),
        band_question: None,
    };
    let routed = router.decide(&fixture_request()).await.unwrap();
    assert!(routed.routing.cascade_escalated);
    assert_eq!(routed.routing.selected.provider, "strong");
    assert_eq!(routed.routing.failures.len(), 1);
    assert_eq!(routed.routing.failures[0].category, "transport");
}

#[tokio::test]
async fn ensemble_agreement_produces_no_disagreement() {
    let a = StaticProvider::new("alpha", "m1", 0.9);
    let b = StaticProvider::new("beta", "m2", 0.88);
    let router = Router::Ensemble {
        members: vec![arc(a), arc(b)],
        tolerance: 0.3,
    };
    let routed = router.decide(&fixture_request()).await.unwrap();
    let ensemble = routed.routing.ensemble.expect("ensemble metadata");
    assert!(!ensemble.disagreement, "close answers agree");
    assert!(ensemble.max_divergence < 0.3);
    assert_eq!(ensemble.members.len(), 2);
    assert!(!ensemble.degraded);
    // Combined noul is the mean.
    match &routed.response.answers["is_malicious"] {
        Answer::Noul { probability, .. } => {
            assert!((probability - 0.89).abs() < 1e-9, "mean of 0.9 and 0.88")
        }
        other => panic!("expected noul, got {other:?}"),
    }
    // Usage is summed.
    assert_eq!(routed.response.usage.input_tokens, 200);
}

#[tokio::test]
async fn ensemble_disagreement_is_flagged_in_metadata() {
    let a = StaticProvider::new("alpha", "m1", 0.95);
    let b = StaticProvider::new("beta", "m2", 0.1);
    let router = Router::Ensemble {
        members: vec![arc(a), arc(b)],
        tolerance: 0.3,
    };
    let routed = router.decide(&fixture_request()).await.unwrap();
    let ensemble = routed.routing.ensemble.expect("ensemble metadata");
    assert!(ensemble.disagreement, "0.95 vs 0.1 must disagree");
    assert!(
        (ensemble.max_divergence - 0.85).abs() < 1e-9,
        "divergence is the pairwise spread: {}",
        ensemble.max_divergence
    );
    assert!(
        ensemble
            .per_question_divergence
            .contains_key("is_malicious"),
        "per-question divergence recorded"
    );
}

#[tokio::test]
async fn ensemble_degraded_when_member_fails() {
    let a = StaticProvider::new("alpha", "m1", 0.9);
    let b = FailProvider::new(
        "beta",
        ProviderError::Transport {
            endpoint: "x".to_string(),
            message: "refused".to_string(),
        },
    );
    let router = Router::Ensemble {
        members: vec![arc(a), arc(b)],
        tolerance: 0.3,
    };
    let routed = router.decide(&fixture_request()).await.unwrap();
    let ensemble = routed.routing.ensemble.expect("ensemble metadata");
    assert!(ensemble.degraded, "missing member means degraded");
    assert_eq!(ensemble.members.len(), 1);
    assert_eq!(ensemble.failures.len(), 1);
    assert!(!ensemble.disagreement, "single survivor cannot disagree");
}

#[tokio::test]
async fn ensemble_all_failed_is_error() {
    let a = FailProvider::new(
        "alpha",
        ProviderError::Timeout {
            endpoint: "x".to_string(),
            timeout_ms: 1,
        },
    );
    let b = FailProvider::new(
        "beta",
        ProviderError::Timeout {
            endpoint: "y".to_string(),
            timeout_ms: 1,
        },
    );
    let router = Router::Ensemble {
        members: vec![arc(a), arc(b)],
        tolerance: 0.3,
    };
    let error = router.decide(&fixture_request()).await.unwrap_err();
    assert!(error.to_string().contains("ensemble"), "got {error}");
}

#[tokio::test]
async fn ensemble_choice_combination_averages_probabilities() {
    let a = StaticProvider::new("alpha", "m1", 0.8);
    let b = StaticProvider::new("beta", "m2", 0.4);
    let router = Router::Ensemble {
        members: vec![arc(a), arc(b)],
        tolerance: 0.9,
    };
    let routed = router.decide(&fixture_request()).await.unwrap();
    match &routed.response.answers["verdict"] {
        Answer::Choice {
            choice,
            probabilities,
            ..
        } => {
            // mean of 0.8 and 0.4 for "malicious"
            assert!((probabilities["malicious"] - 0.6).abs() < 1e-9);
            assert_eq!(choice, "malicious", "argmax of averaged distribution");
        }
        other => panic!("expected choice, got {other:?}"),
    }
}

#[tokio::test]
async fn ensemble_requires_two_members() {
    let a = StaticProvider::new("alpha", "m1", 0.9);
    let router = Router::Ensemble {
        members: vec![arc(a)],
        tolerance: 0.3,
    };
    let error = router.decide(&fixture_request()).await.unwrap_err();
    assert!(matches!(error, ProviderError::Configuration(_)));
}
