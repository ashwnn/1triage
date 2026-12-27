//! Capability negotiation: pack validation, score→choice conversion, and the
//! down-converting provider wrapper.

mod common;

use common::{fixture_request, spawn_server, systemone_fixture_response, TestResponse};
use serde_json::json;
use triage_core::{Answer, Question, QuestionKind, QuestionPack, QuestionSpec};
use triage_providers::{
    choice_answer_to_score, score_to_choice_spec, validate_pack, DecisionProvider,
    DownconvertingProvider, OpenRouterConfig, OpenRouterProvider, ProviderCapabilities,
    ProviderError, QuestionType,
};

fn full_pack() -> QuestionPack {
    QuestionPack {
        id: "soc-triage".to_string(),
        version: "v1".to_string(),
        description: "test".to_string(),
        questions: vec![
            Question::new("is_malicious", "Is this malicious?", QuestionKind::Noul),
            Question::new(
                "verdict",
                "Verdict?",
                QuestionKind::Choice {
                    options: vec!["malicious".to_string(), "cannot_tell".to_string()],
                },
            ),
            Question::new(
                "severity",
                "How severe?",
                QuestionKind::Score {
                    scale: vec![
                        "Informational".to_string(),
                        "Low".to_string(),
                        "Medium".to_string(),
                        "High".to_string(),
                        "Critical".to_string(),
                    ],
                },
            ),
        ],
    }
}

#[test]
fn pack_passes_when_provider_supports_everything() {
    let capabilities = ProviderCapabilities::full_text("test", "model", true);
    assert!(validate_pack(&full_pack(), &capabilities, false).is_ok());
}

#[test]
fn unsupported_score_is_clear_startup_error_without_downconvert() {
    let mut capabilities = ProviderCapabilities::full_text("test", "model", true);
    capabilities.question_types.remove(&QuestionType::Score);
    let error = validate_pack(&full_pack(), &capabilities, false).unwrap_err();
    match error {
        ProviderError::Capability(message) => {
            assert!(
                message.contains("severity"),
                "names the question: {message}"
            );
            assert!(message.contains("score"), "names the type: {message}");
            assert!(
                message.contains("soc-triage/v1"),
                "names the pack: {message}"
            );
            assert!(
                message.contains("down-conversion"),
                "suggests the remedy: {message}"
            );
        }
        other => panic!("expected capability error, got {other:?}"),
    }
}

#[test]
fn unsupported_score_passes_when_downconvert_enabled() {
    let mut capabilities = ProviderCapabilities::full_text("test", "model", true);
    capabilities.question_types.remove(&QuestionType::Score);
    assert!(validate_pack(&full_pack(), &capabilities, true).is_ok());
}

#[test]
fn unsupported_noul_never_passes() {
    let mut capabilities = ProviderCapabilities::full_text("test", "model", true);
    capabilities.question_types.remove(&QuestionType::Noul);
    let error = validate_pack(&full_pack(), &capabilities, true).unwrap_err();
    assert!(matches!(error, ProviderError::Capability(_)));
}

#[test]
fn score_downconvert_requires_choice_support() {
    let mut capabilities = ProviderCapabilities::full_text("test", "model", true);
    capabilities.question_types.remove(&QuestionType::Score);
    capabilities.question_types.remove(&QuestionType::Choice);
    let error = validate_pack(&full_pack(), &capabilities, true).unwrap_err();
    match error {
        ProviderError::Capability(message) => {
            assert!(
                message.contains("neither score nor choice"),
                "got: {message}"
            );
        }
        other => panic!("expected capability error, got {other:?}"),
    }
}

#[test]
fn score_spec_converts_to_choice_with_scale_options() {
    let spec = QuestionSpec {
        prompt: "How severe?".to_string(),
        kind: QuestionKind::Score {
            scale: vec!["Low".to_string(), "High".to_string()],
        },
    };
    let converted = score_to_choice_spec(&spec).expect("score converts");
    match converted.kind {
        QuestionKind::Choice { options } => {
            assert_eq!(
                options,
                ["Low", "High"],
                "scale labels become options verbatim"
            )
        }
        other => panic!("expected choice, got {other:?}"),
    }
    assert_eq!(converted.prompt, "How severe?", "prompt passes through");
    // Non-score specs do not convert.
    let noul = QuestionSpec {
        prompt: "p".to_string(),
        kind: QuestionKind::Noul,
    };
    assert!(score_to_choice_spec(&noul).is_none());
}

#[test]
fn choice_answer_reconstructs_weighted_score() {
    let scale = vec![
        "Informational".to_string(),
        "Low".to_string(),
        "Medium".to_string(),
        "High".to_string(),
        "Critical".to_string(),
    ];
    let answer = Answer::Choice {
        choice: "High".to_string(),
        probabilities: [
            ("Medium".to_string(), 0.3),
            ("High".to_string(), 0.6),
            ("Critical".to_string(), 0.1),
        ]
        .into_iter()
        .collect(),
        confidence: Some(0.5),
    };
    let reconstructed = choice_answer_to_score(&scale, &answer).expect("reconstructs");
    match reconstructed {
        Answer::Score {
            score,
            label,
            probabilities,
            confidence,
        } => {
            // Weighted mean: (2*0.3 + 3*0.6 + 4*0.1) / 1.0 = 2.8
            assert!((score - 2.8).abs() < 1e-9, "got {score}");
            assert_eq!(label.as_deref(), Some("High"), "argmax mass is High");
            assert!(
                (probabilities["3"] - 0.6).abs() < 1e-9,
                "ordinal-keyed probabilities"
            );
            assert_eq!(probabilities["0"], 0.0, "missing labels get zero mass");
            assert_eq!(confidence, Some(0.5), "confidence passes through");
        }
        other => panic!("expected score, got {other:?}"),
    }
}

#[test]
fn choice_answer_without_distribution_falls_back_to_winner_ordinal() {
    let scale = vec!["Low".to_string(), "Medium".to_string(), "High".to_string()];
    let answer = Answer::Choice {
        choice: "High".to_string(),
        probabilities: Default::default(),
        confidence: None,
    };
    let reconstructed = choice_answer_to_score(&scale, &answer).expect("reconstructs");
    match reconstructed {
        Answer::Score {
            score,
            probabilities,
            ..
        } => {
            assert!((score - 2.0).abs() < 1e-9, "all mass on winner ordinal");
            assert_eq!(probabilities["2"], 1.0);
        }
        other => panic!("expected score, got {other:?}"),
    }
}

#[tokio::test]
async fn downconverting_provider_converts_wire_and_answer() {
    // Server speaks choice-only: assert the wire question arrives as choice
    // and answer accordingly.
    let server = spawn_server(|req| {
        let body = req.json.clone().unwrap();
        let severity = &body["questions"]["severity"];
        assert_eq!(
            severity["type"],
            json!("choice"),
            "score question must be converted to choice on the wire"
        );
        assert_eq!(
            severity["criteria"],
            json!({
                "Informational": "Informational",
                "Low": "Low",
                "Medium": "Medium",
                "High": "High",
                "Critical": "Critical"
            }),
            "scale labels become choice criteria"
        );
        let mut response = systemone_fixture_response();
        response["answers"]["severity"] = json!({
            "type": "choice",
            "choice": "High",
            "probabilities": {"High": 0.45, "Medium": 0.35, "Low": 0.2},
            "confidence": 0.8
        });
        TestResponse::json(response)
    })
    .await;

    // Build a provider whose capabilities exclude score, then wrap it.
    let mut config = OpenRouterConfig::new("typesafe/jev-1.13");
    config.base_url = server.url.clone();
    config.api_key = Some("key".into());
    let inner = ScorelessProvider(OpenRouterProvider::new(config).unwrap());
    let provider = DownconvertingProvider::new(inner);

    // Capabilities of the wrapper include score again (through conversion).
    assert!(provider.capabilities().supports(QuestionType::Score));

    let response = provider.decide(&fixture_request()).await.unwrap();
    match &response.answers["severity"] {
        Answer::Score {
            score,
            label,
            probabilities,
            confidence,
        } => {
            let expected = 3.0 * 0.45 + 2.0 * 0.35 + 1.0 * 0.2;
            assert!((score - expected).abs() < 1e-9, "got {score}");
            assert_eq!(
                label.as_deref(),
                Some("High"),
                "argmax High wins even though round(expected score) is Medium"
            );
            assert_eq!(probabilities["3"], 0.45);
            assert_eq!(*confidence, Some(0.45));
        }
        other => panic!("expected reconstructed score answer, got {other:?}"),
    }
}

/// Test double: an OpenRouter provider reporting choice/noul-only support.
struct ScorelessProvider<P>(P);

#[async_trait::async_trait]
impl<P: DecisionProvider> DecisionProvider for ScorelessProvider<P> {
    fn capabilities(&self) -> ProviderCapabilities {
        let mut capabilities = self.0.capabilities();
        capabilities.question_types.remove(&QuestionType::Score);
        capabilities
    }

    async fn decide(
        &self,
        request: &triage_core::DecisionRequest,
    ) -> Result<triage_core::DecisionResponse, ProviderError> {
        self.0.decide(request).await
    }
}

#[tokio::test]
async fn downconverting_provider_passes_refusals_through() {
    let server = spawn_server(|_req| {
        let mut response = systemone_fixture_response();
        response["answers"]["severity"] = json!({"type": "refusal", "reason": "cannot assess"});
        TestResponse::json(response)
    })
    .await;
    let mut config = OpenRouterConfig::new("typesafe/jev-1.13");
    config.base_url = server.url.clone();
    config.api_key = Some("key".into());
    let inner = ScorelessProvider(OpenRouterProvider::new(config).unwrap());
    let provider = DownconvertingProvider::new(inner);

    let response = provider.decide(&fixture_request()).await.unwrap();
    assert!(
        matches!(response.answers["severity"], Answer::Refusal { .. }),
        "refusals pass through unconverted: {:?}",
        response.answers["severity"]
    );
}

#[tokio::test]
async fn downconversion_not_applied_when_score_supported() {
    // When the inner provider supports score natively, the wire shape must
    // remain a score question.
    let server = spawn_server(|req| {
        let body = req.json.clone().unwrap();
        assert_eq!(
            body["questions"]["severity"]["type"],
            json!("score"),
            "native score support must not be rewritten"
        );
        TestResponse::json(systemone_fixture_response())
    })
    .await;
    let mut config = OpenRouterConfig::new("typesafe/jev-1.13");
    config.base_url = server.url.clone();
    config.api_key = Some("key".into());
    let inner = OpenRouterProvider::new(config).unwrap();
    let provider = DownconvertingProvider::new(inner);
    provider.decide(&fixture_request()).await.unwrap();
}

#[test]
fn validate_request_covers_adhoc_questions() {
    let capabilities = ProviderCapabilities::full_text("test", "model", true);
    assert!(triage_providers::validate_request(&fixture_request(), &capabilities, false).is_ok());
    let mut limited = capabilities.clone();
    limited.question_types.remove(&QuestionType::Choice);
    let error =
        triage_providers::validate_request(&fixture_request(), &limited, false).unwrap_err();
    assert!(matches!(error, ProviderError::Capability(_)));
}
