//! Logprob fallback adapter: conservative unsupported behavior and
//! multi-question distribution parsing.

mod common;

use common::{fixture_request, spawn_server, TestResponse};
use serde_json::json;
use triage_core::{Answer, DecisionRequest, QuestionKind, QuestionSpec};
use triage_providers::{DecisionProvider, LogprobConfig, LogprobProvider, ProviderError};

fn logprob_at(url: &str) -> LogprobProvider {
    let config = LogprobConfig::new(url, "gpt-test");
    LogprobProvider::new(config).unwrap()
}

#[tokio::test]
async fn missing_logprobs_in_response_is_unsupported_error() {
    // Endpoint ignores the logprobs parameter entirely.
    let server = spawn_server(|_req| {
        TestResponse::json(json!({
            "choices": [{
                "index": 0,
                "message": {"role": "assistant", "content": "yes"},
                "logprobs": null
            }],
            "usage": {}
        }))
    })
    .await;
    let provider = logprob_at(&server.url);
    let error = provider.decide(&fixture_request()).await.unwrap_err();
    match error {
        ProviderError::Unsupported(message) => {
            assert!(
                message.contains("logprobs"),
                "error explains logprobs are required: {message}"
            );
        }
        other => panic!("expected unsupported error, got {other:?}"),
    }
}

#[tokio::test]
async fn no_answer_token_in_top_logprobs_is_unsupported_error() {
    let server = spawn_server(|_req| {
        TestResponse::json(json!({
            "choices": [{
                "index": 0,
                "message": {"role": "assistant", "content": "I"},
                "logprobs": {
                    "content": [{
                        "token": "I",
                        "logprob": -0.01,
                        "top_logprobs": [
                            {"token": "I", "logprob": -0.01},
                            {"token": "The", "logprob": -2.0},
                            {"token": "Sorry", "logprob": -3.0}
                        ]
                    }]
                }
            }],
            "usage": {}
        }))
    })
    .await;
    let provider = logprob_at(&server.url);
    let error = provider.decide(&fixture_request()).await.unwrap_err();
    match error {
        ProviderError::Unsupported(message) => {
            assert!(
                message.contains("fabricat"),
                "error states we refuse to fabricate probabilities: {message}"
            );
        }
        other => panic!("expected unsupported error, got {other:?}"),
    }
}

#[tokio::test]
async fn logprob_is_never_calibrated_even_when_successful() {
    let server = spawn_server(|_req| {
        TestResponse::json(json!({
            "choices": [{
                "index": 0,
                "logprobs": {
                    "content": [{
                        "token": "yes",
                        "logprob": -0.05,
                        "top_logprobs": [{"token": "yes", "logprob": -0.05}, {"token": "no", "logprob": -3.0}]
                    }]
                }
            }],
            "usage": {}
        }))
    })
    .await;
    let provider = logprob_at(&server.url);
    assert!(!provider.capabilities().calibrated);
    // Even a numerically perfect distribution carries no confidence field —
    // the adapter never pretends calibration.
    let mut questions = std::collections::BTreeMap::new();
    questions.insert(
        "is_malicious".to_string(),
        QuestionSpec {
            prompt: "Is this malicious?".to_string(),
            kind: QuestionKind::Noul,
        },
    );
    let request = DecisionRequest {
        state: json!({"x": 1}),
        questions,
    };
    let response = provider.decide(&request).await.unwrap();
    match &response.answers["is_malicious"] {
        Answer::Noul {
            probability,
            confidence,
        } => {
            assert!(*probability > 0.9);
            assert_eq!(*confidence, None);
        }
        other => panic!("expected noul, got {other:?}"),
    }
}

#[tokio::test]
async fn choice_distribution_is_built_from_option_tokens() {
    let server = spawn_server(|_req| {
        TestResponse::json(json!({
            "choices": [{
                "index": 0,
                "logprobs": {
                    "content": [{
                        "token": "malicious",
                        "logprob": -0.2,
                        "top_logprobs": [
                            {"token": "malicious", "logprob": -0.2},
                            {"token": "suspicious", "logprob": -1.6},
                            {"token": "cannot_tell", "logprob": -9.0}
                        ]
                    }]
                }
            }],
            "usage": {"prompt_tokens": 50, "completion_tokens": 1}
        }))
    })
    .await;
    let provider = logprob_at(&server.url);
    let mut questions = std::collections::BTreeMap::new();
    questions.insert(
        "verdict".to_string(),
        QuestionSpec {
            prompt: "Verdict?".to_string(),
            kind: QuestionKind::Choice {
                options: vec![
                    "malicious".to_string(),
                    "suspicious".to_string(),
                    "cannot_tell".to_string(),
                ],
            },
        },
    );
    let request = DecisionRequest {
        state: json!({"x": 1}),
        questions,
    };
    let response = provider.decide(&request).await.unwrap();
    match &response.answers["verdict"] {
        Answer::Choice {
            choice,
            probabilities,
            ..
        } => {
            assert_eq!(choice, "malicious");
            let yes = (-0.2_f64).exp();
            let suspicious = (-1.6_f64).exp();
            let abstain = (-9.0_f64).exp();
            let total = yes + suspicious + abstain;
            assert!((probabilities["malicious"] - yes / total).abs() < 1e-9);
            assert!((probabilities["suspicious"] - suspicious / total).abs() < 1e-9);
        }
        other => panic!("expected choice, got {other:?}"),
    }
}

#[tokio::test]
async fn score_question_uses_digit_tokens() {
    let server = spawn_server(|_req| {
        TestResponse::json(json!({
            "choices": [{
                "index": 0,
                "logprobs": {
                    "content": [{
                        "token": "3",
                        "logprob": -0.1,
                        "top_logprobs": [
                            {"token": "3", "logprob": -0.1},
                            {"token": "2", "logprob": -2.0},
                            {"token": "4", "logprob": -2.0}
                        ]
                    }]
                }
            }],
            "usage": {}
        }))
    })
    .await;
    let provider = logprob_at(&server.url);
    let mut questions = std::collections::BTreeMap::new();
    questions.insert(
        "severity".to_string(),
        QuestionSpec {
            prompt: "How severe?".to_string(),
            kind: QuestionKind::Score {
                scale: vec![
                    "Informational".to_string(),
                    "Low".to_string(),
                    "Medium".to_string(),
                    "High".to_string(),
                    "Critical".to_string(),
                ],
            },
        },
    );
    let request = DecisionRequest {
        state: json!({"x": 1}),
        questions,
    };
    let response = provider.decide(&request).await.unwrap();
    match &response.answers["severity"] {
        Answer::Score {
            score,
            label,
            probabilities,
            ..
        } => {
            // Distribution over digits 2,3,4 only; score weighted toward 3.
            let p3 = (-0.1_f64).exp();
            let p2 = (-2.0_f64).exp();
            let p4 = (-2.0_f64).exp();
            let total = p3 + p2 + p4;
            let expected = (3.0 * p3 + 2.0 * p2 + 4.0 * p4) / total;
            assert!((score - expected).abs() < 1e-9);
            assert_eq!(label.as_deref(), Some("High"));
            // Levels without tokens carry zero probability.
            assert_eq!(probabilities["0"], 0.0);
            assert!((probabilities["3"] - p3 / total).abs() < 1e-9);
        }
        other => panic!("expected score, got {other:?}"),
    }
}

#[tokio::test]
async fn one_request_per_question_in_order() {
    use std::sync::{Arc, Mutex};
    let calls = Arc::new(Mutex::new(Vec::new()));
    let calls_clone = calls.clone();
    let server = spawn_server(move |_req| {
        calls_clone.lock().unwrap().push(1);
        TestResponse::json(json!({
            "choices": [{
                "index": 0,
                "logprobs": {"content": [{"token": "yes", "logprob": -0.1,
                    "top_logprobs": [{"token": "yes", "logprob": -0.1}, {"token": "no", "logprob": -2.0}]}]}
            }],
            "usage": {"prompt_tokens": 10, "completion_tokens": 1}
        }))
    })
    .await;
    let provider = logprob_at(&server.url);
    let mut questions = std::collections::BTreeMap::new();
    for name in ["q_one", "q_two", "q_three"] {
        questions.insert(
            name.to_string(),
            QuestionSpec {
                prompt: format!("Predicate {name}?"),
                kind: QuestionKind::Noul,
            },
        );
    }
    let request = DecisionRequest {
        state: json!({"x": 1}),
        questions,
    };
    provider.decide(&request).await.unwrap();
    assert_eq!(
        server.captured().len(),
        3,
        "one chat completion per question"
    );
    // Deterministic question order: BTreeMap key order.
    let paths: Vec<String> = server
        .captured()
        .iter()
        .map(|req| {
            req.json.as_ref().unwrap()["messages"][1]["content"]
                .as_str()
                .unwrap()
                .lines()
                .find(|line| line.starts_with("Question:"))
                .unwrap_or("")
                .to_string()
        })
        .collect();
    assert!(
        paths[0].contains("q_one"),
        "first question first: {paths:?}"
    );
    assert!(paths[1].contains("q_three"), "sorted order: {paths:?}");
    assert!(paths[2].contains("q_two"), "sorted order: {paths:?}");
}
