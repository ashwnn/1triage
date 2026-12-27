//! Exact outbound wire-shape verification against local TCP test servers.
//! No test in this file ever contacts a live API.

mod common;

use common::{fixture_request, spawn_server, systemone_fixture_response, TestResponse};
use serde_json::json;
use std::time::Duration;
use triage_providers::{
    AzureOpenAiAuth, AzureOpenAiConfig, AzureOpenAiProvider, CustomConfig, CustomMapping,
    CustomProvider, DecisionProvider, FoundryAuth, FoundryConfig, FoundryProvider, LocalConfig,
    LocalProvider, LocalWireFormat, LogprobConfig, LogprobProvider, OpenRouterConfig,
    OpenRouterProvider,
};

fn openrouter_at(url: &str) -> OpenRouterProvider {
    let mut config = OpenRouterConfig::new("typesafe/jev-1.13");
    config.base_url = url.to_string();
    config.api_key = Some("or-test-key".into());
    OpenRouterProvider::new(config).unwrap()
}

#[tokio::test]
async fn openrouter_posts_exact_systemone_wire_shape() {
    let server = spawn_server(|_req| TestResponse::json(systemone_fixture_response())).await;
    let provider = openrouter_at(&server.url);

    let response = provider.decide(&fixture_request()).await.unwrap();

    let captured = server.last();
    assert_eq!(captured.method, "POST");
    assert_eq!(captured.path, "/api/alpha/decisions");
    assert_eq!(
        captured.header("authorization"),
        Some("Bearer or-test-key"),
        "bearer token auth header required"
    );
    assert_eq!(
        captured.header("content-type"),
        Some("application/json"),
        "json content type required"
    );

    let body = captured.json.expect("json body");
    // Exact question wire shape: instructions + criteria, no extra keys.
    assert_eq!(
        body["questions"]["is_malicious"],
        json!({"type": "noul", "instructions": "Is this alert malicious?"}),
        "noul question must carry instructions and no criteria"
    );
    assert_eq!(
        body["questions"]["verdict"],
        json!({
            "type": "choice",
            "instructions": "What is the triage verdict?",
            "criteria": {
                "malicious": "malicious",
                "suspicious": "suspicious",
                "benign_authorized": "benign_authorized",
                "false_positive": "false_positive",
                "cannot_tell": "cannot_tell"
            }
        }),
        "choice criteria must be an object mapping option keys to labels"
    );
    assert_eq!(
        body["questions"]["severity"],
        json!({
            "type": "score",
            "instructions": "How severe is this alert?",
            "criteria": ["Informational", "Low", "Medium", "High", "Critical"]
        }),
        "score criteria must be an array of ordered scale labels"
    );
    assert_eq!(body["model"], json!("typesafe/jev-1.13"));
    assert_eq!(body["state"], fixture_request().state);
    // No unexpected top-level keys.
    let keys: Vec<&str> = body
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(keys, ["model", "questions", "state"]);

    // Response parsing: noul field `noul`, choice probabilities/confidence,
    // score legend label resolution.
    let noul = response.answers["is_malicious"].clone();
    match noul {
        triage_core::Answer::Noul { probability, .. } => {
            assert!((probability - 0.91).abs() < 1e-9)
        }
        other => panic!("expected noul answer, got {other:?}"),
    }
    match &response.answers["verdict"] {
        triage_core::Answer::Choice {
            choice,
            probabilities,
            confidence,
        } => {
            assert_eq!(choice, "malicious");
            assert_eq!(probabilities["malicious"], 0.84);
            assert_eq!(
                *confidence,
                Some(0.84),
                "confidence is the selected option probability, not SystemOne spread"
            );
        }
        other => panic!("expected choice answer, got {other:?}"),
    }
    match &response.answers["severity"] {
        triage_core::Answer::Score {
            score,
            label,
            probabilities,
            confidence,
        } => {
            assert!((score - 3.4).abs() < 1e-9);
            assert_eq!(label.as_deref(), Some("High"), "legend ordinal 3 is High");
            assert_eq!(probabilities["4"], 0.3);
            assert_eq!(
                *confidence,
                Some(0.5),
                "score confidence is the argmax ordinal probability, not spread"
            );
        }
        other => panic!("expected score answer, got {other:?}"),
    }
    assert_eq!(response.usage.input_tokens, 476);
    assert_eq!(response.usage.output_tokens, 70);
    assert_eq!(response.usage.cost, Some(0.000019992));
    assert_eq!(response.model.provider, "openrouter");
    assert_eq!(response.model.model, "typesafe/jev-1.13");
    assert_eq!(
        response.model.version.as_deref(),
        Some("typesafe/jev-1.13-20260917"),
        "response model build becomes the recorded version"
    );
}

#[tokio::test]
async fn openrouter_discovers_decision_models() {
    let server = spawn_server(|req| {
        assert!(req.path.starts_with("/api/v1/models"));
        TestResponse::json(json!({
            "data": [
                {"id": "typesafe/jev-1.14", "name": "TypeSafe Jev 1.14", "context_length": 128000},
                {"id": "cloudflare/clef-flash", "name": "Clef Flash"},
                {"name": "broken entry without id"}
            ]
        }))
    })
    .await;
    let provider = openrouter_at(&server.url);
    let models = provider.list_decision_models().await.unwrap();
    assert_eq!(models.len(), 2, "entries without id are skipped");
    assert_eq!(models[0].id, "typesafe/jev-1.14");
    assert_eq!(models[0].context_length, Some(128000));
    assert_eq!(models[1].id, "cloudflare/clef-flash");

    let captured = server.last();
    assert_eq!(captured.method, "GET");
    assert_eq!(
        captured.path, "/api/v1/models?output_modalities=decisions",
        "documented discovery query"
    );
    assert_eq!(captured.header("authorization"), Some("Bearer or-test-key"));
}

#[tokio::test]
async fn foundry_posts_to_systemone_path_with_api_key_header() {
    let server = spawn_server(|_req| TestResponse::json(systemone_fixture_response())).await;
    let mut config = FoundryConfig::new(&server.url, "pi-decision-1.1");
    config.auth = Some(FoundryAuth::ApiKey("azure-key-xyz".into()));
    let provider = FoundryProvider::new(config).unwrap();

    provider.decide(&fixture_request()).await.unwrap();

    let captured = server.last();
    assert_eq!(captured.method, "POST");
    assert_eq!(
        captured.path, "/providers/microsoft/v1/systemone",
        "foundry decision endpoint path"
    );
    assert_eq!(captured.header("api-key"), Some("azure-key-xyz"));
    assert!(
        captured.header("authorization").is_none(),
        "api-key auth must not also send bearer"
    );
    let body = captured.json.expect("json body");
    assert_eq!(body["model"], json!("pi-decision-1.1"));
    assert_eq!(
        body["questions"]["is_malicious"],
        json!({"type": "noul", "instructions": "Is this alert malicious?"}),
        "same SystemOne question shape as openrouter"
    );
}

#[tokio::test]
async fn foundry_supports_bearer_token_auth() {
    let server = spawn_server(|_req| TestResponse::json(systemone_fixture_response())).await;
    let mut config = FoundryConfig::new(&server.url, "pi-decision-1.1");
    config.auth = Some(FoundryAuth::BearerToken("entra-token".into()));
    let provider = FoundryProvider::new(config).unwrap();

    provider.decide(&fixture_request()).await.unwrap();

    let captured = server.last();
    assert_eq!(captured.header("authorization"), Some("Bearer entra-token"));
    assert!(captured.header("api-key").is_none());
}

#[tokio::test]
async fn azure_openai_posts_questions_array_shape() {
    let server = spawn_server(|_req| {
        TestResponse::json(json!({
            "model": "gpt-6-luna-2026-10-01",
            "answers": [
                {"type": "predicate", "name": "is_malicious", "probability": 0.88},
                {
                    "type": "score", "name": "severity", "score": 2.8,
                    "probabilities": [
                        {"value": 0, "label": "Informational", "probability": 0.0},
                        {"value": 1, "label": "Low", "probability": 0.1},
                        {"value": 2, "label": "Medium", "probability": 0.3},
                        {"value": 3, "label": "High", "probability": 0.5},
                        {"value": 4, "label": "Critical", "probability": 0.1}
                    ],
                    "confidence": 0.6
                },
                {
                    "type": "choice", "name": "verdict", "choice": "suspicious",
                    "probabilities": [
                        {"value": "malicious", "probability": 0.3},
                        {"value": "suspicious", "probability": 0.5},
                        {"value": "benign_authorized", "probability": 0.1},
                        {"value": "false_positive", "probability": 0.05},
                        {"value": "cannot_tell", "probability": 0.05}
                    ],
                    "confidence": 0.5
                }
            ],
            "usage": {"input_tokens": 162, "output_tokens": 0, "total_tokens": 162}
        }))
    })
    .await;

    let mut config = AzureOpenAiConfig::new(&server.url, "gpt-6-luna");
    config.auth = Some(AzureOpenAiAuth::ApiKey("aoai-key".into()));
    let provider = AzureOpenAiProvider::new(config).unwrap();

    let response = provider.decide(&fixture_request()).await.unwrap();

    let captured = server.last();
    assert_eq!(captured.method, "POST");
    assert_eq!(captured.path, "/openai/v1/decisions");
    assert_eq!(captured.header("api-key"), Some("aoai-key"));

    let body = captured.json.expect("json body");
    assert_eq!(body["model"], json!("gpt-6-luna"));
    // input is a text string; non-string states serialize to compact JSON.
    let input = body["input"].as_str().expect("input must be a string");
    assert!(input.contains("mimikatz"), "input carries serialized state");
    // questions is an array of named questions in deterministic order
    // (BTreeMap key order: is_malicious, severity, verdict).
    let questions = body["questions"].as_array().expect("questions array");
    assert_eq!(questions.len(), 3);
    assert_eq!(
        questions[0],
        json!({
            "type": "predicate",
            "name": "is_malicious",
            "instructions": "Is this alert malicious?"
        })
    );
    assert_eq!(
        questions[1],
        json!({
            "type": "score",
            "name": "severity",
            "instructions": "How severe is this alert?",
            "levels": [
                {"label": "Informational", "description": "Informational"},
                {"label": "Low", "description": "Low"},
                {"label": "Medium", "description": "Medium"},
                {"label": "High", "description": "High"},
                {"label": "Critical", "description": "Critical"}
            ]
        })
    );
    assert_eq!(
        questions[2],
        json!({
            "type": "choice",
            "name": "verdict",
            "instructions": "What is the triage verdict?",
            "choices": [
                {"value": "malicious", "description": "malicious"},
                {"value": "suspicious", "description": "suspicious"},
                {"value": "benign_authorized", "description": "benign_authorized"},
                {"value": "false_positive", "description": "false_positive"},
                {"value": "cannot_tell", "description": "cannot_tell"}
            ]
        })
    );

    // Response parsing: predicate maps to canonical noul.
    match &response.answers["is_malicious"] {
        triage_core::Answer::Noul { probability, .. } => {
            assert!((probability - 0.88).abs() < 1e-9)
        }
        other => panic!("expected noul, got {other:?}"),
    }
    match &response.answers["verdict"] {
        triage_core::Answer::Choice {
            choice,
            probabilities,
            ..
        } => {
            assert_eq!(choice, "suspicious");
            assert_eq!(probabilities["suspicious"], 0.5);
        }
        other => panic!("expected choice, got {other:?}"),
    }
    match &response.answers["severity"] {
        triage_core::Answer::Score {
            score,
            probabilities,
            confidence,
            ..
        } => {
            assert!((score - 2.8).abs() < 1e-9);
            assert_eq!(probabilities["3"], 0.5, "array entries keyed by ordinal");
            assert_eq!(
                *confidence,
                Some(0.5),
                "distribution mass overrides spread confidence"
            );
        }
        other => panic!("expected score, got {other:?}"),
    }
    assert_eq!(response.model.provider, "azure_openai");
}

#[tokio::test]
async fn local_canonical_wire_shape_round_trips() {
    let server = spawn_server(|req| {
        // Echo the quickstart-style canonical response shape.
        let count = req
            .json
            .as_ref()
            .and_then(|body| body.get("questions"))
            .and_then(|q| q.as_object())
            .map(|q| q.len())
            .unwrap_or(0);
        assert_eq!(count, 3);
        TestResponse::json(json!({
            "answers": {
                "is_malicious": {"type": "noul", "probability": 0.91},
                "verdict": {
                    "type": "choice",
                    "choice": "malicious",
                    "confidence": 0.84,
                    "probabilities": {"malicious": 0.84, "suspicious": 0.09, "benign_authorized": 0.03, "false_positive": 0.02, "cannot_tell": 0.02}
                },
                "severity": {"type": "score", "score": 3.4, "label": "High"}
            },
            "model": "security-one-27b-local",
            "model_version": "dev-1",
            "usage": {"input_tokens": 0, "output_tokens": 0}
        }))
    })
    .await;

    let config = LocalConfig::new(format!("{}/decide", server.url), "security-one-27b-local");
    let provider = LocalProvider::new(config).unwrap();
    let response = provider.decide(&fixture_request()).await.unwrap();

    let captured = server.last();
    assert_eq!(captured.method, "POST");
    assert_eq!(
        captured.path, "/decide",
        "local endpoint keeps its full path"
    );
    let body = captured.json.expect("json body");
    assert_eq!(body["model"], json!("security-one-27b-local"));
    // Canonical question serialization: prompt + externally-tagged kind.
    assert_eq!(
        body["questions"]["is_malicious"],
        json!({"prompt": "Is this alert malicious?", "kind": "noul"})
    );
    assert_eq!(
        body["questions"]["verdict"],
        json!({
            "prompt": "What is the triage verdict?",
            "kind": {"choice": {"options": ["malicious", "suspicious", "benign_authorized", "false_positive", "cannot_tell"]}}
        })
    );
    assert_eq!(
        body["questions"]["severity"],
        json!({
            "prompt": "How severe is this alert?",
            "kind": {"score": {"scale": ["Informational", "Low", "Medium", "High", "Critical"]}}
        })
    );

    match &response.answers["is_malicious"] {
        triage_core::Answer::Noul { probability, .. } => {
            assert!((probability - 0.91).abs() < 1e-9)
        }
        other => panic!("expected noul, got {other:?}"),
    }
    assert_eq!(response.model.model, "security-one-27b-local");
    assert_eq!(response.model.version.as_deref(), Some("dev-1"));
    assert_eq!(response.model.provider, "local");
}

#[tokio::test]
async fn local_systemone_format_sends_instructions_criteria() {
    let server = spawn_server(|_req| {
        TestResponse::json(json!({
            "answers": {
                "is_malicious": {"type": "noul", "noul": 0.5},
                "verdict": {"type": "choice", "choice": "cannot_tell"},
                "severity": {"type": "score", "score": 2.0}
            },
            "model": "local-shim"
        }))
    })
    .await;

    let mut config = LocalConfig::new(format!("{}/decide", server.url), "local-shim");
    config.wire_format = LocalWireFormat::SystemOne;
    let provider = LocalProvider::new(config).unwrap();
    let response = provider.decide(&fixture_request()).await.unwrap();

    let body = server.last().json.expect("json body");
    assert_eq!(
        body["questions"]["severity"],
        json!({
            "type": "score",
            "instructions": "How severe is this alert?",
            "criteria": ["Informational", "Low", "Medium", "High", "Critical"]
        }),
        "systemone wire format when configured"
    );
    // Tolerant parsing accepts the systemone answers even though the adapter
    // is configured for the local dialect.
    match &response.answers["is_malicious"] {
        triage_core::Answer::Noul { probability, .. } => {
            assert!((probability - 0.5).abs() < 1e-9)
        }
        other => panic!("expected noul, got {other:?}"),
    }
}

#[tokio::test]
async fn logprob_posts_constrained_classification_request() {
    let server = spawn_server(|_req| {
        TestResponse::json(json!({
            "id": "chatcmpl-test",
            "choices": [{
                "index": 0,
                "message": {"role": "assistant", "content": "yes"},
                "logprobs": {
                    "content": [{
                        "token": "yes",
                        "logprob": -0.1,
                        "top_logprobs": [
                            {"token": "yes", "logprob": -0.1},
                            {"token": " no", "logprob": -2.3},
                            {"token": "Yes", "logprob": -1.5},
                            {"token": "the", "logprob": -5.0}
                        ]
                    }]
                },
                "finish_reason": "length"
            }],
            "usage": {"prompt_tokens": 100, "completion_tokens": 1, "total_tokens": 101}
        }))
    })
    .await;

    let mut config = LogprobConfig::new(&server.url, "gpt-test");
    config.api_key = Some("lp-key".into());
    let provider = LogprobProvider::new(config).unwrap();

    let mut questions = std::collections::BTreeMap::new();
    questions.insert(
        "is_malicious".to_string(),
        triage_core::QuestionSpec {
            prompt: "Is this alert malicious?".to_string(),
            kind: triage_core::QuestionKind::Noul,
        },
    );
    let request = triage_core::DecisionRequest {
        state: json!({"alert": "test"}),
        questions,
    };
    let response = provider.decide(&request).await.unwrap();

    let captured = server.last();
    assert_eq!(captured.path, "/chat/completions");
    assert_eq!(captured.header("authorization"), Some("Bearer lp-key"));
    let body = captured.json.expect("json body");
    assert_eq!(body["model"], json!("gpt-test"));
    assert_eq!(body["max_tokens"], json!(1));
    assert_eq!(body["temperature"], json!(0));
    assert_eq!(body["logprobs"], json!(true));
    assert_eq!(body["top_logprobs"], json!(20));
    let user = body["messages"][1]["content"].as_str().unwrap();
    assert!(user.contains("Is this alert malicious?"));
    assert!(user.contains("yes, no"), "constrains answer tokens");

    // Normalized over variants: mass(yes) = exp(-0.1)+exp(-1.5),
    // mass(no) = exp(-2.3); yes-probability reflects both spellings.
    match &response.answers["is_malicious"] {
        triage_core::Answer::Noul {
            probability,
            confidence,
        } => {
            let yes = (-0.1_f64).exp() + (-1.5_f64).exp();
            let no = (-2.3_f64).exp();
            let expected = yes / (yes + no);
            assert!(
                (probability - expected).abs() < 1e-9,
                "probability {probability} != expected {expected}"
            );
            assert_eq!(*confidence, None, "logprob answers never claim confidence");
        }
        other => panic!("expected noul, got {other:?}"),
    }
    assert_eq!(response.usage.input_tokens, 100);
    assert!(
        !provider.capabilities().calibrated,
        "logprob provider must be marked uncalibrated"
    );
}

#[tokio::test]
async fn custom_adapter_maps_fields_by_dotted_path() {
    let server = spawn_server(|_req| {
        TestResponse::json(json!({
            "result": {
                "answers": {
                    "is_malicious": {"type": "noul", "noul": 0.77},
                    "verdict": {"type": "choice", "choice": "suspicious"},
                    "severity": {"type": "score", "score": 2.1}
                },
                "served_model": "custom-model-9",
                "rev": "2026.11",
                "usage": {"input_tokens": 10, "output_tokens": 2}
            }
        }))
    })
    .await;

    let mut config = CustomConfig::new(format!("{}/v2/decide", server.url), "custom-model-9");
    config.wire_format = LocalWireFormat::SystemOne;
    config.mapping = CustomMapping {
        request_state: "$.payload.state".to_string(),
        request_questions: "$.payload.questions".to_string(),
        request_model: "$.payload.model".to_string(),
        response_answers: "$.result.answers".to_string(),
        response_model: "$.result.served_model".to_string(),
        response_model_version: "$.result.rev".to_string(),
        response_usage: "$.result.usage".to_string(),
    };
    let provider = CustomProvider::new(config).unwrap();
    let response = provider.decide(&fixture_request()).await.unwrap();

    let captured = server.last();
    assert_eq!(captured.path, "/v2/decide");
    let body = captured.json.expect("json body");
    assert_eq!(body["payload"]["model"], json!("custom-model-9"));
    assert_eq!(
        body["payload"]["questions"]["is_malicious"],
        json!({"type": "noul", "instructions": "Is this alert malicious?"}),
        "systemone question dialect under the mapped path"
    );
    assert!(
        body.get("state").is_none(),
        "default paths must not appear when remapped"
    );

    match &response.answers["is_malicious"] {
        triage_core::Answer::Noul { probability, .. } => {
            assert!((probability - 0.77).abs() < 1e-9)
        }
        other => panic!("expected noul, got {other:?}"),
    }
    assert_eq!(response.model.model, "custom-model-9");
    assert_eq!(response.model.version.as_deref(), Some("2026.11"));
    assert_eq!(response.usage.input_tokens, 10);
}

#[tokio::test]
async fn timeout_is_reported_as_timeout_error() {
    let server = spawn_server(|_req| {
        TestResponse::delayed(systemone_fixture_response(), Duration::from_secs(5))
    })
    .await;
    let mut config = OpenRouterConfig::new("typesafe/jev-1.13");
    config.base_url = server.url.clone();
    config.api_key = Some("or-test-key".into());
    config.timeout = Duration::from_millis(300);
    let provider = OpenRouterProvider::new(config).unwrap();

    let error = provider.decide(&fixture_request()).await.unwrap_err();
    match error {
        triage_providers::ProviderError::Timeout { timeout_ms, .. } => {
            assert_eq!(timeout_ms, 300)
        }
        other => panic!("expected timeout error, got {other:?}"),
    }
}

#[tokio::test]
async fn http_status_error_carries_status_and_truncated_body() {
    let long_body = "x".repeat(4000);
    let server = spawn_server(move |_req| TestResponse::status(429, &long_body)).await;
    let provider = openrouter_at(&server.url);
    let error = provider.decide(&fixture_request()).await.unwrap_err();
    match error {
        triage_providers::ProviderError::HttpStatus {
            status,
            body_excerpt,
            ..
        } => {
            assert_eq!(status, 429);
            assert!(body_excerpt.len() < 600, "body excerpt is truncated");
        }
        other => panic!("expected http status error, got {other:?}"),
    }
}

#[tokio::test]
async fn malformed_json_response_is_schema_error() {
    let server = spawn_server(|_req| TestResponse::status(200, "not json{{{")).await;
    let provider = openrouter_at(&server.url);
    let error = provider.decide(&fixture_request()).await.unwrap_err();
    assert!(
        matches!(error, triage_providers::ProviderError::Schema { .. }),
        "got {error:?}"
    );
}
