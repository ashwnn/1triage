//! Response parsing tests: refusals as data, schema strictness, tolerance of
//! minor variance, error classification, and secret hygiene.

mod common;

use common::{fixture_request, spawn_server, systemone_fixture_response, TestResponse};
use serde_json::json;
use triage_providers::{
    AzureOpenAiAuth, AzureOpenAiConfig, AzureOpenAiProvider, DecisionProvider, OpenRouterConfig,
    OpenRouterProvider, ProviderError,
};

fn openrouter_at(url: &str) -> OpenRouterProvider {
    let mut config = OpenRouterConfig::new("typesafe/jev-1.13");
    config.base_url = url.to_string();
    config.api_key = Some("or-test-key".into());
    OpenRouterProvider::new(config).unwrap()
}

fn azure_at(url: &str) -> AzureOpenAiProvider {
    let mut config = AzureOpenAiConfig::new(url, "gpt-6-luna");
    config.auth = Some(AzureOpenAiAuth::ApiKey("aoai-key".into()));
    AzureOpenAiProvider::new(config).unwrap()
}

#[tokio::test]
async fn refusal_is_data_not_error() {
    let mut response = systemone_fixture_response();
    response["answers"]["verdict"] = json!({"type": "refusal"});
    response["answers"]["severity"] = json!({"type": "refusal", "reason": "content policy"});
    let server = spawn_server(move |_req| TestResponse::json(response.clone())).await;
    let provider = openrouter_at(&server.url);

    let decision = provider.decide(&fixture_request()).await.unwrap();
    assert!(
        matches!(
            decision.answers["verdict"],
            triage_core::Answer::Refusal { reason: None }
        ),
        "refusal without reason parses as data: {:?}",
        decision.answers["verdict"]
    );
    match &decision.answers["severity"] {
        triage_core::Answer::Refusal { reason } => {
            assert_eq!(reason.as_deref(), Some("content policy"))
        }
        other => panic!("expected refusal, got {other:?}"),
    }
    // The answered question still parses normally.
    assert!(matches!(
        decision.answers["is_malicious"],
        triage_core::Answer::Noul { .. }
    ));
}

#[tokio::test]
async fn azure_refusal_entry_is_data() {
    let server = spawn_server(|_req| {
        TestResponse::json(json!({
            "model": "gpt-6-luna",
            "answers": [
                {"type": "predicate", "name": "is_malicious", "probability": 0.5},
                {"type": "refusal", "name": "severity"},
                {"type": "choice", "name": "verdict", "choice": "cannot_tell",
                 "probabilities": [{"value": "cannot_tell", "probability": 1.0}]}
            ],
            "usage": {"input_tokens": 10, "output_tokens": 0}
        }))
    })
    .await;
    let provider = azure_at(&server.url);
    let decision = provider.decide(&fixture_request()).await.unwrap();
    assert!(matches!(
        decision.answers["severity"],
        triage_core::Answer::Refusal { .. }
    ));
}

#[tokio::test]
async fn missing_answer_for_requested_question_is_schema_error() {
    let mut response = systemone_fixture_response();
    response["answers"]
        .as_object_mut()
        .unwrap()
        .remove("severity");
    let server = spawn_server(move |_req| TestResponse::json(response.clone())).await;
    let provider = openrouter_at(&server.url);
    let error = provider.decide(&fixture_request()).await.unwrap_err();
    match error {
        ProviderError::Schema { message, .. } => {
            assert!(
                message.contains("severity"),
                "names the missing question: {message}"
            )
        }
        other => panic!("expected schema error, got {other:?}"),
    }
}

#[tokio::test]
async fn unexpected_answer_type_is_schema_error() {
    let mut response = systemone_fixture_response();
    response["answers"]["verdict"] = json!({"type": "essay", "text": "looks malicious to me"});
    let server = spawn_server(move |_req| TestResponse::json(response.clone())).await;
    let provider = openrouter_at(&server.url);
    let error = provider.decide(&fixture_request()).await.unwrap_err();
    assert!(
        matches!(error, ProviderError::Schema { .. }),
        "got {error:?}"
    );
}

#[tokio::test]
async fn out_of_range_probability_is_schema_error() {
    let mut response = systemone_fixture_response();
    response["answers"]["is_malicious"] = json!({"type": "noul", "noul": 1.7});
    let server = spawn_server(move |_req| TestResponse::json(response.clone())).await;
    let provider = openrouter_at(&server.url);
    let error = provider.decide(&fixture_request()).await.unwrap_err();
    assert!(
        matches!(error, ProviderError::Schema { .. }),
        "got {error:?}"
    );
}

#[tokio::test]
async fn tiny_float_overrun_is_tolerated_and_clamped() {
    let mut response = systemone_fixture_response();
    response["answers"]["is_malicious"] = json!({"type": "noul", "noul": 1.0000000001});
    let server = spawn_server(move |_req| TestResponse::json(response.clone())).await;
    let provider = openrouter_at(&server.url);
    let decision = provider.decide(&fixture_request()).await.unwrap();
    match &decision.answers["is_malicious"] {
        triage_core::Answer::Noul { probability, .. } => assert_eq!(*probability, 1.0),
        other => panic!("expected noul, got {other:?}"),
    }
}

#[tokio::test]
async fn winning_choice_outside_options_is_schema_error() {
    let mut response = systemone_fixture_response();
    response["answers"]["verdict"] = json!({
        "type": "choice", "choice": "definitely_not_an_option"
    });
    let server = spawn_server(move |_req| TestResponse::json(response.clone())).await;
    let provider = openrouter_at(&server.url);
    let error = provider.decide(&fixture_request()).await.unwrap_err();
    match error {
        ProviderError::Schema { message, .. } => {
            assert!(
                message.contains("not one of the requested options"),
                "got: {message}"
            )
        }
        other => panic!("expected schema error, got {other:?}"),
    }
}

#[tokio::test]
async fn optional_fields_may_be_absent() {
    let server = spawn_server(|_req| {
        TestResponse::json(json!({
            "model": "some-build",
            "answers": {
                "is_malicious": {"type": "noul", "noul": 0.42},
                "verdict": {"type": "choice", "choice": "suspicious"},
                "severity": {"type": "score", "score": 1.0}
            }
            // no usage at all, no id, no provider
        }))
    })
    .await;
    let provider = openrouter_at(&server.url);
    let decision = provider.decide(&fixture_request()).await.unwrap();
    match &decision.answers["verdict"] {
        triage_core::Answer::Choice {
            probabilities,
            confidence,
            ..
        } => {
            assert!(probabilities.is_empty(), "missing probabilities tolerated");
            assert_eq!(*confidence, None);
        }
        other => panic!("expected choice, got {other:?}"),
    }
    assert_eq!(decision.usage.input_tokens, 0);
    assert_eq!(decision.usage.cost, None);
}

#[tokio::test]
async fn unknown_extra_fields_are_ignored() {
    let mut response = systemone_fixture_response();
    response["answers"]["is_malicious"] = json!({
        "type": "noul", "noul": 0.5, "rationale_hidden": "x", "debug": {"trace": 1}
    });
    response["extra_top_level"] = json!({"anything": true});
    let server = spawn_server(move |_req| TestResponse::json(response.clone())).await;
    let provider = openrouter_at(&server.url);
    provider.decide(&fixture_request()).await.unwrap();
}

#[tokio::test]
async fn azure_tolerates_probabilities_as_object_map() {
    let server = spawn_server(|_req| {
        TestResponse::json(json!({
            "model": "gpt-6-luna",
            "answers": [
                {"type": "predicate", "name": "is_malicious", "probability": 0.5},
                {"type": "score", "name": "severity", "score": 1.0,
                 "probabilities": {"0": 0.5, "1": 0.5}},
                {"type": "choice", "name": "verdict", "choice": "malicious",
                 "probabilities": {"malicious": 0.9, "suspicious": 0.1}}
            ],
            "usage": {"prompt_tokens": 30, "completion_tokens": 2}
        }))
    })
    .await;
    let provider = azure_at(&server.url);
    let decision = provider.decide(&fixture_request()).await.unwrap();
    match &decision.answers["verdict"] {
        triage_core::Answer::Choice { probabilities, .. } => {
            assert_eq!(probabilities["malicious"], 0.9)
        }
        other => panic!("expected choice, got {other:?}"),
    }
    // OpenAI-style usage token names are accepted.
    assert_eq!(decision.usage.input_tokens, 30);
    assert_eq!(decision.usage.output_tokens, 2);
}

#[tokio::test]
async fn azure_tolerates_answers_as_object_map() {
    let server = spawn_server(|_req| {
        TestResponse::json(json!({
            "model": "gpt-6-luna",
            "answers": {
                "is_malicious": {"type": "predicate", "probability": 0.66},
                "verdict": {"type": "choice", "choice": "malicious", "probabilities": []},
                "severity": {"type": "score", "score": 2.0}
            },
            "usage": {}
        }))
    })
    .await;
    let provider = azure_at(&server.url);
    let decision = provider.decide(&fixture_request()).await.unwrap();
    match &decision.answers["is_malicious"] {
        triage_core::Answer::Noul { probability, .. } => {
            assert!((probability - 0.66).abs() < 1e-9)
        }
        other => panic!("expected noul, got {other:?}"),
    }
}

#[tokio::test]
async fn azure_falls_back_to_positional_matching_without_names() {
    // Question order in the request is BTreeMap order: is_malicious,
    // severity, verdict. Answers lacking names match positionally.
    let server = spawn_server(|_req| {
        TestResponse::json(json!({
            "model": "gpt-6-luna",
            "answers": [
                {"type": "predicate", "probability": 0.71},
                {"type": "score", "score": 1.5},
                {"type": "choice", "choice": "benign_authorized", "probabilities": []}
            ],
            "usage": {}
        }))
    })
    .await;
    let provider = azure_at(&server.url);
    let decision = provider.decide(&fixture_request()).await.unwrap();
    match &decision.answers["is_malicious"] {
        triage_core::Answer::Noul { probability, .. } => {
            assert!((probability - 0.71).abs() < 1e-9)
        }
        other => panic!("expected noul, got {other:?}"),
    }
    assert!(matches!(
        decision.answers["verdict"],
        triage_core::Answer::Choice { .. }
    ));
}

#[tokio::test]
async fn canonical_probability_field_accepted_for_noul() {
    let server = spawn_server(|_req| {
        TestResponse::json(json!({
            "answers": {
                "is_malicious": {"type": "noul", "probability": 0.33},
                "verdict": {"type": "choice", "choice": "suspicious"},
                "severity": {"type": "score", "score": 1.0}
            }
        }))
    })
    .await;
    let provider = openrouter_at(&server.url);
    let decision = provider.decide(&fixture_request()).await.unwrap();
    match &decision.answers["is_malicious"] {
        triage_core::Answer::Noul { probability, .. } => {
            assert!((probability - 0.33).abs() < 1e-9)
        }
        other => panic!("expected noul, got {other:?}"),
    }
}

#[tokio::test]
async fn unconfigured_credentials_error_is_clear() {
    let config = OpenRouterConfig::new("typesafe/jev-1.13");
    let error = OpenRouterProvider::new(config).unwrap_err();
    match error {
        ProviderError::UnconfiguredCredentials(message) => {
            assert!(
                message.contains("api_key"),
                "names the missing config: {message}"
            );
            assert!(!message.contains("or-test-key"));
        }
        other => panic!("expected unconfigured credentials, got {other:?}"),
    }
}

#[tokio::test]
async fn transport_error_when_server_unreachable() {
    // Bind then drop a listener to find a definitely-unused port.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);

    let mut config = OpenRouterConfig::new("typesafe/jev-1.13");
    config.base_url = format!("http://{addr}");
    config.api_key = Some("key".into());
    // Windows retries SYNs to a closed loopback port for ~2s before reporting
    // the refusal, so the timeout must comfortably exceed that.
    config.timeout = std::time::Duration::from_secs(10);
    let provider = OpenRouterProvider::new(config).unwrap();
    let error = provider.decide(&fixture_request()).await.unwrap_err();
    assert!(
        matches!(error, ProviderError::Transport { .. }),
        "connection refusal is a transport error, got {error:?}"
    );
}

#[tokio::test]
async fn error_text_never_contains_credentials() {
    let secret = "sk-super-secret-value-98765";
    let server = spawn_server(|_req| TestResponse::status(401, "unauthorized")).await;
    let mut config = OpenRouterConfig::new("typesafe/jev-1.13");
    config.base_url = server.url.clone();
    config.api_key = Some(secret.into());
    let provider = OpenRouterProvider::new(config).unwrap();
    let error = provider.decide(&fixture_request()).await.unwrap_err();
    let rendered = format!("{error} {error:?}");
    assert!(
        !rendered.contains(secret),
        "error output must never contain the api key: {rendered}"
    );
}

#[tokio::test]
async fn score_label_resolves_from_legend_array_or_object() {
    let server = spawn_server(|_req| {
        TestResponse::json(json!({
            "answers": {
                "is_malicious": {"type": "noul", "noul": 0.5},
                "verdict": {"type": "choice", "choice": "suspicious"},
                "severity": {"type": "score", "score": 3.6,
                    "legend": ["Informational", "Low", "Medium", "High", "Critical"],
                    "probabilities": {"4": 0.8, "3": 0.2}}
            }
        }))
    })
    .await;
    let provider = openrouter_at(&server.url);
    let decision = provider.decide(&fixture_request()).await.unwrap();
    match &decision.answers["severity"] {
        triage_core::Answer::Score { label, .. } => {
            assert_eq!(
                label.as_deref(),
                Some("Critical"),
                "round(3.6) = 4 resolves to Critical even when legend is an array"
            )
        }
        other => panic!("expected score, got {other:?}"),
    }
}

#[tokio::test]
async fn distributions_define_argmax_score_label_and_canonical_confidence() {
    let server = spawn_server(|_req| {
        TestResponse::json(json!({
            "answers": {
                "is_malicious": {"type": "noul", "noul": 0.5},
                "verdict": {"type": "choice", "choice": "suspicious",
                    "probabilities": {"malicious": 0.6, "suspicious": 0.3, "cannot_tell": 0.1},
                    "confidence": 0.99},
                "severity": {"type": "score", "score": 2.1,
                    "legend": {"0": "Informational", "1": "Low", "2": "Medium", "3": "High", "4": "Critical"},
                    "probabilities": {"0": 0.39, "2": 0.15, "4": 0.45, "Low": 0.01},
                    "confidence": 0.99}
            }
        }))
    })
    .await;
    let provider = openrouter_at(&server.url);
    let decision = provider.decide(&fixture_request()).await.unwrap();
    match &decision.answers["verdict"] {
        triage_core::Answer::Choice { confidence, .. } => {
            assert_eq!(
                *confidence,
                Some(0.3),
                "choice confidence is the selected option probability, not spread"
            )
        }
        other => panic!("expected choice, got {other:?}"),
    }
    match &decision.answers["severity"] {
        triage_core::Answer::Score {
            score,
            label,
            confidence,
            ..
        } => {
            assert!((score - 2.1).abs() < 1e-9);
            assert_eq!(
                label.as_deref(),
                Some("Critical"),
                "argmax ordinal 4 wins even though round(expected score) is Medium"
            );
            assert_eq!(
                *confidence,
                Some(0.45),
                "score confidence is the argmax ordinal probability, not spread"
            );
        }
        other => panic!("expected score, got {other:?}"),
    }
}
