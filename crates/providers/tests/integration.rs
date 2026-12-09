//! End-to-end integration tests: real HTTP adapters against local servers,
//! composed through routing strategies.

mod common;

use common::{fixture_request, spawn_server, systemone_fixture_response, TestResponse};
use serde_json::json;
use std::sync::Arc;
use triage_core::Answer;
use triage_providers::{
    CustomAuth, CustomConfig, CustomProvider, DecisionProvider, LocalConfig, LocalProvider,
    OpenRouterConfig, OpenRouterProvider, ProviderError, Router,
};

fn openrouter_at(url: &str) -> OpenRouterProvider {
    let mut config = OpenRouterConfig::new("typesafe/jev-1.13");
    config.base_url = url.to_string();
    config.api_key = Some("or-test-key".into());
    OpenRouterProvider::new(config).unwrap()
}

#[tokio::test]
async fn fallback_chain_recovers_from_http_500_over_real_http() {
    // First provider: always 500. Second: healthy. Both real HTTP adapters.
    let failing_server = spawn_server(|_req| TestResponse::status(500, "upstream exploded")).await;
    let healthy_server =
        spawn_server(|_req| TestResponse::json(systemone_fixture_response())).await;

    let router = Router::Fallback(vec![
        Arc::new(openrouter_at(&failing_server.url)),
        Arc::new(openrouter_at(&healthy_server.url)),
    ]);

    let routed = router.decide(&fixture_request()).await.unwrap();
    assert_eq!(routed.routing.failures.len(), 1);
    assert_eq!(routed.routing.failures[0].category, "http_status");
    assert!(
        routed.routing.failures[0].message.contains("500"),
        "failure message includes the status"
    );
    // The healthy server's response came through.
    match &routed.response.answers["is_malicious"] {
        Answer::Noul { probability, .. } => assert!((probability - 0.91).abs() < 1e-9),
        other => panic!("expected noul, got {other:?}"),
    }
    // Both servers saw exactly one request.
    assert_eq!(failing_server.captured().len(), 1);
    assert_eq!(healthy_server.captured().len(), 1);
}

#[tokio::test]
async fn fallback_chain_recovers_from_unreachable_provider() {
    // Unreachable port for the first provider, healthy server second.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let dead_addr = listener.local_addr().unwrap();
    drop(listener);
    let healthy_server =
        spawn_server(|_req| TestResponse::json(systemone_fixture_response())).await;

    let router = Router::Fallback(vec![
        Arc::new(openrouter_at(&format!("http://{dead_addr}"))),
        Arc::new(openrouter_at(&healthy_server.url)),
    ]);
    let routed = router.decide(&fixture_request()).await.unwrap();
    assert_eq!(routed.routing.failures[0].category, "transport");
    assert!(matches!(
        routed.response.answers["is_malicious"],
        Answer::Noul { .. }
    ));
}

#[tokio::test]
async fn cascade_over_real_http_escalates_only_in_band() {
    // Cheap provider answers with noul 0.55 — inside [0.45, 0.65]. The strong
    // server's answer wins.
    let cheap_server = spawn_server(|_req| {
        let mut response = systemone_fixture_response();
        response["answers"]["is_malicious"] = json!({"type": "noul", "noul": 0.55});
        TestResponse::json(response)
    })
    .await;
    let strong_server = spawn_server(|_req| {
        let mut response = systemone_fixture_response();
        response["answers"]["is_malicious"] = json!({"type": "noul", "noul": 0.97});
        TestResponse::json(response)
    })
    .await;

    let cheap = openrouter_at(&cheap_server.url);
    let strong = openrouter_at(&strong_server.url);
    let router = Router::Cascade {
        first: Arc::new(cheap),
        second: Arc::new(strong),
        band: (0.45, 0.65),
        band_question: Some("is_malicious".to_string()),
    };
    let routed = router.decide(&fixture_request()).await.unwrap();
    assert!(routed.routing.cascade_escalated);
    assert_eq!(cheap_server.captured().len(), 1);
    assert_eq!(strong_server.captured().len(), 1);
    match &routed.response.answers["is_malicious"] {
        Answer::Noul { probability, .. } => assert!((probability - 0.97).abs() < 1e-9),
        other => panic!("expected noul, got {other:?}"),
    }
}

#[tokio::test]
async fn custom_adapter_bearer_and_header_auth() {
    let server = spawn_server(|req| {
        // Verify auth headers on the wire before answering.
        if req.header("authorization") == Some("Bearer custom-token") {
            TestResponse::json(json!({
                "answers": {
                    "is_malicious": {"type": "noul", "noul": 0.5},
                    "verdict": {"type": "choice", "choice": "suspicious"},
                    "severity": {"type": "score", "score": 1.0}
                }
            }))
        } else {
            TestResponse::status(401, "nope")
        }
    })
    .await;
    let mut config = CustomConfig::new(&server.url, "m");
    config.auth = Some(CustomAuth::Bearer("custom-token".into()));
    let provider = CustomProvider::new(config).unwrap();
    provider.decide(&fixture_request()).await.unwrap();
    assert_eq!(server.captured().len(), 1);

    // Header-style auth.
    let server2 = spawn_server(|req| {
        if req.header("x-api-key") == Some("header-secret") {
            TestResponse::json(json!({
                "answers": {
                    "is_malicious": {"type": "noul", "noul": 0.5},
                    "verdict": {"type": "choice", "choice": "suspicious"},
                    "severity": {"type": "score", "score": 1.0}
                }
            }))
        } else {
            TestResponse::status(401, "nope")
        }
    })
    .await;
    let mut config2 = CustomConfig::new(&server2.url, "m");
    config2.auth = Some(CustomAuth::Header {
        name: "X-API-Key".to_string(),
        value: "header-secret".into(),
    });
    let provider2 = CustomProvider::new(config2).unwrap();
    provider2.decide(&fixture_request()).await.unwrap();
}

#[tokio::test]
async fn custom_adapter_rejects_invalid_mapping_paths() {
    let mut config = CustomConfig::new("http://localhost:1", "m");
    config.mapping.request_state = "bad..path".to_string();
    let error = CustomProvider::new(config).unwrap_err();
    match error {
        ProviderError::Configuration(message) => {
            assert!(message.contains("empty segment"), "got: {message}")
        }
        other => panic!("expected configuration error, got {other:?}"),
    }

    let mut config2 = CustomConfig::new("http://localhost:1", "m");
    config2.mapping.response_answers = "  ".to_string();
    assert!(CustomProvider::new(config2).is_err());
}

#[tokio::test]
async fn custom_missing_answers_at_mapped_path_is_schema_error() {
    let server =
        spawn_server(|_req| TestResponse::json(json!({"result": {"unexpected": true}}))).await;
    let config = CustomConfig::new(&server.url, "m");
    let provider = CustomProvider::new(config).unwrap();
    let error = provider.decide(&fixture_request()).await.unwrap_err();
    match error {
        ProviderError::Schema { message, .. } => {
            assert!(
                message.contains("answers"),
                "explains what is missing: {message}"
            )
        }
        other => panic!("expected schema error, got {other:?}"),
    }
}

#[tokio::test]
async fn local_adapter_tolerates_either_dialect_in_response() {
    // Server responds in SystemOne dialect even to a canonical request.
    let server = spawn_server(|_req| {
        TestResponse::json(json!({
            "answers": {
                "is_malicious": {"type": "noul", "noul": 0.62},
                "verdict": {"type": "choice", "choice": "malicious",
                    "probabilities": {"malicious": 0.9, "cannot_tell": 0.1}},
                "severity": {"type": "score", "score": 2.5,
                    "legend": {"0": "Informational", "1": "Low", "2": "Medium", "3": "High", "4": "Critical"}}
            },
            "model": "mixed-shim",
            "usage": {"input_tokens": 5, "output_tokens": 3}
        }))
    })
    .await;
    let config = LocalConfig::new(&server.url, "mixed-shim");
    let provider = LocalProvider::new(config).unwrap();
    let response = provider.decide(&fixture_request()).await.unwrap();
    match &response.answers["is_malicious"] {
        Answer::Noul { probability, .. } => assert!((probability - 0.62).abs() < 1e-9),
        other => panic!("expected noul, got {other:?}"),
    }
    assert_eq!(response.usage.input_tokens, 5);
}

#[tokio::test]
async fn ensemble_over_real_http_combines_and_flags() {
    // Two servers with materially different maliciousness probabilities.
    let low_server = spawn_server(|_req| {
        let mut response = systemone_fixture_response();
        response["answers"]["is_malicious"] = json!({"type": "noul", "noul": 0.2});
        TestResponse::json(response)
    })
    .await;
    let high_server = spawn_server(|_req| {
        let mut response = systemone_fixture_response();
        response["answers"]["is_malicious"] = json!({"type": "noul", "noul": 0.9});
        TestResponse::json(response)
    })
    .await;

    let router = Router::Ensemble {
        members: vec![
            Arc::new(openrouter_at(&low_server.url)),
            Arc::new(openrouter_at(&high_server.url)),
        ],
        tolerance: 0.3,
    };
    let routed = router.decide(&fixture_request()).await.unwrap();
    let ensemble = routed.routing.ensemble.expect("ensemble metadata");
    assert!(ensemble.disagreement, "0.2 vs 0.9 diverges beyond 0.3");
    assert!(
        (ensemble.max_divergence - 0.7).abs() < 1e-6,
        "divergence: {}",
        ensemble.max_divergence
    );
    // Combined answer is the mean — the router does not pick a winner.
    match &routed.response.answers["is_malicious"] {
        Answer::Noul { probability, .. } => assert!((probability - 0.55).abs() < 1e-9),
        other => panic!("expected noul, got {other:?}"),
    }
}

#[test]
fn provider_configs_never_leak_secrets_in_debug_output() {
    use triage_providers::{FoundryConfig, LogprobConfig, SecretString};
    let mut config = OpenRouterConfig::new("m");
    config.api_key = Some(SecretString::new("or-secret-123"));
    let debug = format!("{config:?}");
    assert!(
        !debug.contains("or-secret-123"),
        "openrouter config: {debug}"
    );

    let mut foundry = FoundryConfig::new("https://x", "m");
    foundry.auth = Some(triage_providers::FoundryAuth::ApiKey(SecretString::new(
        "foundry-secret-456",
    )));
    let debug = format!("{foundry:?}");
    assert!(
        !debug.contains("foundry-secret-456"),
        "foundry config: {debug}"
    );

    let mut logprob = LogprobConfig::new("https://x", "m");
    logprob.api_key = Some(SecretString::new("lp-secret-789"));
    let debug = format!("{logprob:?}");
    assert!(!debug.contains("lp-secret-789"), "logprob config: {debug}");

    // Provider structs themselves are Debug-safe too.
    let provider = OpenRouterProvider::new(config).unwrap();
    let debug = format!("{provider:?}");
    assert!(!debug.contains("or-secret-123"), "provider struct: {debug}");
}
