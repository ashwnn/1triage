use axum::{routing::post, Json, Router};
use serde_json::json;
use std::collections::BTreeMap;
use std::time::Duration;
use tokio::net::TcpListener;
use triage_core::{DecisionRequest, Question, QuestionKind};
use triage_providers::{
    systemone_body, DecisionProvider, MockProvider, OpenRouterConfig, OpenRouterProvider,
    SecretString,
};

fn request() -> DecisionRequest {
    let mut questions = BTreeMap::new();
    for q in [
        Question::new("is_malicious", "Is this malicious?", QuestionKind::Noul),
        Question::new(
            "verdict",
            "Verdict?",
            QuestionKind::Choice {
                options: vec!["malicious".into(), "cannot_tell".into()],
            },
        ),
        Question::new(
            "severity",
            "Severity?",
            QuestionKind::Score {
                scale: vec!["Low".into(), "Medium".into(), "High".into()],
            },
        ),
    ] {
        questions.insert(q.name.clone(), q.spec());
    }
    DecisionRequest {
        state: json!({"test": true}),
        questions,
    }
}

#[tokio::test]
async fn openrouter_wire_shape_and_response_parse() {
    let app = Router::new().route(
        "/api/alpha/decisions",
        post(|Json(body): Json<serde_json::Value>| async move {
            assert_eq!(body["model"], "test-model");
            assert_eq!(body["questions"]["is_malicious"]["type"], "noul");
            assert_eq!(
                body["questions"]["verdict"]["criteria"]["malicious"],
                "malicious"
            );
            assert_eq!(body["questions"]["severity"]["criteria"][2], "High");
            Json(json!({
                "model":"typesafe/jev-test",
                "answers": {
                    "is_malicious": {"type":"noul","noul":0.91,"confidence":0.8},
                    "verdict": {"type":"choice","choice":"malicious","probabilities":{"malicious":0.8,"cannot_tell":0.1},"confidence":0.8},
                    "severity": {"type":"score","score":1.2,"probabilities":{"2":0.7},"legend":{"2":"High"},"confidence":0.7}
                },
                "usage":{"input_tokens":100,"output_tokens":0,"cost":0.001}
            }))
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let mut config = OpenRouterConfig::new("test-model");
    config.base_url = format!("http://{addr}");
    config.api_key = Some(SecretString::new("secret"));
    config.timeout = Duration::from_secs(2);
    let provider = OpenRouterProvider::new(config).expect("configured provider");
    let response = provider.decide(&request()).await.unwrap();
    assert_eq!(
        response.answers["is_malicious"].numeric_path("is_malicious"),
        Some(0.91)
    );
    assert_eq!(response.usage.input_tokens, 100);
}

#[tokio::test]
async fn mock_provider_is_deterministic_and_uncalibrated() {
    let provider = MockProvider::default();
    assert!(!provider.capabilities().calibrated);
    let a = provider.decide(&request()).await.unwrap();
    let b = provider.decide(&request()).await.unwrap();
    assert_eq!(a, b);
}

#[test]
fn systemone_question_conversion() {
    let wire = systemone_body("test-model", &request());
    assert_eq!(wire["questions"]["verdict"]["type"], "choice");
    assert!(wire["questions"]["verdict"]["criteria"]["cannot_tell"].is_string());
}
