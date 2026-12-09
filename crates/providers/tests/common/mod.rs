//! Shared local test-server harness.
//!
//! Every wire test runs against a real TCP-bound axum server on loopback —
//! never a live API — capturing exact outbound requests (method, path with
//! query, headers, parsed body) and returning programmable responses.

// Not every test file uses every helper; this is a shared harness.
#![allow(dead_code)]

use axum::body::Body;
use axum::extract::Request;
use axum::response::Response;
use axum::routing::any;
use axum::Router;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use triage_core::{DecisionRequest, QuestionKind, QuestionSpec};

/// One captured inbound request.
#[derive(Debug, Clone)]
pub struct CapturedRequest {
    /// HTTP method.
    pub method: String,
    /// Path including query string.
    pub path: String,
    /// Headers as lowercase name/value pairs, in wire order.
    pub headers: Vec<(String, String)>,
    /// Raw body text.
    pub raw_body: String,
    /// Body parsed as JSON when possible.
    pub json: Option<serde_json::Value>,
}

impl CapturedRequest {
    /// First value of a header, case-insensitive.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

/// Programmed response for the test server.
#[derive(Debug, Clone)]
pub struct TestResponse {
    /// HTTP status code.
    pub status: u16,
    /// Response body.
    pub body: String,
    /// Optional artificial delay before responding (timeout tests).
    pub delay: Option<Duration>,
}

impl TestResponse {
    /// 200 JSON response.
    pub fn json(value: serde_json::Value) -> Self {
        Self {
            status: 200,
            body: serde_json::to_string(&value).unwrap(),
            delay: None,
        }
    }

    /// Error status with a small body.
    pub fn status(status: u16, body: &str) -> Self {
        Self {
            status,
            body: body.to_string(),
            delay: None,
        }
    }

    /// Response that hangs for the given duration first.
    pub fn delayed(value: serde_json::Value, delay: Duration) -> Self {
        Self {
            status: 200,
            body: serde_json::to_string(&value).unwrap(),
            delay: Some(delay),
        }
    }
}

type Responder = Arc<dyn Fn(&CapturedRequest) -> TestResponse + Send + Sync>;

struct ServerState {
    responder: Responder,
    captured: Mutex<Vec<CapturedRequest>>,
}

/// A running test server. Dropping it aborts the accept task.
pub struct TestServer {
    /// Base URL, for example `http://127.0.0.1:51234`.
    pub url: String,
    state: Arc<ServerState>,
    task: tokio::task::JoinHandle<()>,
}

impl TestServer {
    /// All requests captured so far, in arrival order.
    pub fn captured(&self) -> Vec<CapturedRequest> {
        self.state.captured.lock().unwrap().clone()
    }

    /// Most recent captured request.
    pub fn last(&self) -> CapturedRequest {
        self.captured()
            .pop()
            .expect("at least one request captured")
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Spawn a server answering every request with `responder`.
pub async fn spawn_server(
    responder: impl Fn(&CapturedRequest) -> TestResponse + Send + Sync + 'static,
) -> TestServer {
    let state = Arc::new(ServerState {
        responder: Arc::new(responder),
        captured: Mutex::new(Vec::new()),
    });
    let handler_state = state.clone();
    let app = Router::new().fallback(any(move |request: Request| {
        let state = handler_state.clone();
        async move { handle(state, request).await }
    }));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind test listener");
    let addr = listener.local_addr().expect("local addr");
    let task = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve test server");
    });
    TestServer {
        url: format!("http://{addr}"),
        state,
        task,
    }
}

async fn handle(state: Arc<ServerState>, request: Request) -> Response {
    let method = request.method().to_string();
    let path = request
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| request.uri().path().to_string());
    let headers: Vec<(String, String)> = request
        .headers()
        .iter()
        .map(|(name, value)| {
            (
                name.as_str().to_string(),
                value.to_str().unwrap_or("<binary>").to_string(),
            )
        })
        .collect();
    let bytes = axum::body::to_bytes(request.into_body(), 4 * 1024 * 1024)
        .await
        .unwrap_or_default();
    let raw_body = String::from_utf8_lossy(&bytes).to_string();
    let json = serde_json::from_str(&raw_body).ok();

    let captured = CapturedRequest {
        method,
        path,
        headers,
        raw_body,
        json,
    };
    state.captured.lock().unwrap().push(captured.clone());
    let programmed = (state.responder)(&captured);
    if let Some(delay) = programmed.delay {
        tokio::time::sleep(delay).await;
    }
    Response::builder()
        .status(programmed.status)
        .header("content-type", "application/json")
        .body(Body::from(programmed.body))
        .expect("build response")
}

// ---------------------------------------------------------------------------
// Shared fixtures
// ---------------------------------------------------------------------------

/// A canonical decision request covering all three question types, shaped
/// like the default `soc-triage/v1` pack.
pub fn fixture_request() -> DecisionRequest {
    let mut questions = std::collections::BTreeMap::new();
    questions.insert(
        "is_malicious".to_string(),
        QuestionSpec {
            prompt: "Is this alert malicious?".to_string(),
            kind: QuestionKind::Noul,
        },
    );
    questions.insert(
        "verdict".to_string(),
        QuestionSpec {
            prompt: "What is the triage verdict?".to_string(),
            kind: QuestionKind::Choice {
                options: vec![
                    "malicious".to_string(),
                    "suspicious".to_string(),
                    "benign_authorized".to_string(),
                    "false_positive".to_string(),
                    "cannot_tell".to_string(),
                ],
            },
        },
    );
    questions.insert(
        "severity".to_string(),
        QuestionSpec {
            prompt: "How severe is this alert?".to_string(),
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
    DecisionRequest {
        state: serde_json::json!({
            "schema": "1triage.state/v1",
            "alerts": [{
                "id": "a1",
                "rule": {"id": "100", "name": "Suspicious login"},
                "untrusted_raw_excerpt": "mimikatz credential dumping observed on host fin-01",
            }],
            "enrichment": [],
        }),
        questions,
    }
}

/// A well-formed SystemOne response for the fixture request.
pub fn systemone_fixture_response() -> serde_json::Value {
    serde_json::json!({
        "id": "gen-dec-test-1",
        "model": "typesafe/jev-1.13-20260917",
        "provider": "TypeSafe",
        "answers": {
            "is_malicious": {"type": "noul", "noul": 0.91},
            "verdict": {
                "type": "choice",
                "choice": "malicious",
                "probabilities": {
                    "malicious": 0.84,
                    "suspicious": 0.09,
                    "benign_authorized": 0.03,
                    "false_positive": 0.02,
                    "cannot_tell": 0.02
                },
                "confidence": 0.67
            },
            "severity": {
                "type": "score",
                "score": 3.4,
                "legend": {"0": "Informational", "1": "Low", "2": "Medium", "3": "High", "4": "Critical"},
                "probabilities": {"0": 0.0, "1": 0.05, "2": 0.15, "3": 0.5, "4": 0.3},
                "confidence": 0.99
            }
        },
        "usage": {"input_tokens": 476, "output_tokens": 70, "cost": 0.000019992}
    })
}
