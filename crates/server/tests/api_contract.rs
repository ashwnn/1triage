use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use serde_json::json;
use std::sync::Arc;
use tower::ServiceExt;
use triage_server::api::{app, AppState, SecurityConfig};
use triage_server::pipeline::{IngestOutcome, Pipeline, PipelineError};
use triage_server::store::Store;

#[derive(Debug)]
struct MockPipeline;

#[async_trait::async_trait]
impl Pipeline for MockPipeline {
    async fn submit(
        &self,
        tenant_id: &str,
        source: &str,
        payload: serde_json::Value,
    ) -> Result<IngestOutcome, PipelineError> {
        Ok(IngestOutcome {
            alert_ids: vec!["al_test".into()],
            case_ids: vec!["c_test".into()],
            duplicate: false,
            tenant_id: tenant_id.to_string(),
            source: source.to_string(),
            payload,
        })
    }
}

fn state(store: Store) -> AppState {
    AppState {
        store,
        pipeline: Arc::new(MockPipeline),
        security: SecurityConfig {
            public_base_url: "https://1triage.example".into(),
            require_auth: true,
        },
    }
}

async fn post(
    app: axum::Router,
    path: &str,
    token: Option<&str>,
    body: serde_json::Value,
) -> (StatusCode, serde_json::Value) {
    let mut req = Request::post(path)
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    if let Some(token) = token {
        req.headers_mut()
            .insert("authorization", format!("Bearer {token}").parse().unwrap());
    }
    let response = app.oneshot(req).await.unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    let json =
        serde_json::from_slice(&bytes).unwrap_or(json!({"raw": String::from_utf8_lossy(&bytes)}));
    (status, json)
}

#[tokio::test]
async fn admin_can_create_tenant_key_and_ingest_with_it() {
    let store = Store::open_memory().unwrap();
    store.create_tenant("bootstrap", "Bootstrap").unwrap();
    let admin = triage_server::auth::generate_api_key();
    store
        .create_api_key(
            "bootstrap",
            &triage_server::auth::hash_api_key(&admin),
            &["admin".into()],
            Some("admin"),
        )
        .unwrap();
    let app = app(state(store.clone()));

    let (status, created) = post(
        app.clone(),
        "/v1/admin/tenants/acme/keys",
        Some(&admin),
        json!({"name":"Acme","scopes":["ingest","mcp","signals"],"label":"wazuh-prod"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{created}");
    let plaintext = created["api_key"].as_str().unwrap();
    assert!(plaintext.starts_with("itg_"));

    let (status, ingest) = post(
        app,
        "/v1/ingest/wazuh",
        Some(plaintext),
        json!({"id":"one"}),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{ingest}");
    assert_eq!(ingest["alert_ids"][0], "al_test");
}

#[tokio::test]
async fn ingest_requires_valid_scoped_key() {
    let store = Store::open_memory().unwrap();
    store.create_tenant("acme", "Acme").unwrap();
    let key = triage_server::auth::generate_api_key();
    store
        .create_api_key(
            "acme",
            &triage_server::auth::hash_api_key(&key),
            &["signals".into()],
            None,
        )
        .unwrap();
    let app = app(state(store));
    let (status, _) = post(app.clone(), "/v1/ingest/wazuh", None, json!({})).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = post(app, "/v1/ingest/wazuh", Some(&key), json!({})).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn verdict_callback_requires_one_time_token_and_stores_verdict() {
    let store = Store::open_memory().unwrap();
    store.create_tenant("acme", "Acme").unwrap();
    let token = "callback-secret";
    let now = chrono::Utc::now();
    store
        .upsert_case(&triage_server::store::CaseRecord {
            id: "c_test".into(),
            tenant_id: "acme".into(),
            fingerprint: "fp".into(),
            created_at: now,
            updated_at: now,
            status: "open".into(),
            decision: None,
            state: None,
            payload: None,
            callback_token_hash: Some(triage_server::auth::hash_api_key(token)),
            callback_token_expires_at: Some(now + chrono::Duration::minutes(5)),
        })
        .unwrap();
    let app = app(state(store.clone()));

    let body = json!({"verdict":"malicious","confidence":0.9,"summary":"confirmed","recommended_actions":[]});
    let (status, _) = post(app.clone(), "/v1/cases/c_test/verdict", None, body.clone()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let req = Request::post("/v1/cases/c_test/verdict")
        .header("content-type", "application/json")
        .header("x-1triage-callback-token", token)
        .body(Body::from(body.to_string()))
        .unwrap();
    let response = app.clone().oneshot(req).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let verdicts = store.verdicts_for_case("acme", "c_test").unwrap();
    assert_eq!(verdicts.len(), 1);
    assert_eq!(verdicts[0].verdict, "malicious");
    let case = store.get_case("acme", "c_test").unwrap().unwrap();
    assert_eq!(case.status, "responded", "verdict must not be overwritten");
    assert!(case.callback_token_hash.is_none());

    let req = Request::post("/v1/cases/c_test/verdict")
        .header("content-type", "application/json")
        .header("x-1triage-callback-token", token)
        .body(Body::from(body.to_string()))
        .unwrap();
    let response = app.oneshot(req).await.unwrap();
    assert_eq!(
        response.status(),
        StatusCode::UNAUTHORIZED,
        "callback token is one-time"
    );
}

#[tokio::test]
async fn mcp_lists_tools_and_posts_verdict_with_mcp_key() {
    let store = Store::open_memory().unwrap();
    store.create_tenant("acme", "Acme").unwrap();
    let key = triage_server::auth::generate_api_key();
    store
        .create_api_key(
            "acme",
            &triage_server::auth::hash_api_key(&key),
            &["mcp".into()],
            None,
        )
        .unwrap();
    let now = chrono::Utc::now();
    store
        .upsert_case(&triage_server::store::CaseRecord {
            id: "c_test".into(),
            tenant_id: "acme".into(),
            fingerprint: "fp".into(),
            created_at: now,
            updated_at: now,
            status: "open".into(),
            decision: None,
            state: None,
            payload: None,
            callback_token_hash: None,
            callback_token_expires_at: None,
        })
        .unwrap();
    let app = app(state(store));

    let (status, tools) = post(
        app.clone(),
        "/mcp",
        Some(&key),
        json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(tools["result"]["tools"].as_array().unwrap().len() >= 5);

    let (status, result) = post(
        app,
        "/mcp",
        Some(&key),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"post_verdict","arguments":{"case_id":"c_test","verdict":"false_positive","confidence":0.8,"summary":"test","recommended_actions":[]}}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{result}");
    assert_eq!(result["result"]["ok"], true);
}
