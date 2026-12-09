//! HTTP API for hosted multi-tenant ingestion, cases, verdicts, signals, and health.

use crate::auth::{self, AuthContext};
use crate::pipeline::Pipeline;
use crate::store::{CaseRecord, NewVerdict, SignalRecord, Store};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Utc;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;
use uuid::Uuid;

/// Security-related server settings required by route handlers.
#[derive(Debug, Clone)]
pub struct SecurityConfig {
    /// Externally reachable base URL used in callbacks/context links.
    pub public_base_url: String,
    /// Whether API authentication is required. Should be true outside tests/dev.
    pub require_auth: bool,
}

/// Shared application state.
#[derive(Clone)]
pub struct AppState {
    /// Durable system of record.
    pub store: Store,
    /// Ingestion pipeline.
    pub pipeline: Arc<dyn Pipeline>,
    /// Security configuration.
    pub security: SecurityConfig,
}

impl std::fmt::Debug for AppState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppState").finish_non_exhaustive()
    }
}

/// Build the API router.
pub fn app(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/metrics", get(metrics))
        .route("/v1/ingest/generic", post(ingest_generic))
        .route("/v1/ingest/:source", post(ingest_source))
        .route("/v1/admin/tenants/:tenant/keys", post(create_tenant_key))
        .route("/v1/cases", get(list_cases))
        .route("/v1/cases/:id", get(get_case))
        .route("/v1/cases/:id/verdict", post(post_verdict_callback))
        .route("/v1/signals", post(post_signal))
        .route("/mcp", post(crate::mcp::handle_mcp))
        .with_state(state)
}

async fn healthz() -> Json<Value> {
    Json(json!({"ok": true}))
}

async fn readyz(State(state): State<AppState>) -> Json<Value> {
    Json(json!({"ok": true, "store": "sqlite", "pipeline": format!("{:?}", state.pipeline)}))
}

async fn metrics() -> (StatusCode, &'static str) {
    (
        StatusCode::OK,
        "# HELP 1triage_up Service availability\n# TYPE 1triage_up gauge\n1triage_up 1\n",
    )
}

async fn ingest_generic(
    state: State<AppState>,
    headers: HeaderMap,
    payload: Json<Value>,
) -> impl IntoResponse {
    ingest_inner(state, headers, "generic".to_string(), payload).await
}

async fn ingest_source(
    state: State<AppState>,
    headers: HeaderMap,
    Path(source): Path<String>,
    payload: Json<Value>,
) -> impl IntoResponse {
    ingest_inner(state, headers, source, payload).await
}

async fn ingest_inner(
    State(state): State<AppState>,
    headers: HeaderMap,
    source: String,
    Json(payload): Json<Value>,
) -> impl IntoResponse {
    let auth = match authenticate_configured(&state, &headers, "ingest") {
        Ok(auth) => auth,
        Err(response) => return response,
    };
    if !valid_source(&source) {
        return error_json(StatusCode::BAD_REQUEST, "invalid source name");
    }
    match state
        .pipeline
        .submit(&auth.tenant_id, &source, payload)
        .await
    {
        Ok(outcome) => (
            StatusCode::ACCEPTED,
            Json(json!({
                "accepted": true,
                "tenant_id": outcome.tenant_id,
                "source": outcome.source,
                "alert_ids": outcome.alert_ids,
                "case_ids": outcome.case_ids,
                "duplicate": outcome.duplicate,
            })),
        )
            .into_response(),
        Err(err) => error_json(StatusCode::UNPROCESSABLE_ENTITY, &err.to_string()),
    }
}

fn valid_source(source: &str) -> bool {
    !source.is_empty()
        && source.len() <= 64
        && source
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
}

#[derive(Debug, Deserialize)]
struct CreateTenantKeyRequest {
    name: Option<String>,
    scopes: Vec<String>,
    label: Option<String>,
}

async fn create_tenant_key(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(tenant): Path<String>,
    Json(request): Json<CreateTenantKeyRequest>,
) -> impl IntoResponse {
    if let Err(response) = authenticate_configured(&state, &headers, "admin") {
        return response;
    }
    if tenant.trim().is_empty()
        || tenant.len() > 128
        || !tenant
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return error_json(StatusCode::BAD_REQUEST, "invalid tenant id");
    }
    if request.scopes.is_empty() || request.scopes.iter().any(|scope| scope.trim().is_empty()) {
        return error_json(StatusCode::BAD_REQUEST, "scopes must be non-empty");
    }
    let tenant_name = request.name.as_deref().unwrap_or(&tenant);
    if let Err(err) = state.store.create_tenant(&tenant, tenant_name) {
        return error_json(StatusCode::INTERNAL_SERVER_ERROR, &err.to_string());
    }
    let plaintext = auth::generate_api_key();
    let hash = auth::hash_api_key(&plaintext);
    match state
        .store
        .create_api_key(&tenant, &hash, &request.scopes, request.label.as_deref())
    {
        Ok(record) => (
            StatusCode::OK,
            Json(json!({
                "tenant_id": tenant,
                "key_id": record.id,
                "api_key": plaintext,
                "scopes": record.scopes,
                "label": record.label,
                "warning": "Store this key now; 1triage stores only its SHA-256 hash.",
            })),
        )
            .into_response(),
        Err(err) => error_json(StatusCode::INTERNAL_SERVER_ERROR, &err.to_string()),
    }
}

#[derive(Debug, Deserialize)]
struct ListCasesQuery {
    limit: Option<usize>,
}

async fn list_cases(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<ListCasesQuery>,
) -> impl IntoResponse {
    let auth = match authenticate_any_configured(&state, &headers, &["mcp", "read"]) {
        Ok(auth) => auth,
        Err(response) => return response,
    };
    match state
        .store
        .list_open_cases(&auth.tenant_id, query.limit.unwrap_or(50).min(500))
    {
        Ok(cases) => {
            Json(json!({"cases": cases.iter().map(case_json).collect::<Vec<_>>()})).into_response()
        }
        Err(err) => error_json(StatusCode::INTERNAL_SERVER_ERROR, &err.to_string()),
    }
}

async fn get_case(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(case_id): Path<String>,
) -> impl IntoResponse {
    let auth = match authenticate_any_configured(&state, &headers, &["mcp", "read"]) {
        Ok(auth) => auth,
        Err(response) => return response,
    };
    match state.store.get_case(&auth.tenant_id, &case_id) {
        Ok(Some(case)) => Json(case_json(&case)).into_response(),
        Ok(None) => error_json(StatusCode::NOT_FOUND, "case not found"),
        Err(err) => error_json(StatusCode::INTERNAL_SERVER_ERROR, &err.to_string()),
    }
}

#[derive(Debug, Deserialize)]
struct VerdictRequest {
    verdict: String,
    confidence: Option<f64>,
    summary: String,
    #[serde(default)]
    recommended_actions: Vec<String>,
    #[serde(default)]
    callback_token: Option<String>,
}

async fn post_verdict_callback(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(case_id): Path<String>,
    Json(request): Json<VerdictRequest>,
) -> impl IntoResponse {
    let header_token = headers
        .get("x-1triage-callback-token")
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);
    let token = header_token.or(request.callback_token.clone());
    let Some(token) = token else {
        return error_json(StatusCode::UNAUTHORIZED, "callback token required");
    };
    let tenant = match tenant_for_case(&state.store, &case_id) {
        Ok(Some(tenant)) => tenant,
        Ok(None) => return error_json(StatusCode::NOT_FOUND, "case not found"),
        Err(err) => return error_json(StatusCode::INTERNAL_SERVER_ERROR, &err.to_string()),
    };
    let Some(case) = state.store.get_case(&tenant, &case_id).ok().flatten() else {
        return error_json(StatusCode::NOT_FOUND, "case not found");
    };
    let valid = case.callback_token_hash.as_deref() == Some(auth::hash_api_key(&token).as_str())
        && case
            .callback_token_expires_at
            .is_some_and(|expires| expires > Utc::now());
    if !valid {
        return error_json(
            StatusCode::UNAUTHORIZED,
            "invalid or expired callback token",
        );
    }
    let verdict = NewVerdict {
        tenant_id: tenant.clone(),
        case_id: case_id.clone(),
        verdict: request.verdict,
        confidence: request.confidence,
        summary: request.summary,
        recommended_actions: request.recommended_actions,
        actor: Some("callback".to_string()),
    };
    match state.store.add_verdict(&verdict) {
        Ok(record) => {
            if let Err(err) = state.store.consume_callback_token(&tenant, &case_id) {
                return error_json(StatusCode::INTERNAL_SERVER_ERROR, &err.to_string());
            }
            Json(json!({"ok": true, "verdict_id": record.id})).into_response()
        }
        Err(err) => error_json(StatusCode::UNPROCESSABLE_ENTITY, &err.to_string()),
    }
}

fn tenant_for_case(store: &Store, case_id: &str) -> crate::store::Result<Option<String>> {
    // SQLite lookups are tenant-scoped by design. This narrow helper supports callback
    // resolution before tenant authentication; the token remains scoped to one case.
    let conn_tenants = store.list_tenants()?;
    for tenant in conn_tenants {
        if store.get_case(&tenant, case_id)?.is_some() {
            return Ok(Some(tenant));
        }
    }
    Ok(None)
}

#[derive(Debug, Deserialize)]
struct SignalRequest {
    entity_type: String,
    entity: String,
    key: String,
    value: Value,
    source: Option<String>,
    starts_at: Option<chrono::DateTime<Utc>>,
    ends_at: Option<chrono::DateTime<Utc>>,
}

async fn post_signal(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<SignalRequest>,
) -> impl IntoResponse {
    let auth = match authenticate_configured(&state, &headers, "signals") {
        Ok(auth) => auth,
        Err(response) => return response,
    };
    let signal = SignalRecord {
        id: format!("s_{}", Uuid::new_v4().simple()),
        tenant_id: auth.tenant_id,
        entity_type: request.entity_type,
        entity: request.entity,
        key: request.key,
        value: request.value,
        source: request.source.unwrap_or_else(|| "api".to_string()),
        starts_at: request.starts_at,
        ends_at: request.ends_at,
        created_at: Utc::now(),
    };
    match state.store.add_signal(&signal) {
        Ok(()) => (
            StatusCode::ACCEPTED,
            Json(json!({"accepted": true, "id": signal.id})),
        )
            .into_response(),
        Err(err) => error_json(StatusCode::UNPROCESSABLE_ENTITY, &err.to_string()),
    }
}

pub(crate) fn case_json(case: &CaseRecord) -> Value {
    // Defense in depth: never serialize a callback credential through case
    // reads, including rows written by older versions. Delivery payloads in
    // the outbox are separate and are not exposed by this API.
    let mut payload = case.payload.clone();
    if let Some(object) = payload.as_mut().and_then(Value::as_object_mut) {
        if object.remove("callback_token").is_some() {
            object.insert("callback_token_present".into(), Value::Bool(true));
        }
    }
    json!({
        "id": case.id,
        "tenant_id": case.tenant_id,
        "fingerprint": case.fingerprint,
        "created_at": case.created_at.to_rfc3339(),
        "updated_at": case.updated_at.to_rfc3339(),
        "status": case.status,
        "decision": case.decision,
        "state": case.state,
        "payload": payload,
    })
}

pub(crate) fn authenticate_configured(
    state: &AppState,
    headers: &HeaderMap,
    scope: &str,
) -> Result<AuthContext, axum::response::Response> {
    authenticate_any_configured(state, headers, &[scope])
}

pub(crate) fn authenticate_any_configured(
    state: &AppState,
    headers: &HeaderMap,
    scopes: &[&str],
) -> Result<AuthContext, axum::response::Response> {
    if !state.security.require_auth {
        return Ok(AuthContext {
            tenant_id: "dev".into(),
            key_id: "dev".into(),
            scopes: vec!["admin".into()],
            label: Some("insecure-dev".into()),
        });
    }
    auth::authenticate_any(&state.store, headers, scopes)
        .map_err(|status| error_json(status, auth_error_message(status)))
}

fn auth_error_message(status: StatusCode) -> &'static str {
    if status == StatusCode::FORBIDDEN {
        "api key lacks required scope"
    } else {
        "valid bearer token required"
    }
}

pub(crate) fn error_json(status: StatusCode, message: &str) -> axum::response::Response {
    (status, Json(json!({"error": message}))).into_response()
}
