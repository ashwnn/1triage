use axum::{
    body::Bytes,
    extract::{Path, Query, State},
    http::HeaderMap,
    routing::{get, post},
    Json, Router,
};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;
use triage_core::{Entity, EntityType};
use triage_enrich::adapters::{
    AbuseIpDbEnricher, CustomHttpConfig, CustomHttpEnricher, CustomHttpMethod, GreyNoiseEnricher,
    MispEnricher, VirusTotalEnricher,
};
use triage_enrich::{EgressClass, Enricher, EnrichmentTier};

type Hits = Arc<Mutex<Vec<HashMap<String, String>>>>;

#[tokio::test]
async fn transport_caps_bodies_and_never_propagates_response_text_or_follows_redirects() {
    use axum::http::StatusCode;
    use axum::response::Redirect;
    let app = Router::new()
        .route("/large", get(|| async { "x".repeat(2 * 1024 * 1024 + 1) }))
        .route(
            "/rate",
            get(|| async { (StatusCode::TOO_MANY_REQUESTS, "sensitive-marker") }),
        )
        .route("/redirect", get(|| async { Redirect::temporary("/large") }));
    let base = spawn_mock(app).await;
    let ip = Entity::new(EntityType::Ip, "8.8.8.8");
    for (path, expected) in [
        ("large", "response exceeds size limit"),
        ("rate", "http status 429"),
        ("redirect", "http status 307"),
    ] {
        let adapter = AbuseIpDbEnricher::new("test-key").with_endpoint(format!("{base}/{path}"));
        let error = adapter.enrich(&ip).await.unwrap_err().to_string();
        assert!(error.contains(expected), "{error}");
        assert!(!error.contains("sensitive-marker"));
    }
}

async fn spawn_mock(app: Router) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{addr}")
}

fn header_value(headers: &HeaderMap, name: &str) -> String {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_string()
}

async fn abuse_handler(
    State(hits): State<Hits>,
    Query(params): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Json<Value> {
    let mut hit = HashMap::new();
    hit.insert(
        "ip".into(),
        params.get("ipAddress").cloned().unwrap_or_default(),
    );
    hit.insert(
        "max_age".into(),
        params.get("maxAgeInDays").cloned().unwrap_or_default(),
    );
    hit.insert("key".into(), header_value(&headers, "key"));
    hit.insert("accept".into(), header_value(&headers, "accept"));
    hits.lock().unwrap().push(hit);
    Json(json!({
        "data": {
            "ipAddress": "198.51.100.7",
            "isPublic": true,
            "ipVersion": 4,
            "isWhitelisted": false,
            "abuseConfidenceScore": 91,
            "countryCode": "NL",
            "usageType": "Data Center/Web Hosting/Transit",
            "isp": "Example Hosting",
            "domain": "example-hosting.test",
            "totalReports": 17,
            "numDistinctUsers": 6,
            "lastReportedAt": "2024-01-02T03:04:05+00:00"
        }
    }))
}

#[tokio::test]
async fn abuseipdb_wire_shape_and_typed_parsing() {
    let hits: Hits = Arc::new(Mutex::new(vec![]));
    let app = Router::new()
        .route("/api/v2/check", get(abuse_handler))
        .with_state(hits.clone());
    let base = spawn_mock(app).await;
    let endpoint = format!("{base}/api/v2/check?ipAddress={{value}}&maxAgeInDays=90");
    let enricher = AbuseIpDbEnricher::new("test-key").with_endpoint(endpoint);

    let facts = enricher
        .enrich(&Entity::new(EntityType::Ip, "198.51.100.7"))
        .await
        .unwrap();

    assert!(facts
        .iter()
        .any(|fact| fact.key == "abuse_confidence_score" && fact.value == json!(91)));
    assert!(facts
        .iter()
        .any(|fact| fact.key == "abuse_confidence" && fact.value == json!(91)));
    assert!(facts
        .iter()
        .any(|fact| fact.key == "abuseipdb_total_reports" && fact.value == json!(17)));
    assert!(facts
        .iter()
        .any(|fact| fact.key == "abuseipdb_is_whitelisted" && fact.value == json!(false)));
    assert!(facts
        .iter()
        .any(|fact| fact.key == "country_code" && fact.value == json!("NL")));
    assert!(facts
        .iter()
        .any(|fact| fact.key == "isp" && fact.value == json!("Example Hosting")));
    assert!(facts.iter().all(|fact| fact.source == "abuseipdb"));
    assert!(facts.iter().all(|fact| fact.confidence.is_some()));

    let hits = hits.lock().unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0]["ip"], "198.51.100.7");
    assert_eq!(hits[0]["max_age"], "90");
    assert_eq!(hits[0]["key"], "test-key");
    assert!(hits[0]["accept"].contains("application/json"));
}

async fn greynoise_handler(
    State(hits): State<Hits>,
    Path(ip): Path<String>,
    headers: HeaderMap,
) -> Json<Value> {
    let mut hit = HashMap::new();
    hit.insert("ip".into(), ip);
    hit.insert("key".into(), header_value(&headers, "key"));
    hits.lock().unwrap().push(hit);
    Json(json!({
        "ip": "198.51.100.7",
        "noise": true,
        "riot": false,
        "classification": "malicious",
        "name": "APT Example",
        "link": "https://example.test/lookup",
        "last_seen": "2024-01-02",
        "message": "Success"
    }))
}

#[tokio::test]
async fn greynoise_wire_shape_and_typed_parsing() {
    let hits: Hits = Arc::new(Mutex::new(vec![]));
    let app = Router::new()
        .route("/v3/community/:ip", get(greynoise_handler))
        .with_state(hits.clone());
    let base = spawn_mock(app).await;
    let enricher =
        GreyNoiseEnricher::new("gn-key").with_endpoint(format!("{base}/v3/community/{{value}}"));

    let facts = enricher
        .enrich(&Entity::new(EntityType::Ip, "198.51.100.7"))
        .await
        .unwrap();

    assert!(facts
        .iter()
        .any(|fact| fact.key == "classification" && fact.value == json!("malicious")));
    assert!(facts
        .iter()
        .any(|fact| fact.key == "noise" && fact.value == json!(true)));
    assert!(facts
        .iter()
        .any(|fact| fact.key == "riot" && fact.value == json!(false)));
    assert!(facts
        .iter()
        .any(|fact| fact.key == "actor" && fact.value == json!("APT Example")));
    assert!(facts
        .iter()
        .any(|fact| fact.key == "last_seen" && fact.value == json!("2024-01-02")));

    let hits = hits.lock().unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0]["ip"], "198.51.100.7");
    assert_eq!(hits[0]["key"], "gn-key");
}

async fn virustotal_handler(
    State(hits): State<Hits>,
    Path(hash): Path<String>,
    headers: HeaderMap,
) -> Json<Value> {
    let mut hit = HashMap::new();
    hit.insert("hash".into(), hash);
    hit.insert("key".into(), header_value(&headers, "x-apikey"));
    hits.lock().unwrap().push(hit);
    Json(json!({
        "data": {
            "id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "type": "file",
            "attributes": {
                "meaningful_name": "evil.exe",
                "reputation": -42,
                "last_analysis_date": 1700000000,
                "last_analysis_stats": {
                    "harmless": 20,
                    "malicious": 12,
                    "suspicious": 1,
                    "undetected": 60,
                    "timeout": 0
                }
            }
        }
    }))
}

#[tokio::test]
async fn virustotal_hash_lookup_wire_shape_and_typed_parsing() {
    let hits: Hits = Arc::new(Mutex::new(vec![]));
    let app = Router::new()
        .route("/api/v3/files/:hash", get(virustotal_handler))
        .with_state(hits.clone());
    let base = spawn_mock(app).await;
    let hash = "a".repeat(64);
    let enricher = VirusTotalEnricher::new("vt-key")
        .with_endpoint_template(EntityType::Hash, format!("{base}/api/v3/files/{{value}}"));

    let facts = enricher
        .enrich(&Entity::new(EntityType::Hash, hash.clone()))
        .await
        .unwrap();

    assert!(facts
        .iter()
        .any(|fact| fact.key == "vt_malicious_votes" && fact.value == json!(12)));
    assert!(facts
        .iter()
        .any(|fact| fact.key == "vt_suspicious_votes" && fact.value == json!(1)));
    assert!(facts
        .iter()
        .any(|fact| fact.key == "vt_total_engines" && fact.value == json!(93)));
    assert!(facts.iter().any(|fact| {
        fact.key == "vt_detection_ratio"
            && fact.value.as_f64().unwrap() > 0.12
            && fact.value.as_f64().unwrap() < 0.14
    }));
    assert!(facts
        .iter()
        .any(|fact| fact.key == "vt_reputation" && fact.value == json!(-42)));
    assert!(facts
        .iter()
        .any(|fact| fact.key == "vt_meaningful_name" && fact.value == json!("evil.exe")));

    let hits = hits.lock().unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0]["hash"], hash);
    assert_eq!(hits[0]["key"], "vt-key");
}

async fn misp_handler(State(hits): State<Hits>, headers: HeaderMap, body: Bytes) -> Json<Value> {
    let body_json: Value = serde_json::from_slice(&body).unwrap();
    let mut hit = HashMap::new();
    hit.insert("body".into(), body_json.to_string());
    hit.insert(
        "authorization".into(),
        header_value(&headers, "authorization"),
    );
    hits.lock().unwrap().push(hit);
    Json(json!({
        "response": {
            "Attribute": [
                {
                    "id": "101",
                    "event_id": "11",
                    "category": "Network activity",
                    "type": "ip-dst",
                    "value": "198.51.100.7",
                    "comment": "known c2",
                    "timestamp": "1700000000",
                    "to_ids": true
                },
                {
                    "id": "102",
                    "event_id": "12",
                    "category": "Payload delivery",
                    "type": "ip-dst",
                    "value": "198.51.100.7",
                    "comment": "",
                    "timestamp": "1700000100",
                    "to_ids": true
                }
            ]
        }
    }))
}

#[tokio::test]
async fn misp_rest_search_wire_shape_and_typed_parsing() {
    let hits: Hits = Arc::new(Mutex::new(vec![]));
    let app = Router::new()
        .route("/attributes/restSearch", post(misp_handler))
        .with_state(hits.clone());
    let base = spawn_mock(app).await;
    let enricher = MispEnricher::new("misp-key", format!("{base}/attributes/restSearch"));

    let facts = enricher
        .enrich(&Entity::new(EntityType::Ip, "198.51.100.7"))
        .await
        .unwrap();

    assert!(facts
        .iter()
        .any(|fact| fact.key == "misp_match_count" && fact.value == json!(2)));
    assert!(facts
        .iter()
        .any(|fact| fact.key == "misp_event_ids" && fact.value == json!(["11", "12"])));
    assert!(facts.iter().any(|fact| {
        fact.key == "misp_categories"
            && fact.value == json!(["Network activity", "Payload delivery"])
    }));
    assert!(facts
        .iter()
        .any(|fact| fact.key == "misp_types" && fact.value == json!(["ip-dst"])));
    assert!(facts
        .iter()
        .any(|fact| fact.key == "misp_exact_match_count" && fact.value == json!(2)));

    let hits = hits.lock().unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0]["authorization"], "misp-key");
    let body: Value = serde_json::from_str(&hits[0]["body"]).unwrap();
    assert_eq!(body["value"], json!("198.51.100.7"));
    assert_eq!(body["returnFormat"], json!("json"));
}

async fn custom_get_handler(Path(value): Path<String>) -> Json<Value> {
    assert_eq!(value, "8.8.8.8");
    Json(json!({
        "data": {
            "score": 87,
            "nested": {"verdict": "suspicious"},
            "items": [{"kind": "scanner"}]
        }
    }))
}

#[tokio::test]
async fn custom_http_substitutes_value_and_extracts_dot_paths() {
    let app = Router::new().route("/lookup/:value", get(custom_get_handler));
    let base = spawn_mock(app).await;
    let mut response_paths = BTreeMap::new();
    response_paths.insert("score".to_string(), "data.score".to_string());
    response_paths.insert("verdict".to_string(), "data.nested.verdict".to_string());
    response_paths.insert("first_kind".to_string(), "data.items.0.kind".to_string());

    let enricher = CustomHttpEnricher::new(CustomHttpConfig {
        name: "custom".into(),
        method: CustomHttpMethod::Get,
        url_template: format!("{base}/lookup/") + "{{value}}",
        headers: BTreeMap::new(),
        body_template: None,
        response_paths,
        entity_types: vec![EntityType::Ip],
        tier: EnrichmentTier::Tier1,
        egress_class: EgressClass::External,
    })
    .unwrap();

    let facts = enricher
        .enrich(&Entity::new(EntityType::Ip, "8.8.8.8"))
        .await
        .unwrap();
    assert!(facts
        .iter()
        .any(|fact| fact.key == "score" && fact.value == json!(87)));
    assert!(facts
        .iter()
        .any(|fact| fact.key == "verdict" && fact.value == json!("suspicious")));
    assert!(facts
        .iter()
        .any(|fact| fact.key == "first_kind" && fact.value == json!("scanner")));
}

async fn custom_post_handler(body: Bytes) -> Json<Value> {
    let body: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(body["query"], json!("8.8.8.8"));
    Json(json!({"result": {"seen": true}}))
}

#[tokio::test]
async fn custom_http_post_body_template_uses_same_simple_substitution() {
    let app = Router::new().route("/lookup", post(custom_post_handler));
    let base = spawn_mock(app).await;
    let mut response_paths = BTreeMap::new();
    response_paths.insert("seen".to_string(), "result.seen".to_string());
    let enricher = CustomHttpEnricher::new(CustomHttpConfig {
        name: "custom-post".into(),
        method: CustomHttpMethod::Post,
        url_template: format!("{base}/lookup"),
        headers: BTreeMap::new(),
        body_template: Some(r#"{"query":"{{value}}"}"#.into()),
        response_paths,
        entity_types: vec![EntityType::Ip],
        tier: EnrichmentTier::Tier1,
        egress_class: EgressClass::External,
    })
    .unwrap();

    let facts = enricher
        .enrich(&Entity::new(EntityType::Ip, "8.8.8.8"))
        .await
        .unwrap();
    assert!(facts
        .iter()
        .any(|fact| fact.key == "seen" && fact.value == json!(true)));
}
