//! Elastic Security normalizer tests: nested alert documents, flattened
//! ECS-style documents, and rule-action bodies carrying multiple alerts.

use chrono::{DateTime, TimeZone, Utc};
use serde_json::Value;
use triage_core::EntityType;
use triage_ingest::{ElasticNormalizer, Normalizer};

fn ingest_time() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 1, 15, 9, 0, 0).unwrap()
}

fn fixture(name: &str) -> Value {
    let text = std::fs::read_to_string(format!(
        "{}/tests/fixtures/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .expect("fixture readable");
    serde_json::from_str(&text).expect("fixture is valid json")
}

fn normalize(payload: Value) -> Vec<triage_core::Alert> {
    ElasticNormalizer
        .normalize_at("tenant-1", payload, ingest_time())
        .expect("normalization succeeds")
}

fn has_entity(alert: &triage_core::Alert, kind: EntityType, value: &str) -> bool {
    alert
        .entities
        .iter()
        .any(|e| e.kind == kind && e.value == value)
}

#[test]
fn normalizes_nested_security_alert_document() {
    let alerts = normalize(fixture("elastic_alert.json"));
    assert_eq!(alerts.len(), 1);
    let alert = &alerts[0];

    assert_eq!(alert.id, "c4d6e1b0-9f1a-4c2b-b8d3-7e5f6a0b1c2d");
    assert_eq!(alert.source.siem, "elastic");
    assert_eq!(alert.rule.id, "aws-cloudtrail-credential-exfil");
    assert_eq!(
        alert.rule.name,
        "Unusual AWS API credential exfiltration attempt"
    );
    assert_eq!(alert.severity.as_deref(), Some("high"));

    // kibana.alert.original_time (event time) preferred over @timestamp
    assert_eq!(
        alert.time,
        Utc.with_ymd_and_hms(2026, 1, 15, 8, 0, 58).unwrap()
    );

    assert!(has_entity(
        alert,
        EntityType::Host,
        "ip-10-0-1-20.ec2.internal"
    ));
    assert!(has_entity(alert, EntityType::User, "aws-admin"));
    assert!(has_entity(alert, EntityType::Email, "admin@example.com"));
    assert!(has_entity(alert, EntityType::Ip, "203.0.113.5"));
    assert!(has_entity(alert, EntityType::Ip, "10.0.1.20"));
    assert!(has_entity(alert, EntityType::Process, "/usr/local/bin/aws"));
    assert!(has_entity(
        alert,
        EntityType::Hash,
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    ));
    assert!(has_entity(
        alert,
        EntityType::Url,
        "https://malicious.example.net/beacon"
    ));
}

#[test]
fn normalizes_flattened_dotted_key_documents() {
    let alerts = normalize(fixture("elastic_flattened.json"));
    assert_eq!(alerts.len(), 1);
    let alert = &alerts[0];

    assert_eq!(alert.id, "flat-abc-123");
    assert_eq!(alert.rule.id, "endpoint-lsass-dump");
    assert_eq!(alert.rule.name, "LSASS memory access by unsigned process");
    assert_eq!(alert.severity.as_deref(), Some("critical"));
    assert_eq!(
        alert.time,
        Utc.with_ymd_and_hms(2026, 1, 15, 10, 2, 0).unwrap(),
        "original_time preferred"
    );
    assert!(has_entity(alert, EntityType::Host, "ws-fin-044"));
    assert!(has_entity(alert, EntityType::User, "SYSTEM"));
    assert!(has_entity(
        alert,
        EntityType::Process,
        "C:\\Windows\\Temp\\psv.exe"
    ));
    assert!(has_entity(
        alert,
        EntityType::Hash,
        "b591a6d40bf420404a011733cfb7b190d62c65bf0bcda32b57b277d9ad9f146e"
    ));
    assert!(has_entity(alert, EntityType::Ip, "10.0.8.44"));
    assert!(has_entity(alert, EntityType::Ip, "10.0.8.1"));
}

#[test]
fn top_level_array_expands_to_multiple_alerts() {
    let one = fixture("elastic_flattened.json");
    let mut two = fixture("elastic_flattened.json");
    two["_id"] = Value::String("flat-def-456".into());
    let payload = Value::Array(vec![one, two]);
    let alerts = normalize(payload);
    assert_eq!(alerts.len(), 2);
    assert_eq!(alerts[0].id, "flat-abc-123");
    assert_eq!(alerts[1].id, "flat-def-456");
}

#[test]
fn alerts_array_in_rule_action_body_expands() {
    let mut first = fixture("elastic_flattened.json");
    first["_id"] = Value::String("batch-1".into());
    let mut second = fixture("elastic_flattened.json");
    second["_id"] = Value::String("batch-2".into());
    let payload = serde_json::json!({
        "alerts": [first, second],
        "rule": {"name": "batch wrapper should not win"}
    });
    let alerts = normalize(payload);
    assert_eq!(alerts.len(), 2);
    assert_eq!(alerts[0].id, "batch-1");
    assert_eq!(alerts[1].id, "batch-2");
}

#[test]
fn missing_id_falls_back_to_alert_uuid_then_hash() {
    let mut payload = fixture("elastic_alert.json");
    payload.as_object_mut().unwrap().remove("_id");
    let alerts = normalize(payload);
    assert_eq!(
        alerts[0].id, "d5e6f7a8-0000-1111-2222-333344445555",
        "kibana.alert.uuid is the fallback id"
    );
}

#[test]
fn non_object_non_array_payloads_error() {
    assert!(ElasticNormalizer
        .normalize_at("t", Value::Null, ingest_time())
        .is_err());
    assert!(ElasticNormalizer
        .normalize_at("t", serde_json::json!(42), ingest_time())
        .is_err());
}

#[test]
fn elastic_normalizer_source_name() {
    assert_eq!(ElasticNormalizer.source(), "elastic");
}
