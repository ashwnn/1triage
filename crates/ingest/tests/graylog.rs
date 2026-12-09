//! Graylog HTTP notification payload tests.

use chrono::{DateTime, TimeZone, Utc};
use serde_json::Value;
use triage_core::EntityType;
use triage_ingest::{GraylogNormalizer, Normalizer};

fn ingest_time() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 1, 15, 16, 0, 0).unwrap()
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
    GraylogNormalizer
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
fn normalizes_http_notification_payload() {
    let alerts = normalize(fixture("graylog_event.json"));
    assert_eq!(alerts.len(), 1);
    let alert = &alerts[0];

    assert_eq!(alert.id, "01JEXAMPLEKQM2V8CAQR32VJBKTA");
    assert_eq!(alert.source.siem, "graylog");
    assert_eq!(alert.rule.id, "684f3c2a1b9d5e0011223344");
    assert_eq!(alert.rule.name, "Excessive authentication failures");
    assert_eq!(
        alert.rule.description.as_deref(),
        Some("More than 20 failed logins within 5 minutes on one host")
    );

    // priority 3 -> high
    assert_eq!(alert.severity.as_deref(), Some("high"));

    assert_eq!(
        alert.time,
        Utc.with_ymd_and_hms(2026, 1, 15, 15, 20, 0).unwrap()
    );

    // entities from event.fields plus the group-by key
    assert!(has_entity(alert, EntityType::Host, "vpn-01.example.com"));
    assert!(has_entity(alert, EntityType::User, "backup-agent"));
    assert!(has_entity(alert, EntityType::Ip, "198.51.100.77"));
    assert!(has_entity(alert, EntityType::Process, "sshd"));

    // the graylog server itself is the instance, not a host entity
    assert_eq!(
        alert.source.instance.as_deref(),
        Some("graylog-01.example.com")
    );
    assert!(
        !has_entity(alert, EntityType::Host, "graylog-01.example.com"),
        "the graylog server is not the event host"
    );

    // the duplicated ip inside the message text stays deduplicated
    let ip_count = alert
        .entities
        .iter()
        .filter(|e| e.kind == EntityType::Ip && e.value == "198.51.100.77")
        .count();
    assert_eq!(ip_count, 1);

    let md = &alert.metadata;
    assert_eq!(
        md.get("graylog.event_definition_type")
            .and_then(Value::as_str),
        Some("aggregation-v1")
    );
    assert_eq!(
        md.get("graylog.backlog_count").and_then(Value::as_i64),
        Some(1)
    );
}

#[test]
fn graylog_priority_mapping() {
    for (priority, expected) in [(1, "low"), (2, "medium"), (3, "high"), (4, "critical")] {
        let payload = serde_json::json!({
            "event_definition_id": "d",
            "event_definition_title": "t",
            "event": {"id": "e", "priority": priority, "timestamp": "2026-01-15T00:00:00Z"}
        });
        let alerts = normalize(payload);
        assert_eq!(
            alerts[0].severity.as_deref(),
            Some(expected),
            "priority {priority} -> {expected}"
        );
    }
}

#[test]
fn missing_event_object_is_unusable() {
    let err = GraylogNormalizer
        .normalize_at("t", serde_json::json!({"unexpected": true}), ingest_time())
        .expect_err("graylog payload without event object has no alert content");
    assert!(err.to_string().contains("event"), "{err}");
}

#[test]
fn graylog_normalizer_source_name() {
    assert_eq!(GraylogNormalizer.source(), "graylog");
}
