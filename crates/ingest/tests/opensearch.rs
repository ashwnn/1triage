//! OpenSearch Security Analytics detector notification tests.

use chrono::{DateTime, TimeZone, Utc};
use serde_json::Value;
use triage_core::EntityType;
use triage_ingest::{Normalizer, OpenSearchNormalizer};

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
    OpenSearchNormalizer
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
fn detector_notification_expands_findings() {
    let alerts = normalize(fixture("opensearch_detector.json"));
    assert_eq!(alerts.len(), 2, "one alert per finding");

    let first = &alerts[0];
    assert_eq!(first.id, "f8f1e2d3-c4b5-a697-8877-665544332211");
    assert_eq!(first.source.siem, "opensearch");
    assert_eq!(first.rule.id, "sigma-lsass-access");
    assert_eq!(first.rule.name, "LSASS memory read by unsigned binary");
    // finding rule severity wins over trigger band
    assert_eq!(first.severity.as_deref(), Some("high"));
    // epoch-millis finding timestamp
    assert_eq!(first.time.timestamp_millis(), 1768496400000);

    assert!(has_entity(first, EntityType::Host, "ws-fin-021"));
    assert!(has_entity(first, EntityType::User, "SYSTEM"));
    assert!(has_entity(first, EntityType::Ip, "10.0.9.21"));
    assert!(has_entity(first, EntityType::Process, "procdump64.exe"));
    assert!(has_entity(
        first,
        EntityType::Hash,
        "c591a6d40bf420404a011733cfb7b190d62c65bf0bcda32b57b277d9ad9f146e"
    ));

    // sigma attack tags mapped to MITRE technique ids
    assert!(
        first.mitre.iter().any(|m| m == "T1003"),
        "mitre: {:?}",
        first.mitre
    );

    // detector/trigger provenance in metadata
    let md = &first.metadata;
    assert_eq!(
        md.get("opensearch.detector").and_then(Value::as_str),
        Some("Windows credential access detector")
    );
    assert_eq!(
        md.get("opensearch.detector_id").and_then(Value::as_str),
        Some("d3b1a2c4-e5f6-7890-abcd-ef1234567890")
    );
    assert_eq!(
        md.get("opensearch.trigger").and_then(Value::as_str),
        Some("high-severity credential access trigger")
    );

    let second = &alerts[1];
    assert_eq!(second.severity.as_deref(), Some("critical"));
    assert!(has_entity(second, EntityType::Ip, "203.0.113.66"));
}

#[test]
fn trigger_severity_band_mapping_is_inverted_scale() {
    // opensearch trigger severity 1 is highest, 5 is lowest
    for (band, expected) in [
        ("1", "critical"),
        ("2", "high"),
        ("3", "medium"),
        ("4", "low"),
        ("5", "informational"),
    ] {
        let payload = serde_json::json!({
            "detector": {"id": "d", "name": "det"},
            "trigger": {"id": "t", "name": "trig", "severity": band},
            "findings": []
        });
        let alerts = normalize(payload);
        assert_eq!(
            alerts.len(),
            1,
            "empty findings produce one detector-level alert"
        );
        assert_eq!(
            alerts[0].severity.as_deref(),
            Some(expected),
            "band {band} should map to {expected}"
        );
    }
}

#[test]
fn detector_level_alert_without_findings() {
    let payload = serde_json::json!({
        "detector": {"id": "d-1", "name": "network detector"},
        "trigger": {"id": "t-1", "name": "any finding", "severity": "2"},
        "period_end": "2026-01-15T15:05:00Z"
    });
    let alerts = normalize(payload);
    assert_eq!(alerts.len(), 1);
    let alert = &alerts[0];
    assert!(!alert.id.is_empty());
    assert_eq!(alert.rule.name, "network detector");
    assert_eq!(
        alert.time,
        Utc.with_ymd_and_hms(2026, 1, 15, 15, 5, 0).unwrap()
    );
}

#[test]
fn opensearch_normalizer_source_name() {
    assert_eq!(OpenSearchNormalizer.source(), "opensearch");
}
