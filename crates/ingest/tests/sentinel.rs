//! Sentinel incident normalizer tests: ARM-shaped incidents and flattened
//! Logic-App playbook payloads with alert expansion.

use chrono::{DateTime, TimeZone, Utc};
use serde_json::Value;
use triage_core::EntityType;
use triage_ingest::{Normalizer, SentinelNormalizer};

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
    SentinelNormalizer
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
fn normalizes_arm_shaped_incident() {
    let alerts = normalize(fixture("sentinel_incident.json"));
    assert_eq!(alerts.len(), 1);
    let alert = &alerts[0];

    assert_eq!(alert.id, "9f2f6b64-2e21-4e2a-9e60-1c300a9f6e21");
    assert_eq!(alert.source.siem, "sentinel");
    assert_eq!(
        alert.rule.name,
        "Unfamiliar sign-in properties followed by inbox rule creation"
    );
    assert_eq!(
        alert.rule.id, "sentinel-incident",
        "incidents without product detail use a stable constant rule identity"
    );
    assert_eq!(alert.severity.as_deref(), Some("high"));

    // workspace parsed out of the ARM resource id path
    assert_eq!(alert.source.workspace.as_deref(), Some("soc-prod"));

    // portal deep link surfaced
    let url = alert.source.url.as_deref().unwrap_or_default();
    assert!(url.contains("portal.azure.com"), "deep link: {url}");

    // 7-digit fractional seconds parse with sub-second precision preserved:
    // truncating fraction would lose correlation accuracy against other sources
    let expected = Utc.with_ymd_and_hms(2026, 1, 15, 7, 58, 12).unwrap()
        + chrono::Duration::nanoseconds(123_456_700);
    assert_eq!(alert.time, expected);

    // typed sentinel entities mapped
    assert!(has_entity(alert, EntityType::User, "j.doe@example.com"));
    assert!(has_entity(alert, EntityType::Ip, "198.51.100.23"));
    assert!(has_entity(alert, EntityType::Host, "vpn-gw-01.example.com"));
    assert!(has_entity(
        alert,
        EntityType::Url,
        "https://login.example-phish.net/auth"
    ));
    assert!(has_entity(
        alert,
        EntityType::Hash,
        "a591a6d40bf420404a011733cfb7b190d62c65bf0bcda32b57b277d9ad9f146e"
    ));

    // mitre techniques from additionalData
    assert!(alert.mitre.iter().any(|m| m == "T1078"));
    assert!(alert.mitre.iter().any(|m| m == "T1114"));

    // status and incident number retained
    let md = &alert.metadata;
    assert_eq!(
        md.get("sentinel.status").and_then(Value::as_str),
        Some("New")
    );
    assert_eq!(
        md.get("sentinel.incident_number").and_then(Value::as_i64),
        Some(421)
    );
}

#[test]
fn flattened_playbook_payload_expands_alerts_array() {
    let alerts = normalize(fixture("sentinel_playbook_flat.json"));
    assert_eq!(alerts.len(), 2, "one alert per entry in the alerts array");

    let first = &alerts[0];
    assert_eq!(
        first.id,
        "7a1b2c3d-0000-4e4f-aaaa-bbbbccccdddd/aa11bb22-cc33-4444-5555-666666666666"
    );
    assert_eq!(first.rule.name, "Impossible travel risk detection");
    assert_eq!(
        first.rule.id, "Microsoft Entra ID Protection",
        "rule identity is the detection type, not the per-incident GUID: \
         incident ids can never group repeat detections in dedupe or feedback"
    );
    assert_eq!(first.severity.as_deref(), Some("medium"));
    assert_eq!(
        first.time,
        Utc.with_ymd_and_hms(2026, 1, 15, 9, 10, 0).unwrap(),
        "per-alert timeGenerated preferred over incident creation time"
    );
    assert!(has_entity(first, EntityType::User, "a.smith@example.com"));
    assert!(has_entity(first, EntityType::Ip, "203.0.113.200"));

    let second = &alerts[1];
    assert!(has_entity(second, EntityType::Ip, "192.0.2.130"));
    assert_eq!(
        second.time,
        Utc.with_ymd_and_hms(2026, 1, 15, 9, 11, 0).unwrap()
    );

    // workspace from explicit flat fields; incident linkage in metadata
    assert_eq!(first.source.workspace.as_deref(), Some("soc-prod"));
    let md = &first.metadata;
    assert_eq!(
        md.get("sentinel.incident").and_then(Value::as_str),
        Some("7a1b2c3d-0000-4e4f-aaaa-bbbbccccdddd")
    );
    assert!(first
        .source
        .url
        .as_deref()
        .unwrap_or_default()
        .contains("portal.azure.com"));
}

#[test]
fn incident_without_entities_still_normalizes() {
    let payload = serde_json::json!({
        "properties": {
            "title": "Bare incident",
            "severity": "Low",
            "status": "New",
            "createdTimeUtc": "2026-01-15T00:00:00Z"
        }
    });
    let alerts = normalize(payload);
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].rule.name, "Bare incident");
    assert_eq!(alerts[0].severity.as_deref(), Some("low"));
    assert!(!alerts[0].id.is_empty(), "derived fallback id");
}

#[test]
fn empty_alerts_array_yields_single_incident_alert() {
    let payload = serde_json::json!({
        "incidentName": "abc",
        "title": "Empty alerts incident",
        "severity": "High",
        "alerts": []
    });
    let alerts = normalize(payload);
    assert_eq!(alerts.len(), 1);
}

#[test]
fn sentinel_normalizer_source_name() {
    assert_eq!(SentinelNormalizer.source(), "sentinel");
}
