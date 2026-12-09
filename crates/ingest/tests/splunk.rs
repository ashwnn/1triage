//! Splunk normalizer tests: custom alert action payloads and multi-row
//! results expansion.

use chrono::{DateTime, TimeZone, Utc};
use serde_json::Value;
use triage_core::EntityType;
use triage_ingest::{Normalizer, SplunkNormalizer};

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
    SplunkNormalizer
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
fn normalizes_single_result_alert_action_payload() {
    let alerts = normalize(fixture("splunk_alert_action.json"));
    assert_eq!(alerts.len(), 1);
    let alert = &alerts[0];

    assert_eq!(
        alert.id,
        "scheduler__soc-admin__search__RMD5f23a1b9c12d001_at_1768464000"
    );
    assert_eq!(alert.source.siem, "splunk");
    assert_eq!(alert.rule.id, "Excessive Failed Logins - Per Host");
    assert_eq!(alert.rule.name, "Excessive Failed Logins - Per Host");

    // result._time with -07:00 offset converted to UTC
    assert_eq!(
        alert.time,
        Utc.with_ymd_and_hms(2026, 1, 15, 15, 11, 0).unwrap()
    );

    assert!(has_entity(alert, EntityType::Host, "vpn-01.example.com"));
    assert!(has_entity(alert, EntityType::User, "m.smith"));
    assert!(has_entity(alert, EntityType::Ip, "192.0.2.88"));
    assert!(has_entity(alert, EntityType::Ip, "10.0.2.15"));
    assert!(has_entity(alert, EntityType::Process, "sshd"));
    assert!(has_entity(
        alert,
        EntityType::Hash,
        "a591a6d40bf420404a011733cfb7b190d62c65bf0bcda32b57b277d9ad9f146e"
    ));
    assert!(has_entity(
        alert,
        EntityType::Url,
        "http://c2.bad-example.net/gate.php"
    ));

    // splunk context metadata
    assert_eq!(alert.source.instance.as_deref(), Some("splunk-sh-01"));
    let link = alert.source.url.as_deref().unwrap_or_default();
    assert!(link.contains("splunk.example.com"), "results link: {link}");
    assert_eq!(
        alert.metadata.get("splunk.app").and_then(Value::as_str),
        Some("search")
    );
    assert_eq!(
        alert.metadata.get("splunk.owner").and_then(Value::as_str),
        Some("soc-admin")
    );
}

#[test]
fn session_key_is_stripped_before_raw_storage() {
    let alerts = normalize(fixture("splunk_alert_action.json"));
    let raw_text = serde_json::to_string(&alerts[0].raw).unwrap();
    assert!(
        !raw_text.contains("redacted-not-a-real-key"),
        "Splunk session keys are credentials and must never be retained"
    );
    assert_eq!(
        alerts[0]
            .metadata
            .get("splunk.session_key_stripped")
            .and_then(Value::as_bool),
        Some(true)
    );
}

#[test]
fn results_rows_expand_with_per_row_times() {
    let alerts = normalize(fixture("splunk_results_rows.json"));
    assert_eq!(alerts.len(), 3, "one alert per result row");

    let sid = "scheduler__soc-admin__search__RMD9a8b7c6d5e4f321_at_1768467600";
    assert_eq!(alerts[0].id, format!("{sid}/0"));
    assert_eq!(alerts[1].id, format!("{sid}/1"));
    assert_eq!(alerts[2].id, format!("{sid}/2"));

    // row 0: epoch seconds string
    assert_eq!(alerts[0].time.timestamp(), 1768467000);
    // row 1: ISO with offset -> 15:30 UTC
    assert_eq!(
        alerts[1].time,
        Utc.with_ymd_and_hms(2026, 1, 15, 15, 30, 0).unwrap()
    );
    // row 2: fractional epoch string
    assert_eq!(alerts[2].time.timestamp_millis(), 1768467060500);

    assert!(has_entity(&alerts[0], EntityType::Host, "ws-hr-011"));
    assert!(has_entity(
        &alerts[0],
        EntityType::Hash,
        "d41d8cd98f00b204e9800998ecf8427e"
    ));
    assert!(has_entity(
        &alerts[1],
        EntityType::Url,
        "https://evil-cdn.bad-example.net/payload.dll"
    ));
    assert!(has_entity(&alerts[2], EntityType::Ip, "203.0.113.99"));
    assert!(has_entity(
        &alerts[2],
        EntityType::Process,
        "powershell.exe"
    ));

    // every expanded alert retains the saved-search identity
    for alert in &alerts {
        assert_eq!(alert.rule.id, "Suspicious Process Execution - Batch");
    }
}

#[test]
fn missing_time_in_row_falls_back_to_ingest_time() {
    let mut payload = fixture("splunk_alert_action.json");
    payload["result"].as_object_mut().unwrap().remove("_time");
    let alerts = normalize(payload);
    assert_eq!(alerts[0].time, ingest_time());
    assert!(alerts[0]
        .metadata
        .get("normalization_warnings")
        .and_then(Value::as_array)
        .map(|w| !w.is_empty())
        .unwrap_or(false));
}

#[test]
fn splunk_normalizer_source_name() {
    assert_eq!(SplunkNormalizer.source(), "splunk");
}

#[test]
fn single_result_raw_retains_search_context() {
    // the evidentiary raw payload must let an investigator reconstruct which
    // saved search fired; a bare row without sid/search_name loses that
    let alerts = normalize(fixture("splunk_alert_action.json"));
    let raw = &alerts[0].raw;
    assert_eq!(
        raw.get("sid").and_then(Value::as_str),
        Some("scheduler__soc-admin__search__RMD5f23a1b9c12d001_at_1768464000"),
        "raw keeps the sid context"
    );
    assert_eq!(
        raw.get("search_name").and_then(Value::as_str),
        Some("Excessive Failed Logins - Per Host")
    );
    assert!(raw.get("result").is_some(), "row content present in raw");
    assert_eq!(
        raw.pointer("/result/host").and_then(Value::as_str),
        Some("vpn-01.example.com")
    );
}

#[test]
fn expanded_row_raw_pairs_row_with_context_without_sibling_rows() {
    let alerts = normalize(fixture("splunk_results_rows.json"));
    let raw = &alerts[0].raw;
    assert!(
        raw.get("sid").is_some(),
        "sid context present in expanded raw"
    );
    assert_eq!(
        raw.pointer("/result/host").and_then(Value::as_str),
        Some("WS-HR-011"),
        "the row itself is present with original casing preserved: \
         normalization applies to extracted entities, never to raw payloads"
    );
    assert!(
        raw.get("results").is_none() && raw.get("rows").is_none(),
        "sibling rows are not duplicated into every expanded raw"
    );
}
