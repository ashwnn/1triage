//! Tests for the normalizer registry, envelope unwrapping, and cross-cutting
//! malformed payload behavior.

use chrono::{DateTime, TimeZone, Utc};
use serde_json::{json, Value};
use triage_ingest::{normalize_source, normalizer_for, unwrap_envelope};

fn ingest_time() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 1, 15, 9, 0, 0).unwrap()
}

#[test]
fn registry_covers_all_first_class_sources() {
    for source in [
        "wazuh",
        "sentinel",
        "elastic",
        "splunk",
        "opensearch",
        "graylog",
        "generic",
    ] {
        assert!(
            normalizer_for(source).is_some(),
            "missing builtin normalizer for {source}"
        );
    }
    assert!(
        normalizer_for("qradar").is_none(),
        "unknown sources are not registered"
    );
}

#[test]
fn normalize_source_dispatches_and_rejects_unknown() {
    let payload =
        json!({"id": "1", "timestamp": "2026-01-15T00:00:00Z", "rule": {"id": "r", "level": 3}});
    let alerts = normalize_source("t", "wazuh", payload, ingest_time()).expect("wazuh");
    assert_eq!(alerts[0].source.siem, "wazuh");

    let err =
        normalize_source("t", "not-a-siem", json!({}), ingest_time()).expect_err("unknown source");
    assert!(err.to_string().contains("not-a-siem"));
}

#[test]
fn envelope_unwrap_detects_ingest_envelopes_only() {
    let envelope = json!({
        "schema": "1triage.ingest/v1",
        "siem": "wazuh",
        "installation_id": "inst-1",
        "plugin": {"name": "1triage-wazuh", "version": "0.1.0", "kind": "integration-script"},
        "payload": {"alert": {"id": "inner"}},
        "transport": {"mechanism": "wazuh-custom-integration"}
    });
    let parts = unwrap_envelope(envelope);
    assert!(parts.is_envelope);
    assert_eq!(parts.inner, json!({"id": "inner"}));
    assert_eq!(parts.installation_id.as_deref(), Some("inst-1"));

    // payloads without the schema marker pass through untouched
    let plain = json!({"payload": {"x": 1}});
    let parts = unwrap_envelope(plain.clone());
    assert!(!parts.is_envelope);
    assert_eq!(parts.inner, plain);

    // payload key without alert wrapper is used directly
    let envelope = json!({
        "schema": "1triage.ingest/v1",
        "payload": {"id": "direct"}
    });
    let parts = unwrap_envelope(envelope);
    assert_eq!(parts.inner, json!({"id": "direct"}));
}

#[test]
fn every_normalizer_survives_malformed_input_without_panic() {
    let cases: Vec<Value> = vec![
        Value::Null,
        json!(42),
        json!("text"),
        json!([]),
        json!({}),
        json!({"rule": null, "timestamp": [], "agent": "string-not-object"}),
        json!({"schema": "1triage.ingest/v1", "payload": null}),
    ];
    for source in [
        "wazuh",
        "sentinel",
        "elastic",
        "splunk",
        "opensearch",
        "graylog",
    ] {
        let normalizer = normalizer_for(source).unwrap();
        for case in &cases {
            // must return Ok or Err, never panic
            let _ = normalizer.normalize_at("t", case.clone(), ingest_time());
        }
    }
}

#[test]
fn derived_fallback_ids_are_deterministic_per_content() {
    let payload = json!({"rule": {"id": "x"}, "timestamp": "2026-01-15T00:00:00Z"});
    let a = normalize_source("t", "wazuh", payload.clone(), ingest_time()).unwrap();
    let b = normalize_source("t", "wazuh", payload, ingest_time()).unwrap();
    assert_eq!(a[0].id, b[0].id, "content-derived ids are reproducible");
    assert!(
        a[0].id.starts_with("wazuh-"),
        "derived ids carry the source: {}",
        a[0].id
    );
}

#[test]
fn normalization_warnings_use_machine_readable_strings() {
    let payload = json!({"rule": {"id": "x"}});
    let alerts = normalize_source("t", "wazuh", payload, ingest_time()).unwrap();
    let warnings = alerts[0]
        .metadata
        .get("normalization_warnings")
        .and_then(Value::as_array)
        .expect("warnings array")
        .iter()
        .filter_map(Value::as_str)
        .collect::<Vec<_>>();
    assert!(
        warnings
            .iter()
            .any(|w| w.starts_with("time_missing") || w.starts_with("time_unparseable")),
        "warnings: {warnings:?}"
    );
}

#[test]
fn canonical_envelope_is_normalized_directly() {
    let payload = json!({
        "schema": "1triage.ingest/v1",
        "source": "elastic",
        "external_id": "canonical-1",
        "occurred_at": "2026-01-15T08:00:00Z",
        "title": "Canonical alert",
        "severity": "High",
        "url": "https://siem.example/alerts/canonical-1",
        "rule": {"id": "rule-1", "name": "Canonical rule", "mitre": {"techniques": ["T1078"]}},
        "entities": {"hosts": ["WS-01."], "ips": ["192.0.2.10"]},
        "raw": {"message": "untrusted raw"},
        "metadata": {"workspace": "soc-prod", "collector_host": "collector-1"}
    });
    let alerts = normalize_source("t", "elastic", payload, ingest_time()).unwrap();
    assert_eq!(alerts.len(), 1);
    let alert = &alerts[0];
    assert_eq!(alert.id, "canonical-1");
    assert_eq!(alert.rule.id, "rule-1");
    assert_eq!(alert.severity.as_deref(), Some("high"));
    assert_eq!(alert.source.workspace.as_deref(), Some("soc-prod"));
    assert!(alert.entities.iter().any(|e| e.value == "ws-01"));
    assert!(alert.mitre.iter().any(|m| m == "T1078"));
}
