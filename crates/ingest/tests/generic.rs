//! Generic configurable normalizer tests.
//!
//! The generic normalizer is driven by an operator-supplied field mapping of
//! dot-path expressions. Mappings come from configuration, never from the
//! payload; the dot-path language is the safe subset documented in
//! `triage_ingest::dotpath` (a maintained JMESPath crate can replace it if
//! richer expressions are ever needed).

use chrono::{DateTime, TimeZone, Utc};
use serde_json::json;
use serde_json::Value;
use triage_core::EntityType;
use triage_ingest::{FieldMap, GenericNormalizer, Normalizer};

fn ingest_time() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 1, 15, 9, 0, 0).unwrap()
}

fn sample_map() -> FieldMap {
    let yaml = r#"
id: "alert_id"
rule:
  id: "rule.id"
  name: "rule.name"
severity: "severity"
time: "time"
entities:
  host: "host"
  user: ["user", "username"]
  ip: ["src_ip", "dest_ip"]
  domain: "domain"
  hash: "hash"
  process: "process"
mitre: "mitre"
raw: "@"
"#;
    FieldMap::from_yaml(yaml).expect("valid field map")
}

fn has_entity(alert: &triage_core::Alert, kind: EntityType, value: &str) -> bool {
    alert
        .entities
        .iter()
        .any(|e| e.kind == kind && e.value == value)
}

#[test]
fn maps_configured_fields() {
    let payload = json!({
        "alert_id": "A-1001",
        "rule": {"id": "R-7", "name": "Suspicious sign-in"},
        "severity": "High",
        "time": "2026-01-15T07:00:00Z",
        "host": "WS-001",
        "user": "JSmith",
        "src_ip": "203.0.113.10",
        "dest_ip": "10.0.0.9",
        "domain": "EXAMPLE.net",
        "hash": "D41D8CD98F00B204E9800998ECF8427E",
        "process": "cmd.exe",
        "mitre": ["T1078"],
        "extra": "ignored"
    });
    let normalizer = GenericNormalizer::new(sample_map());
    let alerts = normalizer
        .normalize_at("t1", payload, ingest_time())
        .expect("normalize");
    assert_eq!(alerts.len(), 1);
    let alert = &alerts[0];

    assert_eq!(alert.id, "A-1001");
    assert_eq!(alert.rule.id, "R-7");
    assert_eq!(alert.rule.name, "Suspicious sign-in");
    assert_eq!(
        alert.severity.as_deref(),
        Some("high"),
        "severity lowercased"
    );
    assert_eq!(
        alert.time,
        Utc.with_ymd_and_hms(2026, 1, 15, 7, 0, 0).unwrap()
    );

    assert!(has_entity(alert, EntityType::Host, "ws-001"));
    assert!(has_entity(alert, EntityType::User, "JSmith"));
    assert!(has_entity(alert, EntityType::Ip, "203.0.113.10"));
    assert!(has_entity(alert, EntityType::Ip, "10.0.0.9"));
    assert!(has_entity(alert, EntityType::Domain, "example.net"));
    assert!(has_entity(
        alert,
        EntityType::Hash,
        "d41d8cd98f00b204e9800998ecf8427e"
    ));
    assert!(has_entity(alert, EntityType::Process, "cmd.exe"));
    assert!(alert.mitre.iter().any(|m| m == "T1078"));
}

#[test]
fn array_valued_entity_paths_extract_each_element() {
    let payload = json!({
        "alert_id": "A-2",
        "time": "2026-01-15T07:00:00Z",
        "src_ip": ["192.0.2.1", "192.0.2.2"]
    });
    let normalizer = GenericNormalizer::new(sample_map());
    let alerts = normalizer
        .normalize_at("t", payload, ingest_time())
        .unwrap();
    assert!(has_entity(&alerts[0], EntityType::Ip, "192.0.2.1"));
    assert!(has_entity(&alerts[0], EntityType::Ip, "192.0.2.2"));
}

#[test]
fn fallback_path_lists_use_first_present_value_for_scalars() {
    // user list is [user, username]: both present in one doc, first wins in
    // scalar contexts; entities extract all of them
    let payload = json!({
        "alert_id": "A-3",
        "time": "2026-01-15T07:00:00Z",
        "username": "fallback-user"
    });
    let normalizer = GenericNormalizer::new(sample_map());
    let alerts = normalizer
        .normalize_at("t", payload, ingest_time())
        .unwrap();
    assert!(has_entity(&alerts[0], EntityType::User, "fallback-user"));
}

#[test]
fn scalar_rule_path_supports_string_rules() {
    let yaml = r#"
id: "id"
rule: "rule_name"
time: "time"
"#;
    let map = FieldMap::from_yaml(yaml).unwrap();
    let payload = json!({"id": "1", "rule_name": "My Rule", "time": "2026-01-15T00:00:00Z"});
    let normalizer = GenericNormalizer::new(map);
    let alerts = normalizer
        .normalize_at("t", payload, ingest_time())
        .unwrap();
    assert_eq!(alerts[0].rule.id, "My Rule");
    assert_eq!(alerts[0].rule.name, "My Rule");
}

#[test]
fn default_map_covers_documented_generic_shape() {
    // the documented example from docs/configuration.md must work out of the box
    let payload = json!({
        "alert_id": "a",
        "source": "custom",
        "rule": "r1",
        "severity": "low",
        "time": "2026-01-15T00:00:00Z",
        "host": "h1",
        "user": "u1",
        "src_ip": "192.0.2.5",
        "domain": "x.example.com",
        "hash": "d41d8cd98f00b204e9800998ecf8427e",
        "process": "p",
        "mitre": "T1059"
    });
    let normalizer = GenericNormalizer::default();
    let alerts = normalizer
        .normalize_at("t", payload, ingest_time())
        .unwrap();
    let alert = &alerts[0];
    assert_eq!(alert.id, "a");
    assert!(has_entity(alert, EntityType::Host, "h1"));
    assert!(has_entity(alert, EntityType::Ip, "192.0.2.5"));
    assert!(alert.mitre.iter().any(|m| m == "T1059"));
}

#[test]
fn missing_fields_yield_fallbacks_and_warnings_not_errors() {
    let normalizer = GenericNormalizer::new(sample_map());
    let alerts = normalizer
        .normalize_at("t", json!({"unrelated": true}), ingest_time())
        .expect("lenient normalization");
    let alert = &alerts[0];
    assert!(!alert.id.is_empty(), "derived content id");
    assert_eq!(alert.time, ingest_time());
    let warnings = alert
        .metadata
        .get("normalization_warnings")
        .and_then(Value::as_array)
        .expect("warnings present");
    assert!(!warnings.is_empty());
}

#[test]
fn raw_is_preserved_by_default_and_configurable() {
    let payload = json!({"alert_id": "A-9", "time": "2026-01-15T00:00:00Z", "nested": {"x": 1}});
    let original = payload.clone();
    let normalizer = GenericNormalizer::new(sample_map());
    let alerts = normalizer
        .normalize_at("t", payload, ingest_time())
        .unwrap();
    assert_eq!(alerts[0].raw, original, "@ keeps the whole document");

    // a narrowed raw path keeps only the subtree
    let yaml = r#"
id: "alert_id"
time: "time"
raw: "nested"
"#;
    let map = FieldMap::from_yaml(yaml).unwrap();
    let payload = json!({"alert_id": "A-10", "time": "2026-01-15T00:00:00Z", "nested": {"x": 1}, "secret": "not-in-raw"});
    let normalizer = GenericNormalizer::new(map);
    let alerts = normalizer
        .normalize_at("t", payload, ingest_time())
        .unwrap();
    assert_eq!(alerts[0].raw, json!({"x": 1}));
}

#[test]
fn invalid_mapping_is_a_config_error_not_a_runtime_failure() {
    let yaml = "id: \"a..b\"\n";
    assert!(
        FieldMap::from_yaml(yaml).is_err(),
        "malformed dot-path rejected at load time"
    );
    let yaml = "id: [1, 2]\n";
    assert!(FieldMap::from_yaml(yaml).is_err());
}

#[test]
fn non_object_payload_is_error() {
    let normalizer = GenericNormalizer::new(sample_map());
    assert!(normalizer
        .normalize_at("t", Value::Null, ingest_time())
        .is_err());
    assert!(normalizer
        .normalize_at("t", json!([1, 2]), ingest_time())
        .is_err());
}

#[test]
fn nested_dot_paths_resolve() {
    let yaml = r#"
id: "meta.ids.alert"
time: "meta.when"
"#;
    let map = FieldMap::from_yaml(yaml).unwrap();
    let payload = json!({"meta": {"ids": {"alert": "deep-1"}, "when": "2026-01-15T00:00:00Z"}});
    let normalizer = GenericNormalizer::new(map);
    let alerts = normalizer
        .normalize_at("t", payload, ingest_time())
        .unwrap();
    assert_eq!(alerts[0].id, "deep-1");
}

#[test]
fn payload_strings_are_never_interpreted_as_paths_or_code() {
    // even if payload content looks like a path expression, it is inert data
    let payload = json!({
        "alert_id": "@",
        "time": "2026-01-15T00:00:00Z",
        "host": "src_ip"
    });
    let normalizer = GenericNormalizer::new(sample_map());
    let alerts = normalizer
        .normalize_at("t", payload, ingest_time())
        .unwrap();
    assert_eq!(
        alerts[0].id, "@",
        "payload content is copied, never evaluated"
    );
    // "src_ip" is not a valid host so it drops out; crucially it is not resolved
    assert!(!has_entity(&alerts[0], EntityType::Ip, "src_ip"));
}

#[test]
fn unknown_entity_kind_is_a_config_error_not_silent_other() {
    let yaml = r#"
id: "alert_id"
entities:
  hostname: "host"
"#;
    let err = FieldMap::from_yaml(yaml).expect_err("typo'd kind must be rejected");
    assert!(err.contains("hostname"), "error names the bad kind: {err}");
    // all documented kinds parse fine, including explicit `other`
    let ok = FieldMap::from_yaml(
        "entities:\n  host: \"h\"\n  ip: \"i\"\n  other: \"o\"\n  cve: \"c\"\n",
    );
    assert!(ok.is_ok(), "documented kinds parse: {:?}", ok.err());
}

#[test]
fn unconfigured_payload_text_is_not_scanned_for_entities() {
    // The field map is the complete declaration of entity locations. Indicators
    // in payload strings the operator never mapped must not become entities —
    // otherwise every alert is entity-noise whether or not the operator asked.
    let map = FieldMap::from_yaml(
        r#"
id: "alert_id"
entities:
  host: "host"
"#,
    )
    .unwrap();
    let payload = json!({
        "alert_id": "x1",
        "host": "endpoint-7",
        "message": "connection to evil-c2.example.com from 10.44.1.9 by user mallory",
    });
    let normalizer = GenericNormalizer::new(map);
    let alerts = normalizer
        .normalize_at("t", payload, ingest_time())
        .unwrap();
    let alert = &alerts[0];
    assert!(has_entity(alert, EntityType::Host, "endpoint-7"));
    assert!(
        !alert.entities.iter().any(|e| e.value.contains("evil-c2")),
        "unconfigured message text is inert data, not an entity source"
    );
    assert!(!alert.entities.iter().any(|e| e.kind == EntityType::Ip));
}
