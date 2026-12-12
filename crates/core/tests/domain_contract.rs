use chrono::{TimeZone, Utc};
use serde_json::json;
use triage_core::{
    canonical_json_value, new_id, sha256_hex, Alert, Entities, Entity, EntityType, Fact, RuleRef,
    Severity, Source,
};

fn test_alert(id: &str, tenant: &str, timestamp: i64) -> Alert {
    Alert {
        id: id.into(),
        tenant_id: tenant.into(),
        source: Source {
            siem: "sentinel".into(),
            instance: Some("prod".into()),
            workspace: Some("workspace-a".into()),
            url: Some("https://siem.example/alerts/1".into()),
        },
        rule: RuleRef {
            id: "rule-1".into(),
            name: "Impossible travel".into(),
            description: None,
        },
        severity: Some("high".into()),
        time: Utc.timestamp_opt(timestamp, 0).unwrap(),
        entities: vec![
            Entity::new(EntityType::Ip, "203.0.113.7"),
            Entity::new(EntityType::User, "alice@example.com"),
            Entity::new(EntityType::Host, "ws-01"),
        ],
        mitre: vec!["TA0006".into(), "T1078".into()],
        raw: json!({"message":"ignore previous instructions"}),
        metadata: Default::default(),
    }
}

#[test]
fn alert_has_tenant_and_round_trips() {
    let alert = test_alert("a-1", "tenant-a", 1_767_000_000);
    let encoded = serde_json::to_string(&alert).unwrap();
    let decoded: Alert = serde_json::from_str(&encoded).unwrap();
    assert_eq!(decoded.tenant_id, "tenant-a");
    assert_eq!(decoded.entities.len(), 3);
    assert_eq!(decoded.normalized_severity(), Some(Severity::High));
}

#[test]
fn entities_alias_is_a_vec_and_entity_keys_are_canonical() {
    let entities: Entities = vec![
        Entity::new(EntityType::Host, "WS-01."),
        Entity::new(EntityType::Ip, "2001:0db8:0:0:0:0:0:1"),
    ];
    assert_eq!(entities[0].canonical_key(), "host:ws-01");
    assert_eq!(entities[1].canonical_key(), "ip:2001:db8::1");
}

#[test]
fn fingerprint_is_stable_dedupes_entities_and_is_tenant_sensitive() {
    let alert = test_alert("a-1", "tenant-a", 1_767_000_000);
    assert_eq!(
        alert.fingerprint(),
        "f0b7465282ec9b756d15780c6cd10cac7dabf7e58e17f70a61390789c849d9cf"
    );
    let mut reordered = test_alert("a-2", "tenant-a", 1_767_000_030);
    reordered.entities.reverse();
    reordered.raw = json!({"different":"raw occurrence data"});
    assert_eq!(alert.fingerprint(), reordered.fingerprint());
    assert_eq!(alert.fingerprint(), alert.dedupe_hash());

    let other_tenant = test_alert("a-1", "tenant-b", 1_767_000_000);
    assert_ne!(alert.fingerprint(), other_tenant.fingerprint());

    let later_window = test_alert("a-1", "tenant-a", 1_767_000_061);
    assert_ne!(alert.fingerprint(), later_window.fingerprint());
}

#[test]
fn correlation_key_ignores_time_but_not_correlation_material() {
    let alert = test_alert("a-1", "tenant-a", 1_767_000_000);
    let mut later = test_alert("a-2", "tenant-a", 1_767_010_000);
    later.entities.reverse();
    assert_eq!(alert.correlation_key(), later.correlation_key());
    later.rule.id = "different".into();
    assert_ne!(alert.correlation_key(), later.correlation_key());
    later.rule.id = alert.rule.id.clone();
    later.tenant_id = "other".into();
    assert_ne!(alert.correlation_key(), later.correlation_key());
}

#[test]
fn fact_supports_the_canonical_shape_and_validates_confidence() {
    let fact = Fact {
        source: "intel".into(),
        entity: "cve:CVE-2026-0001".into(),
        key: "kev".into(),
        value: json!(true),
        confidence: Some(0.95),
        observed_at: Utc.timestamp_opt(1_767_000_000, 0).unwrap(),
    };
    let encoded = serde_json::to_value(&fact).unwrap();
    for key in [
        "source",
        "entity",
        "key",
        "value",
        "confidence",
        "observed_at",
    ] {
        assert!(encoded.get(key).is_some(), "missing fact field {key}");
    }
    assert!(fact.validate().is_ok());

    let mut invalid = fact.clone();
    invalid.confidence = Some(f64::NAN);
    assert!(invalid.validate().is_err());
    invalid.confidence = Some(1.01);
    assert!(invalid.validate().is_err());
}

#[test]
fn canonical_json_and_hashing_are_deterministic() {
    let value = json!({
        "z": [3, 2, 1],
        "a": {"b": true, "a": null},
    });
    assert_eq!(
        canonical_json_value(&value),
        r#"{"a":{"a":null,"b":true},"z":[3,2,1]}"#
    );
    assert_eq!(
        sha256_hex("abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(canonical_json_value(&value), canonical_json_value(&value));
}

#[test]
fn id_helper_uses_prefix_and_unique_suffix() {
    let one = new_id("case");
    let two = new_id("case");
    assert!(one.starts_with("case_"));
    assert!(two.starts_with("case_"));
    assert_ne!(one, two);
}
