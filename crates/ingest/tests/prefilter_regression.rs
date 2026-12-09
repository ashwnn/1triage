//! Regression tests for pre-filter correctness properties that production
//! triage depends on: dedupe must fire on *repeats* (same rule+entities,
//! different event instances), not just byte-identical alerts.

use chrono::{DateTime, TimeZone, Utc};
use serde_json::json;
use triage_core::{Alert, Entity, EntityType, RuleRef, Source};
use triage_ingest::{window_group_key, PreFilter, PreFilterDecision};

fn alert(secs: i64, raw_marker: &str) -> Alert {
    Alert {
        id: format!("a-{secs}-{raw_marker}"),
        tenant_id: "t".into(),
        source: Source {
            siem: "wazuh".into(),
            instance: None,
            workspace: None,
            url: None,
        },
        rule: RuleRef {
            id: "5712".into(),
            name: "brute force".into(),
            description: None,
        },
        severity: Some("high".into()),
        time: DateTime::from_timestamp(secs, 0).unwrap(),
        entities: vec![
            Entity::new(EntityType::User, "admin"),
            Entity::new(EntityType::Ip, "203.0.113.87"),
        ],
        mitre: vec![],
        raw: json!({"full_log": raw_marker}),
        metadata: Default::default(),
    }
}

#[test]
fn dedupe_fires_on_repeat_alerts_at_different_times() {
    // Two firings of the same rule with the same entities seconds apart are
    // duplicates for triage purposes even though raw text and timestamps
    // differ slightly. A fingerprint that includes raw or exact time can
    // never collapse these, which would defeat the pre-filter entirely.
    let filter = PreFilter::new().with_dedupe_ttl(300);
    let base = Utc
        .with_ymd_and_hms(2026, 1, 15, 10, 0, 0)
        .unwrap()
        .timestamp();
    let first = alert(base, "failed password attempt 1");
    let second = alert(base + 20, "failed password attempt 2");
    let third = alert(base + 40, "failed password attempt 3");

    assert_eq!(filter.evaluate(&first), PreFilterDecision::Keep);
    match filter.evaluate(&second) {
        PreFilterDecision::Drop(reason) => assert!(reason.contains("duplicate"), "{reason}"),
        other => panic!("repeat within window must dedupe, got {other:?}"),
    }
    match filter.evaluate(&third) {
        PreFilterDecision::Drop(reason) => assert!(reason.contains("duplicate"), "{reason}"),
        other => panic!("repeat within window must dedupe, got {other:?}"),
    }
}

#[test]
fn dedupe_does_not_fire_across_fingerprints() {
    let filter = PreFilter::new().with_dedupe_ttl(300);
    let base = Utc
        .with_ymd_and_hms(2026, 1, 15, 10, 0, 0)
        .unwrap()
        .timestamp();
    let mut other = alert(base + 10, "x");
    other.entities = vec![Entity::new(EntityType::User, "different-user")];
    assert_eq!(filter.evaluate(&alert(base, "x")), PreFilterDecision::Keep);
    assert_eq!(filter.evaluate(&other), PreFilterDecision::Keep);
}

#[test]
fn prefilter_is_shareable_across_threads() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<PreFilter>();
}

#[test]
fn window_group_key_is_bounded_and_content_free() {
    // grouping keys flow into logs/metrics and case ids; they must be compact
    // hashes, not concatenated entity plaintext
    let a = alert(1_000_000_000, "x");
    let key = window_group_key(&a, 900);
    assert!(key.len() <= 72, "key should be a compact hash: {key}");
    assert!(
        !key.contains("admin") && !key.contains("203.0.113.87"),
        "key must not embed entity plaintext: {key}"
    );
}
