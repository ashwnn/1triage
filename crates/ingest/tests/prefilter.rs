//! Pre-filter tests: fingerprint dedupe, time-window grouping, allow/suppress
//! matching, and deterministic hash-based sampling.

use chrono::{DateTime, Duration, TimeZone, Utc};
use serde_json::json;
use triage_core::{Alert, Entity, EntityType, RuleRef, Source};
use triage_ingest::{
    window_group_key, DedupeCache, ListAction, MatchEntry, MatchList, PreFilter, PreFilterDecision,
    Sampler,
};

fn alert_at(secs: i64, user: &str, ip: &str) -> Alert {
    Alert {
        id: format!("a-{secs}"),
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
            Entity::new(EntityType::User, user),
            Entity::new(EntityType::Ip, ip),
        ],
        mitre: vec![],
        raw: json!({}),
        metadata: Default::default(),
    }
}

#[test]
fn dedupe_cache_flags_repeats_within_ttl() {
    let mut cache = DedupeCache::new(Duration::minutes(5).num_seconds(), 1024);
    let t0 = Utc.with_ymd_and_hms(2026, 1, 15, 10, 0, 0).unwrap();
    assert!(
        !cache.check_and_insert("fp-1", t0),
        "first sighting is not a duplicate"
    );
    assert!(cache.check_and_insert("fp-1", t0 + Duration::minutes(2)));
    assert!(!cache.check_and_insert("fp-2", t0 + Duration::minutes(2)));
}

#[test]
fn dedupe_cache_expires_after_ttl() {
    let mut cache = DedupeCache::new(300, 1024);
    let t0 = Utc.with_ymd_and_hms(2026, 1, 15, 10, 0, 0).unwrap();
    assert!(!cache.check_and_insert("fp-1", t0));
    assert!(
        !cache.check_and_insert("fp-1", t0 + Duration::seconds(301)),
        "expired fingerprints are fresh again"
    );
}

#[test]
fn dedupe_cache_capacity_evicts_oldest() {
    let mut cache = DedupeCache::new(3600, 2);
    let t0 = Utc.with_ymd_and_hms(2026, 1, 15, 10, 0, 0).unwrap();
    cache.check_and_insert("fp-1", t0);
    cache.check_and_insert("fp-2", t0);
    cache.check_and_insert("fp-3", t0); // evicts fp-1
    assert!(cache.check_and_insert("fp-2", t0), "newer entries survive");
    assert!(
        !cache.check_and_insert("fp-1", t0),
        "evicted entry is no longer known"
    );
}

#[test]
fn window_group_key_collapses_alerts_in_same_window() {
    let a = alert_at(1_000_000_100, "u1", "192.0.2.1");
    let b = alert_at(1_000_000_500, "u1", "192.0.2.1");
    // 15 minute window: both inside 1_000_000_000..1_000_000_900
    assert_eq!(window_group_key(&a, 900), window_group_key(&b, 900));

    let c = alert_at(1_000_000_901, "u1", "192.0.2.1");
    assert_ne!(window_group_key(&a, 900), window_group_key(&c, 900));

    // different entities -> different group even in same window
    let d = alert_at(1_000_000_100, "u2", "192.0.2.1");
    assert_ne!(window_group_key(&a, 900), window_group_key(&d, 900));

    // deterministic
    assert_eq!(window_group_key(&a, 900), window_group_key(&a, 900));
}

#[test]
fn match_list_matches_rule_entity_and_severity() {
    let list = MatchList::new(
        ListAction::Suppress,
        vec![
            MatchEntry::new().with_rule_id("5712"),
            MatchEntry::new().with_rule_regex("(?i).*test.*"),
            MatchEntry::new().with_entity(EntityType::Ip, "192.0.2.99"),
            MatchEntry::new().with_severity("informational"),
        ],
    );
    let a = alert_at(1_000_000_000, "u1", "192.0.2.1");
    assert!(list.matches(&a).is_some(), "rule id 5712 matches");

    let mut b = alert_at(1_000_000_000, "u1", "192.0.2.1");
    b.rule.id = "x".into();
    b.rule.name = "Test rule firing".into();
    assert!(list.matches(&b).is_some(), "rule regex matches name");

    let mut c = alert_at(1_000_000_000, "u1", "192.0.2.1");
    c.rule.id = "y".into();
    c.rule.name = "unrelated".into();
    c.entities.push(Entity::new(EntityType::Ip, "192.0.2.99"));
    assert!(list.matches(&c).is_some(), "entity match");

    let mut d = alert_at(1_000_000_000, "u1", "192.0.2.1");
    d.rule.id = "z".into();
    d.rule.name = "unrelated".into();
    d.severity = Some("informational".into());
    assert!(list.matches(&d).is_some(), "severity match");

    let mut e = alert_at(1_000_000_000, "u1", "192.0.2.1");
    e.rule.id = "z".into();
    e.rule.name = "unrelated".into();
    assert!(list.matches(&e).is_none(), "nothing matches");
}

#[test]
fn match_entries_and_condition_within_entry() {
    // an entry specifying multiple fields requires all of them
    let list = MatchList::new(
        ListAction::Suppress,
        vec![MatchEntry::new()
            .with_rule_id("5712")
            .with_entity(EntityType::User, "scan-bot")],
    );
    let alert = alert_at(1_000_000_000, "scan-bot", "192.0.2.1");
    assert!(list.matches(&alert).is_some());
    let other = alert_at(1_000_000_000, "real-user", "192.0.2.1");
    assert!(
        list.matches(&other).is_none(),
        "AND semantics inside one entry"
    );
}

#[test]
fn entity_matching_normalizes_values() {
    let list = MatchList::new(
        ListAction::Suppress,
        vec![MatchEntry::new().with_entity(EntityType::Ip, "2001:0DB8::1")],
    );
    let mut alert = alert_at(1_000_000_000, "u", "192.0.2.1");
    alert.entities = vec![Entity::new(EntityType::Ip, "2001:db8::1")];
    assert!(
        list.matches(&alert).is_some(),
        "ipv6 forms compare canonically"
    );
}

#[test]
fn prefilter_allow_wins_over_suppress() {
    let suppress = MatchList::new(
        ListAction::Suppress,
        vec![MatchEntry::new().with_rule_id("5712")],
    );
    let allow = MatchList::new(
        ListAction::Allow,
        vec![MatchEntry::new().with_entity(EntityType::User, "vip-user")],
    );
    let filter = PreFilter::new()
        .with_suppress_list(suppress)
        .with_allow_list(allow);

    let vip = alert_at(1_000_000_000, "vip-user", "192.0.2.1");
    assert_eq!(
        filter.evaluate(&vip),
        PreFilterDecision::Keep,
        "allowlisted entities are always kept"
    );

    let noise = alert_at(1_000_000_000, "random-user", "192.0.2.1");
    match filter.evaluate(&noise) {
        PreFilterDecision::Drop(reason) => assert!(reason.contains("suppress")),
        other => panic!("expected suppression, got {other:?}"),
    }
}

#[test]
fn prefilter_drops_duplicates_after_first() {
    let filter = PreFilter::new().with_dedupe_ttl(300);
    let alert = alert_at(1_000_000_000, "u", "192.0.2.1");
    assert_eq!(filter.evaluate(&alert), PreFilterDecision::Keep);
    match filter.evaluate(&alert) {
        PreFilterDecision::Drop(reason) => assert!(reason.contains("duplicate")),
        other => panic!("expected duplicate drop, got {other:?}"),
    }
}

#[test]
fn sampler_is_deterministic_and_ratio_bounded() {
    let sampler = Sampler::new(0.5).unwrap();
    let key = "fingerprint-abc";
    assert_eq!(
        sampler.keep(key),
        sampler.keep(key),
        "same input same decision"
    );

    let all = Sampler::new(1.0).unwrap();
    let none = Sampler::new(0.0).unwrap();
    for i in 0..50 {
        let k = format!("k{i}");
        assert!(all.keep(&k));
        assert!(!none.keep(&k));
    }

    // approximately half of many keys pass a 0.5 ratio
    let passed = (0..2000)
        .map(|i| format!("fp-{i}"))
        .filter(|k| sampler.keep(k))
        .count();
    assert!(
        (800..=1200).contains(&passed),
        "expected roughly half of 2000 keys, got {passed}"
    );
}

#[test]
fn sampler_rejects_invalid_ratios() {
    assert!(Sampler::new(-0.1).is_err());
    assert!(Sampler::new(1.1).is_err());
    assert!(Sampler::new(f64::NAN).is_err());
}

#[test]
fn prefilter_sampling_only_applies_in_raw_log_mode() {
    let filter = PreFilter::new().with_sampler(Sampler::new(0.0).unwrap());
    let alert = alert_at(1_000_000_000, "u", "192.0.2.1");

    // alert mode: sampling does not apply
    assert_eq!(filter.evaluate(&alert), PreFilterDecision::Keep);

    // raw log mode: ratio 0 drops everything not otherwise allowed
    let mut raw_alert = alert_at(1_000_000_100, "u2", "192.0.2.5");
    raw_alert.metadata.insert("mode".into(), json!("raw_log"));
    match filter.evaluate_raw_log(&raw_alert) {
        PreFilterDecision::Drop(reason) => assert!(reason.contains("sample")),
        other => panic!("expected sampled drop, got {other:?}"),
    }
}

#[test]
fn prefilter_decisions_are_deterministic_across_instances() {
    // hash-based sampling depends only on alert content, so independent
    // pipeline instances (e.g. after a restart) agree per fingerprint
    let filter_a = PreFilter::new().with_sampler(Sampler::new(0.5).unwrap());
    let filter_b = PreFilter::new().with_sampler(Sampler::new(0.5).unwrap());
    for i in 0..20 {
        let alert = alert_at(1_000_000_000 + i * 97, &format!("u{i}"), "192.0.2.1");
        let first = filter_a.evaluate_raw_log(&alert);
        let second = filter_b.evaluate_raw_log(&alert);
        assert_eq!(
            first, second,
            "sampling decisions must agree across instances"
        );
    }
}
