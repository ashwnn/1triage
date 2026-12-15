use super::*;
use serde_json::json;

fn tenant(store: &Store) {
    store.create_tenant("t1", "Tenant One").unwrap();
}

#[tokio::test]
async fn sqlite_enrichment_cache_survives_reopen_and_isolates_tenants_and_expiry() {
    use triage_core::{Entity, EntityType, Fact};
    use triage_enrich::{CacheEntry, CacheKey, EnrichmentCache, NEGATIVE_CACHE_KEY};
    let path = std::env::temp_dir().join(format!("triage-cache-{}.sqlite", Uuid::new_v4()));
    let store = Store::open(&path).unwrap();
    let entity = Entity::new(EntityType::Domain, "Example.COM.");
    let now = Utc::now();
    let key = CacheKey::new("t1", &entity, "test", "classification");
    let fact = Fact::new("test", "example.com", "classification", json!("benign"));
    let entry = CacheEntry::positive(fact, now + chrono::Duration::minutes(5));
    store.put(key.clone(), entry.clone()).await.unwrap();
    assert_eq!(
        store
            .cached_fact("t1", "domain", "example.com", "test", "classification")
            .unwrap()
            .unwrap()
            .0,
        json!("benign")
    );
    store
        .cache_fact(
            "t1",
            "domain",
            "example.com",
            "legacy",
            "classification",
            &json!("benign"),
            Some(0.7),
            60,
        )
        .unwrap();
    let expired = CacheKey::new("t2", &entity, "test", NEGATIVE_CACHE_KEY);
    store
        .put(
            expired.clone(),
            CacheEntry::negative("no_data", "none", now, now - chrono::Duration::seconds(1)),
        )
        .await
        .unwrap();
    drop(store);
    let reopened = Store::open(&path).unwrap();
    let legacy = CacheKey::new("t1", &entity, "legacy", "classification");
    assert!(
        matches!(reopened.get(&legacy).await.unwrap(), Some(CacheEntry::Positive { fact, .. }) if fact.value == "benign" && fact.confidence == Some(0.7))
    );
    assert_eq!(reopened.get(&key).await.unwrap(), Some(entry.clone()));
    assert_eq!(
        reopened
            .entries_for_entity(
                "t1",
                &Entity::new(EntityType::Domain, "example.com"),
                "test"
            )
            .await
            .unwrap(),
        vec![("classification".to_owned(), entry)]
    );
    assert!(reopened
        .entries_for_entity("t2", &entity, "test")
        .await
        .unwrap()
        .is_empty());
    assert!(reopened.get(&expired).await.unwrap().is_none());
    assert!(reopened.remove(&key).await.unwrap());
    drop(reopened);
    std::fs::remove_file(path).unwrap();
}

#[tokio::test]
async fn store_context_reads_only_valid_tenant_signals_and_as_of_dispositions() {
    use triage_core::{Entity, EntityType};
    use triage_enrich::Enricher;
    let store = Store::open_memory().unwrap();
    tenant(&store);
    store.create_tenant("t2", "Tenant Two").unwrap();
    store.upsert_case(&case(&store)).unwrap();
    let now = Utc::now();
    let host = Entity::new(EntityType::Host, "web01");
    let alert = AlertRecord {
        id: "prior-alert".into(),
        tenant_id: "t1".into(),
        source: "generic".into(),
        fingerprint: "fp".into(),
        received_at: now - chrono::Duration::hours(1),
        alert: json!({"entities":[host]}),
        status: "received".into(),
    };
    store.upsert_alert(&alert).unwrap();
    store.attach_alert_to_case("c_test", &alert.id).unwrap();
    let verdict = store
        .add_verdict(&NewVerdict {
            tenant_id: "t1".into(),
            case_id: "c_test".into(),
            verdict: "false_positive".into(),
            confidence: None,
            summary: "must not enter facts".into(),
            recommended_actions: vec![],
            actor: None,
        })
        .unwrap();
    store
        .add_signal(&SignalRecord {
            id: "maintenance".into(),
            tenant_id: "t1".into(),
            entity_type: "host".into(),
            entity: "WEB01.".into(),
            key: "change_window".into(),
            value: json!(true),
            source: "signals".into(),
            starts_at: Some(now),
            ends_at: Some(now + chrono::Duration::hours(1)),
            created_at: now,
        })
        .unwrap();
    let signals = store.active_signals("t1", "host", "WEB01.").unwrap();
    assert_eq!(signals[0].entity, "web01");
    store
        .lock()
        .execute(
            "UPDATE signals SET entity = 'WEB01.' WHERE id = 'maintenance'",
            [],
        )
        .unwrap();
    assert_eq!(
        store.active_signals("t1", "host", "web01").unwrap().len(),
        1
    );
    let adapter = StoreContextEnricher::new(store);
    let at = verdict.created_at + chrono::Duration::minutes(1);
    let facts = adapter.enrich_at(&host, "t1", Some(at)).await.unwrap();
    assert!(facts
        .iter()
        .any(|fact| fact.key == "prior_fp_30d" && fact.value == 1));
    assert!(facts
        .iter()
        .any(|fact| fact.entity == "web01" && fact.key == "change_window" && fact.value == true));
    assert!(adapter
        .enrich_at(&host, "t2", Some(at))
        .await
        .unwrap()
        .is_empty());
    assert!(adapter
        .enrich_at(&host, "t1", Some(now - chrono::Duration::minutes(1)))
        .await
        .unwrap()
        .is_empty());
}

fn case(_store: &Store) -> CaseRecord {
    let now = Utc::now();
    CaseRecord {
        id: "c_test".to_string(),
        tenant_id: "t1".to_string(),
        fingerprint: "fp".to_string(),
        created_at: now,
        updated_at: now,
        status: "open".to_string(),
        decision: Some(json!({"action":"escalate"})),
        state: Some(json!({"alerts":[]})),
        payload: Some(json!({"schema":"1triage.case/v1"})),
        callback_token_hash: Some("hash".to_string()),
        callback_token_expires_at: Some(now + chrono::Duration::hours(1)),
    }
}

#[test]
fn tenant_key_alert_case_round_trip() {
    let store = Store::open_memory().unwrap();
    tenant(&store);
    assert!(!store.create_tenant("t1", "Tenant One").unwrap());

    let key = store
        .create_api_key("t1", "abc123hash", &["ingest".to_string()], Some("wazuh"))
        .unwrap();
    assert_eq!(key.tenant_id, "t1");
    assert!(store.find_active_api_key("abc123hash").unwrap().is_some());
    assert!(store.revoke_api_key("t1", &key.id).unwrap());
    assert!(store.find_active_api_key("abc123hash").unwrap().is_none());

    let alert = AlertRecord {
        id: "al_1".into(),
        tenant_id: "t1".into(),
        source: "wazuh".into(),
        fingerprint: "fp".into(),
        received_at: Utc::now(),
        alert: json!({"rule":"test"}),
        status: "received".into(),
    };
    store.upsert_alert(&alert).unwrap();
    assert_eq!(
        store.get_alert("t1", "al_1").unwrap().unwrap().alert["rule"],
        "test"
    );

    let case = case(&store);
    store.upsert_case(&case).unwrap();
    store.attach_alert_to_case("c_test", "al_1").unwrap();
    let attached = store.alerts_for_case("t1", "c_test").unwrap();
    assert_eq!(attached.len(), 1);
    assert_eq!(
        store.get_case("t1", "c_test").unwrap().unwrap().status,
        "open"
    );
}

#[test]
fn outbox_claim_complete_and_fail_deadletter() {
    let store = Store::open_memory().unwrap();
    tenant(&store);
    store.upsert_case(&case(&store)).unwrap();
    let rec = store
        .enqueue_outbox("t1", "c_test", "webhook", &json!({"x":1}), 10, 2)
        .unwrap();

    let claimed = store.claim_due_outbox(10, "worker-a").unwrap();
    assert_eq!(claimed.len(), 1);
    assert_eq!(claimed[0].status, OutboxStatus::InFlight);
    assert!(store.claim_due_outbox(10, "worker-b").unwrap().is_empty());

    assert_eq!(
        store.fail_outbox(&rec.id, "boom").unwrap(),
        OutboxStatus::Pending
    );
    let row = store.get_outbox(&rec.id).unwrap().unwrap();
    assert_eq!(row.attempts, 1);
    assert_eq!(row.status, OutboxStatus::Pending);

    // Force immediate retry, then exhaust retry budget.
    {
        let conn = store.lock();
        conn.execute(
            "UPDATE outbox SET next_attempt_at = ?1 WHERE id = ?2",
            params![
                (Utc::now() - chrono::Duration::seconds(1)).to_rfc3339(),
                rec.id
            ],
        )
        .unwrap();
    }
    assert_eq!(store.claim_due_outbox(1, "worker-a").unwrap().len(), 1);
    assert_eq!(
        store.fail_outbox(&rec.id, "boom again").unwrap(),
        OutboxStatus::DeadLettered
    );

    let rec2 = store
        .enqueue_outbox("t1", "c_test", "webhook", &json!({"x":2}), 1, 1)
        .unwrap();
    store.claim_due_outbox(1, "worker").unwrap();
    store.complete_outbox(&rec2.id).unwrap();
    assert_eq!(
        store.get_outbox(&rec2.id).unwrap().unwrap().status,
        OutboxStatus::Delivered
    );
}

#[test]
fn verdict_signal_cache_and_audit_chain() {
    let store = Store::open_memory().unwrap();
    tenant(&store);
    store.upsert_case(&case(&store)).unwrap();

    let verdict = store
        .add_verdict(&NewVerdict {
            tenant_id: "t1".into(),
            case_id: "c_test".into(),
            verdict: "malicious".into(),
            confidence: Some(0.9),
            summary: "confirmed by test".into(),
            recommended_actions: vec!["isolate host after approval".into()],
            actor: Some("agent".into()),
        })
        .unwrap();
    assert_eq!(verdict.verdict, "malicious");
    assert_eq!(
        store.get_case("t1", "c_test").unwrap().unwrap().status,
        "responded"
    );
    assert!(store
        .add_verdict(&NewVerdict {
            tenant_id: "t1".into(),
            case_id: "c_test".into(),
            verdict: "bad".into(),
            confidence: Some(1.2),
            summary: "invalid".into(),
            recommended_actions: vec![],
            actor: None,
        })
        .is_err());

    let signal = SignalRecord {
        id: "s1".into(),
        tenant_id: "t1".into(),
        entity_type: "host".into(),
        entity: "web01".into(),
        key: "maintenance_window".into(),
        value: json!(true),
        source: "cmdb".into(),
        starts_at: Some(Utc::now() - chrono::Duration::minutes(5)),
        ends_at: Some(Utc::now() + chrono::Duration::minutes(5)),
        created_at: Utc::now(),
    };
    store.add_signal(&signal).unwrap();
    assert_eq!(
        store.active_signals("t1", "host", "web01").unwrap().len(),
        1
    );
    assert!(store
        .active_signals("t1", "host", "other")
        .unwrap()
        .is_empty());

    store
        .cache_fact(
            "t1",
            "ip",
            "203.0.113.7",
            "greynoise",
            "classification",
            &json!("malicious"),
            Some(0.8),
            60,
        )
        .unwrap();
    let cached = store
        .cached_fact("t1", "ip", "203.0.113.7", "greynoise", "classification")
        .unwrap()
        .unwrap();
    assert_eq!(cached.0, json!("malicious"));

    store
        .audit("t1", "test.one", "case", "c_test", json!({}))
        .unwrap();
    store
        .audit("t1", "test.two", "case", "c_test", json!({}))
        .unwrap();
    assert!(store.verify_audit_chain("t1").unwrap());
}
