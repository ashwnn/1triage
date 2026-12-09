use super::*;
use serde_json::json;

fn tenant(store: &Store) {
    store.create_tenant("t1", "Tenant One").unwrap();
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
    assert!(store.create_tenant("t1", "Tenant One").unwrap() == false);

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
