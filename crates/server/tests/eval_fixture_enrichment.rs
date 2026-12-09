use serde_json::json;
use std::sync::Arc;
use triage_providers::MockProvider;
use triage_server::pipeline::Pipeline;
use triage_server::service::StandardPipeline;
use triage_server::store::Store;

fn fixture() -> serde_json::Value {
    json!({
        "schema": "1triage.eval-alert/v1",
        "id": "eval-fixture-enrichment",
        "time": "2026-01-15T12:00:00Z",
        "source": {"siem": "elastic", "product": "test", "rule": "fixture", "rule_id": "TEST-1"},
        "severity_original": "low",
        "entities": {"host": "host01.example.com"},
        "summary": "synthetic benchmark fixture",
        "raw": {"detail": "synthetic"},
        "enrichment": [{
            "source": "asset_inventory",
            "entity": "host01.example.com",
            "key": "criticality",
            "value": "high",
            "confidence": 0.98,
            "observed_at": "2026-01-15T12:01:00Z"
        }]
    })
}

fn pipeline() -> (StandardPipeline, Store) {
    let store = Store::open_memory().unwrap();
    store.create_tenant("tenant", "Tenant").unwrap();
    let pipeline = StandardPipeline::new(
        store.clone(),
        Arc::new(MockProvider::default()),
        "http://localhost",
    )
    .unwrap();
    (pipeline, store)
}

fn has_fact(case: &triage_server::store::CaseRecord) -> bool {
    case.state
        .as_ref()
        .and_then(|state| state.get("facts"))
        .and_then(serde_json::Value::as_array)
        .is_some_and(|facts| {
            facts.iter().any(|fact| {
                fact.get("source").and_then(serde_json::Value::as_str) == Some("asset_inventory")
                    && fact.get("key").and_then(serde_json::Value::as_str) == Some("criticality")
                    && fact.get("value").and_then(serde_json::Value::as_str) == Some("high")
            })
        })
}

#[tokio::test]
async fn eval_fixture_replays_embedded_enrichment_as_typed_facts() {
    let (pipeline, store) = pipeline();
    let outcome = pipeline
        .submit_eval_fixture("tenant", "generic", fixture())
        .await
        .unwrap();
    let case = store
        .get_case("tenant", &outcome.case_ids[0])
        .unwrap()
        .unwrap();
    assert!(
        has_fact(&case),
        "typed fixture fact missing from eval state"
    );
}

#[tokio::test]
async fn normal_ingestion_does_not_trust_embedded_fixture_enrichment() {
    let (pipeline, store) = pipeline();
    let outcome = pipeline
        .submit("tenant", "generic", fixture())
        .await
        .unwrap();
    let case = store
        .get_case("tenant", &outcome.case_ids[0])
        .unwrap()
        .unwrap();
    assert!(
        !has_fact(&case),
        "untrusted network payload minted a typed enrichment fact"
    );
}
