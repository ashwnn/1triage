use serde_json::json;
use std::sync::Arc;
use triage_providers::MockProvider;
use triage_server::pipeline::Pipeline;
use triage_server::service::{EnrichmentMode, EvalOptions, StandardPipeline};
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

struct CountingRemote(std::sync::atomic::AtomicUsize);

#[async_trait::async_trait]
impl triage_enrich::Enricher for CountingRemote {
    fn name(&self) -> &str {
        "mock_remote"
    }
    fn supports(&self, kind: triage_core::EntityType) -> bool {
        kind == triage_core::EntityType::Ip
    }
    fn tier(&self) -> triage_enrich::EnrichmentTier {
        triage_enrich::EnrichmentTier::Tier1
    }
    async fn enrich(
        &self,
        entity: &triage_core::Entity,
    ) -> triage_enrich::Result<Vec<triage_core::Fact>> {
        use std::sync::atomic::Ordering::SeqCst;
        if self.0.fetch_add(1, SeqCst) == 0 {
            return Err(triage_enrich::EnrichError::provider("sensitive-marker"));
        }
        Ok(vec![triage_core::Fact::new(
            "mock_remote",
            &entity.value,
            "test_evidence",
            json!(true),
        )])
    }
}

#[tokio::test]
async fn only_live_ingestion_enriches_remotely_and_persists_cache_provenance() {
    use std::sync::atomic::Ordering::SeqCst;
    let (pipeline, store) = pipeline();
    let remote = Arc::new(CountingRemote(0.into()));
    let engine = StandardPipeline::enrichment_builder()
        .cache(store.clone())
        .add_enricher(remote.clone())
        .build();
    let pipeline = pipeline.with_enrichment(EnrichmentMode::Live, engine);
    let mut offline_payload = fixture();
    offline_payload["entities"]["ip"] = json!("8.8.8.8");
    let prepared = pipeline
        .prepare_alerts(
            "tenant",
            "generic",
            offline_payload,
            &EvalOptions {
                include_enrichment: true,
                trusted_facts: vec![],
            },
        )
        .await
        .unwrap();
    assert!(prepared[0]
        .enrichment_outcomes
        .iter()
        .all(|outcome| outcome.provider != "mock_remote"));
    assert_eq!(remote.0.load(SeqCst), 0);

    let mut observed = None;
    for (index, status) in ["error", "success", "cache_hit"].into_iter().enumerate() {
        let payload = json!({"alert_id":format!("alert-{index}"),"src_ip":"8.8.8.8"});
        let result = pipeline.submit("tenant", "generic", payload).await.unwrap();
        let case = store
            .get_case("tenant", &result.case_ids[0])
            .unwrap()
            .unwrap();
        let decision = case.decision.unwrap();
        let audit = decision["enrichment_outcomes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|outcome| outcome["provider"] == "mock_remote")
            .unwrap();
        assert_eq!(audit["status"], status);
        assert_eq!(audit["cache_hit"], status == "cache_hit");
        assert!(audit["retrieved_at"].is_string());
        assert_ne!(audit["entity"], "8.8.8.8");
        assert!(!decision.to_string().contains("sensitive-marker"));
        assert!(!decision["facts"].to_string().contains("enrichment_error"));
        if status == "success" {
            observed = audit["observed_at"].as_str().map(str::to_owned);
            assert!(observed.is_some());
        } else if status == "cache_hit" {
            assert_eq!(audit["observed_at"].as_str(), observed.as_deref());
        }
    }
    assert_eq!(remote.0.load(SeqCst), 2);
}

#[tokio::test]
async fn many_blocked_lookups_do_not_prevent_case_persistence() {
    let (pipeline, store) = pipeline();
    let remote = Arc::new(CountingRemote(0.into()));
    let engine = triage_enrich::EnrichmentEngine::builder()
        .add_enricher(remote.clone())
        .build();
    let pipeline = pipeline.with_enrichment(EnrichmentMode::Live, engine);
    let ips: Vec<_> = (1..=128).map(|n| format!("10.0.0.{n}")).collect();
    let result = pipeline
        .submit(
            "tenant",
            "generic",
            json!({
                "alert_id":"many-blocked", "src_ip":ips
            }),
        )
        .await
        .unwrap();
    let case = store
        .get_case("tenant", &result.case_ids[0])
        .unwrap()
        .unwrap();
    let decision = case.decision.unwrap();
    let outcomes = decision["enrichment_outcomes"].as_array().unwrap();
    assert_eq!(outcomes.len(), 128);
    assert!(outcomes
        .iter()
        .all(|outcome| outcome["status"] == "privacy_blocked"));
    assert!(!decision["facts"].to_string().contains("missing_enrichment"));
    assert!(!case
        .payload
        .unwrap()
        .to_string()
        .contains("missing_enrichment"));
    assert_eq!(remote.0.load(std::sync::atomic::Ordering::SeqCst), 0);
}
