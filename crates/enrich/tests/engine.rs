use async_trait::async_trait;
use serde_json::json;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};
use std::time::Duration;
use tokio::sync::Barrier;
use triage_core::{Entity, EntityType, Fact};
use triage_enrich::{
    EgressClass, Enricher, EnrichmentEngine, EnrichmentOptions, EnrichmentStatus, EnrichmentTier,
    InMemoryCache, ProviderBudget, ENRICHMENT_ERROR_KEY, MISSING_ENRICHMENT_KEY,
};

fn ip(value: &str) -> Entity {
    Entity::new(EntityType::Ip, value)
}

struct FactEnricher {
    name: &'static str,
    tier: EnrichmentTier,
    calls: Arc<AtomicUsize>,
    facts: Vec<Fact>,
    egress: EgressClass,
}

impl FactEnricher {
    fn new(name: &'static str, tier: EnrichmentTier, calls: Arc<AtomicUsize>) -> Self {
        Self {
            name,
            tier,
            calls,
            facts: vec![],
            egress: EgressClass::External,
        }
    }

    fn with_fact(mut self, key: &'static str, value: serde_json::Value) -> Self {
        self.facts = vec![Fact::new(self.name, "placeholder", key, value)];
        self
    }
}

#[async_trait]
impl Enricher for FactEnricher {
    fn name(&self) -> &str {
        self.name
    }

    fn supports(&self, entity_type: EntityType) -> bool {
        matches!(entity_type, EntityType::Ip | EntityType::Domain)
    }

    fn tier(&self) -> EnrichmentTier {
        self.tier
    }

    fn egress_class(&self) -> EgressClass {
        self.egress
    }

    async fn enrich(&self, entity: &Entity) -> triage_enrich::Result<Vec<Fact>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(self
            .facts
            .iter()
            .cloned()
            .map(|mut fact| {
                fact.entity = entity.value.clone();
                fact
            })
            .collect())
    }
}

#[tokio::test]
async fn private_ips_and_internal_domains_never_reach_external_enrichers() {
    let calls = Arc::new(AtomicUsize::new(0));
    let enricher = FactEnricher::new("external", EnrichmentTier::Tier1, calls.clone())
        .with_fact("classification", json!("malicious"));
    let engine = EnrichmentEngine::builder()
        .add_enricher(Arc::new(enricher))
        .build();

    for entity in [
        ip("10.1.2.3"),
        ip("172.16.4.5"),
        ip("192.168.1.10"),
        ip("127.0.0.1"),
        ip("169.254.1.1"),
        ip("100.64.0.1"),
        ip("fe80::1"),
        ip("fc00::1"),
        ip("::1"),
    ] {
        let report = engine
            .enrich_entities("tenant-a", &[entity], &EnrichmentOptions::default())
            .await;
        assert!(
            report
                .outcomes
                .iter()
                .any(|outcome| outcome.status == EnrichmentStatus::PrivacyBlocked),
            "expected privacy outcome in {report:?}"
        );
        assert!(report.facts.iter().any(|fact| {
            fact.key == MISSING_ENRICHMENT_KEY && fact.value["reason"] == json!("internal_ip")
        }));
    }

    let domain = Entity::new(EntityType::Domain, "db01.corp");
    let report = engine
        .enrich_entities("tenant-a", &[domain], &EnrichmentOptions::default())
        .await;
    assert!(report
        .outcomes
        .iter()
        .any(|outcome| outcome.status == EnrichmentStatus::PrivacyBlocked));
    assert!(report.facts.iter().any(|fact| {
        fact.key == MISSING_ENRICHMENT_KEY && fact.value["reason"] == json!("internal_domain")
    }));
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    let public = engine
        .enrich_entities("tenant-a", &[ip("8.8.8.8")], &EnrichmentOptions::default())
        .await;
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(public.facts.iter().any(|fact| fact.key == "classification"));
}

#[tokio::test]
async fn cache_reuses_positive_facts_and_is_tenant_scoped() {
    let calls = Arc::new(AtomicUsize::new(0));
    let enricher = FactEnricher::new("positive-cache", EnrichmentTier::Tier1, calls.clone())
        .with_fact("classification", json!("malicious"));
    let cache = InMemoryCache::default();
    let engine = EnrichmentEngine::builder()
        .cache(cache)
        .add_enricher(Arc::new(enricher))
        .build();
    let entity = ip("8.8.8.8");

    let first = engine
        .enrich_entities(
            "tenant-a",
            std::slice::from_ref(&entity),
            &EnrichmentOptions::default(),
        )
        .await;
    let second = engine
        .enrich_entities(
            "tenant-a",
            std::slice::from_ref(&entity),
            &EnrichmentOptions::default(),
        )
        .await;

    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(first
        .outcomes
        .iter()
        .any(|outcome| outcome.status == EnrichmentStatus::Success));
    assert!(second
        .outcomes
        .iter()
        .any(|outcome| outcome.status == EnrichmentStatus::CacheHit));
    assert!(second
        .facts
        .iter()
        .any(|fact| fact.key == "classification" && fact.value == json!("malicious")));
    assert!(second
        .facts
        .iter()
        .all(|fact| fact.confidence.is_some() && !fact.observed_at.to_rfc3339().is_empty()));

    let other_tenant = engine
        .enrich_entities("tenant-b", &[entity], &EnrichmentOptions::default())
        .await;
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert!(other_tenant
        .outcomes
        .iter()
        .any(|outcome| outcome.status == EnrichmentStatus::Success));
}

#[tokio::test]
async fn negative_cache_prevents_repeated_empty_lookup() {
    let calls = Arc::new(AtomicUsize::new(0));
    let enricher = FactEnricher::new("negative-cache", EnrichmentTier::Tier1, calls.clone());
    let engine = EnrichmentEngine::builder()
        .cache(InMemoryCache::default())
        .add_enricher(Arc::new(enricher))
        .build();
    let entity = ip("8.8.8.8");

    let first = engine
        .enrich_entities(
            "tenant-a",
            std::slice::from_ref(&entity),
            &EnrichmentOptions::default(),
        )
        .await;
    let second = engine
        .enrich_entities(
            "tenant-a",
            std::slice::from_ref(&entity),
            &EnrichmentOptions::default(),
        )
        .await;

    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(first
        .outcomes
        .iter()
        .any(|outcome| outcome.status == EnrichmentStatus::NoData));
    assert!(second
        .outcomes
        .iter()
        .any(|outcome| outcome.status == EnrichmentStatus::NegativeCacheHit));
    for report in [&first, &second] {
        assert!(report.facts.iter().any(|fact| {
            fact.key == MISSING_ENRICHMENT_KEY && fact.value["reason"] == json!("no_data")
        }));
    }
}

struct BarrierEnricher {
    name: &'static str,
    barrier: Arc<Barrier>,
}

#[async_trait]
impl Enricher for BarrierEnricher {
    fn name(&self) -> &str {
        self.name
    }

    fn supports(&self, entity_type: EntityType) -> bool {
        entity_type == EntityType::Ip
    }

    fn tier(&self) -> EnrichmentTier {
        EnrichmentTier::Tier1
    }

    async fn enrich(&self, entity: &Entity) -> triage_enrich::Result<Vec<Fact>> {
        self.barrier.wait().await;
        Ok(vec![Fact::new(
            self.name,
            entity.value.clone(),
            "finished",
            json!(true),
        )])
    }
}

#[tokio::test]
async fn tier_one_runs_concurrently_within_budget() {
    let barrier = Arc::new(Barrier::new(2));
    let engine = EnrichmentEngine::builder()
        .add_enricher(Arc::new(BarrierEnricher {
            name: "concurrent-a",
            barrier: barrier.clone(),
        }))
        .add_enricher(Arc::new(BarrierEnricher {
            name: "concurrent-b",
            barrier,
        }))
        .tier1_latency_budget(Duration::from_millis(700))
        .build();

    let started = std::time::Instant::now();
    let report = engine
        .enrich_entities("tenant-a", &[ip("8.8.8.8")], &EnrichmentOptions::default())
        .await;
    let elapsed = started.elapsed();

    let success_count = report
        .outcomes
        .iter()
        .filter(|outcome| outcome.status == EnrichmentStatus::Success)
        .count();
    assert_eq!(success_count, 2, "report: {report:?}");
    assert!(
        elapsed < Duration::from_millis(650),
        "tier 1 appeared sequential or timed out: {elapsed:?}"
    );
}

#[tokio::test]
async fn tier_two_only_runs_on_demand() {
    let calls = Arc::new(AtomicUsize::new(0));
    let tier2 = FactEnricher::new("tier2", EnrichmentTier::Tier2, calls.clone())
        .with_fact("expensive_result", json!(true));
    let engine = EnrichmentEngine::builder()
        .add_enricher(Arc::new(tier2))
        .build();
    let entity = ip("8.8.8.8");

    let automatic = engine
        .enrich_entities(
            "tenant-a",
            std::slice::from_ref(&entity),
            &EnrichmentOptions::default(),
        )
        .await;
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert!(!automatic
        .facts
        .iter()
        .any(|fact| fact.key == "expensive_result"));

    let options = EnrichmentOptions {
        include_tier2: true,
        ..EnrichmentOptions::default()
    };
    let on_demand = engine
        .enrich_entities("tenant-a", &[entity], &options)
        .await;
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(on_demand
        .facts
        .iter()
        .any(|fact| fact.key == "expensive_result"));
}

struct SlowEnricher;

#[async_trait]
impl Enricher for SlowEnricher {
    fn name(&self) -> &str {
        "slow"
    }

    fn supports(&self, entity_type: EntityType) -> bool {
        entity_type == EntityType::Ip
    }

    fn tier(&self) -> EnrichmentTier {
        EnrichmentTier::Tier1
    }

    async fn enrich(&self, _entity: &Entity) -> triage_enrich::Result<Vec<Fact>> {
        tokio::time::sleep(Duration::from_millis(500)).await;
        Ok(vec![])
    }
}

#[tokio::test]
async fn provider_timeout_isolated_from_successful_enrichers() {
    let fast_calls = Arc::new(AtomicUsize::new(0));
    let fast = FactEnricher::new("fast", EnrichmentTier::Tier1, fast_calls)
        .with_fact("fast_fact", json!(true));
    let slow_budget = ProviderBudget {
        timeout: Duration::from_millis(50),
        ..ProviderBudget::default()
    };

    let engine = EnrichmentEngine::builder()
        .add_enricher(Arc::new(SlowEnricher))
        .add_enricher(Arc::new(fast))
        .provider_budget("slow", slow_budget)
        .tier1_latency_budget(Duration::from_secs(2))
        .build();

    let report = engine
        .enrich_entities("tenant-a", &[ip("8.8.8.8")], &EnrichmentOptions::default())
        .await;

    assert!(report
        .facts
        .iter()
        .any(|fact| fact.key == "fast_fact" && fact.value == json!(true)));
    assert!(report.outcomes.iter().any(|outcome| {
        outcome.provider == "slow" && outcome.status == EnrichmentStatus::Timeout
    }));
    assert!(report.facts.iter().any(|fact| {
        fact.source == "slow"
            && fact.key == ENRICHMENT_ERROR_KEY
            && fact.value["error_kind"] == json!("timeout")
    }));
}

struct FailingEnricher {
    calls: Arc<AtomicUsize>,
}

#[async_trait]
impl Enricher for FailingEnricher {
    fn name(&self) -> &str {
        "failing"
    }

    fn supports(&self, entity_type: EntityType) -> bool {
        entity_type == EntityType::Ip
    }

    fn tier(&self) -> EnrichmentTier {
        EnrichmentTier::Tier1
    }

    async fn enrich(&self, _entity: &Entity) -> triage_enrich::Result<Vec<Fact>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Err(triage_enrich::EnrichError::provider("boom"))
    }
}

#[tokio::test]
async fn circuit_breaker_opens_after_configured_failures() {
    let calls = Arc::new(AtomicUsize::new(0));
    let budget = ProviderBudget {
        circuit_breaker: triage_enrich::CircuitBreakerPolicy {
            failure_threshold: 2,
            reset_timeout: Duration::from_secs(60),
        },
        ..ProviderBudget::default()
    };
    let engine = EnrichmentEngine::builder()
        .add_enricher(Arc::new(FailingEnricher {
            calls: calls.clone(),
        }))
        .provider_budget("failing", budget)
        .build();
    let entity = ip("8.8.8.8");

    for _ in 0..2 {
        let report = engine
            .enrich_entities(
                "tenant-a",
                std::slice::from_ref(&entity),
                &EnrichmentOptions::default(),
            )
            .await;
        assert!(report
            .outcomes
            .iter()
            .any(|outcome| outcome.status == EnrichmentStatus::Error));
    }
    assert_eq!(calls.load(Ordering::SeqCst), 2);

    let third = engine
        .enrich_entities("tenant-a", &[entity], &EnrichmentOptions::default())
        .await;
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert!(third.outcomes.iter().any(|outcome| {
        outcome.status == EnrichmentStatus::BudgetDenied
            && outcome.detail.as_deref() == Some("circuit_open")
    }));
    assert!(third.facts.iter().any(|fact| {
        fact.key == MISSING_ENRICHMENT_KEY && fact.value["reason"] == json!("circuit_open")
    }));
}

#[tokio::test]
async fn cache_entries_expire_at_their_ttl() {
    let cache = InMemoryCache::default();
    let entity = ip("8.8.8.8");
    let key = triage_enrich::CacheKey::new("tenant-a", &entity, "ttl-test", "classification");
    let fact = Fact::new(
        "ttl-test",
        entity.value.clone(),
        "classification",
        json!("benign"),
    );
    triage_enrich::EnrichmentCache::put(
        &cache,
        key.clone(),
        triage_enrich::CacheEntry::positive(
            fact,
            chrono::Utc::now() - chrono::Duration::seconds(1),
        ),
    )
    .await
    .unwrap();
    assert!(triage_enrich::EnrichmentCache::get(&cache, &key)
        .await
        .unwrap()
        .is_none());
}

struct ConcurrencyProbe {
    active: Arc<AtomicUsize>,
    max_active: Arc<AtomicUsize>,
}

#[async_trait]
impl Enricher for ConcurrencyProbe {
    fn name(&self) -> &str {
        "concurrency-probe"
    }

    fn supports(&self, entity_type: EntityType) -> bool {
        entity_type == EntityType::Ip
    }

    fn tier(&self) -> EnrichmentTier {
        EnrichmentTier::Tier1
    }

    async fn enrich(&self, entity: &Entity) -> triage_enrich::Result<Vec<Fact>> {
        let active = self.active.fetch_add(1, Ordering::SeqCst) + 1;
        self.max_active.fetch_max(active, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(40)).await;
        self.active.fetch_sub(1, Ordering::SeqCst);
        Ok(vec![Fact::new(
            "concurrency-probe",
            entity.value.clone(),
            "finished",
            json!(true),
        )])
    }
}

#[tokio::test]
async fn per_provider_concurrency_limit_is_enforced_across_entities() {
    let active = Arc::new(AtomicUsize::new(0));
    let max_active = Arc::new(AtomicUsize::new(0));
    let budget = ProviderBudget {
        max_concurrency: 1,
        ..ProviderBudget::default()
    };
    let engine = EnrichmentEngine::builder()
        .add_enricher(Arc::new(ConcurrencyProbe {
            active,
            max_active: max_active.clone(),
        }))
        .provider_budget("concurrency-probe", budget)
        .build();

    let report = engine
        .enrich_entities(
            "tenant-a",
            &[ip("8.8.8.8"), ip("8.8.4.4")],
            &EnrichmentOptions::default(),
        )
        .await;
    assert_eq!(
        report
            .outcomes
            .iter()
            .filter(|outcome| outcome.status == EnrichmentStatus::Success)
            .count(),
        2
    );
    assert_eq!(max_active.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn aggregate_tier_one_latency_budget_produces_structured_timeout() {
    let engine = EnrichmentEngine::builder()
        .add_enricher(Arc::new(SlowEnricher))
        .tier1_latency_budget(Duration::from_millis(30))
        .build();
    let report = engine
        .enrich_entities("tenant-a", &[ip("8.8.8.8")], &EnrichmentOptions::default())
        .await;
    assert!(report.outcomes.iter().any(|outcome| {
        outcome.provider == "slow" && outcome.status == EnrichmentStatus::Timeout
    }));
    assert!(report.facts.iter().any(|fact| {
        fact.key == ENRICHMENT_ERROR_KEY
            && fact.value["error_kind"] == json!("tier_latency_budget_exceeded")
    }));
}

#[tokio::test]
async fn tier_zero_still_runs_when_tier_one_is_disabled() {
    let calls = Arc::new(AtomicUsize::new(0));
    let mut local = FactEnricher::new("tier0-local", EnrichmentTier::Tier0, calls.clone())
        .with_fact("local_fact", json!(true));
    local.egress = EgressClass::Local;
    let engine = EnrichmentEngine::builder()
        .add_enricher(Arc::new(local))
        .build();
    let options = EnrichmentOptions {
        include_tier1: false,
        include_tier2: false,
        tier1_latency_budget: None,
    };
    let report = engine
        .enrich_entities("tenant-a", &[ip("10.0.0.1")], &options)
        .await;
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(report
        .facts
        .iter()
        .any(|fact| fact.key == "local_fact" && fact.value == json!(true)));
}
