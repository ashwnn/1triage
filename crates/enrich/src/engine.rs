use crate::budget::{BudgetDenial, ProviderBudget, ProviderController};
use crate::cache::{CacheEntry, CacheKey, EnrichmentCache, NEGATIVE_CACHE_KEY};
use crate::facts::{error_fact, missing_fact, normalize_facts};
use crate::privacy::PrivacyPolicy;
use crate::{EgressClass, EnrichError, Enricher, EnrichmentTier};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::task::JoinSet;
use triage_core::{Alert, Entity, EntityType, Fact};

/// Cache time-to-live policy.
#[derive(Debug, Clone, Copy)]
pub struct CachePolicy {
    /// TTL for positive facts.
    pub positive_ttl: Duration,
    /// TTL for authoritative empty/no-data results.
    pub negative_ttl: Duration,
}

impl Default for CachePolicy {
    fn default() -> Self {
        Self {
            positive_ttl: Duration::from_secs(6 * 60 * 60),
            negative_ttl: Duration::from_secs(10 * 60),
        }
    }
}

/// Per-call enrichment options.
#[derive(Debug, Clone)]
pub struct EnrichmentOptions {
    /// Run tier 1. Defaults to true; tier 0 always runs regardless of this flag.
    pub include_tier1: bool,
    /// Run tier 2. Defaults to false; tier 2 is strictly on demand.
    pub include_tier2: bool,
    /// Optional override for the aggregate tier-1 latency budget.
    pub tier1_latency_budget: Option<Duration>,
}

impl Default for EnrichmentOptions {
    fn default() -> Self {
        Self {
            include_tier1: true,
            include_tier2: false,
            tier1_latency_budget: None,
        }
    }
}

impl EnrichmentOptions {
    /// Options for an on-demand lookup that includes tier 2.
    pub fn on_demand() -> Self {
        Self {
            include_tier1: true,
            include_tier2: true,
            tier1_latency_budget: None,
        }
    }
}

/// Machine-readable outcome status for one provider/entity attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnrichmentStatus {
    /// Provider returned at least one fact.
    Success,
    /// Positive facts came from cache.
    CacheHit,
    /// A prior no-data result came from negative cache.
    NegativeCacheHit,
    /// Provider completed successfully but had no data.
    NoData,
    /// Privacy policy blocked external egress.
    PrivacyBlocked,
    /// Rate/quota/cost/circuit budget denied the lookup.
    BudgetDenied,
    /// Provider or aggregate tier deadline elapsed.
    Timeout,
    /// Provider or adapter returned an error.
    Error,
}

/// Programmatic outcome for observability. Structured facts carry the same
/// information into model state; outcomes let callers measure behavior without
/// parsing fact values.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EnrichmentOutcome {
    /// Adapter/provider name.
    pub provider: String,
    /// Entity type.
    pub entity_type: EntityType,
    /// Entity value.
    pub entity: String,
    /// Final status.
    pub status: EnrichmentStatus,
    /// Machine-readable detail such as `circuit_open` or cache diagnostics.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// Number of facts emitted for this attempt.
    pub facts_count: usize,
    /// Wall-clock duration in milliseconds.
    pub duration_ms: u64,
    /// Time the lookup completed, including when satisfied by the cache.
    pub retrieved_at: DateTime<Utc>,
    /// Latest evidence time, preserved on cache hits.
    pub observed_at: Option<DateTime<Utc>>,
    /// Whether this lookup was satisfied by positive or negative cache.
    pub cache_hit: bool,
}

/// Batch result. The batch itself is infallible: individual failures are
/// represented here and as normalized structured facts.
#[derive(Debug, Clone, Default)]
pub struct EnrichmentReport {
    /// Normalized facts, including missing/error markers.
    pub facts: Vec<Fact>,
    /// Per provider/entity outcomes in deterministic order.
    pub outcomes: Vec<EnrichmentOutcome>,
}

impl EnrichmentReport {
    /// Whether any lookup failed or timed out.
    pub fn has_errors(&self) -> bool {
        self.outcomes.iter().any(|outcome| {
            matches!(
                outcome.status,
                EnrichmentStatus::Timeout | EnrichmentStatus::Error
            )
        })
    }
}

/// Builder for [`EnrichmentEngine`].
pub struct EnrichmentEngineBuilder {
    enrichers: Vec<Arc<dyn Enricher>>,
    cache: Option<Arc<dyn EnrichmentCache>>,
    privacy_policy: PrivacyPolicy,
    default_budget: ProviderBudget,
    provider_budgets: HashMap<String, ProviderBudget>,
    cache_policy: CachePolicy,
    provider_cache_policies: HashMap<String, CachePolicy>,
    tier1_latency_budget: Duration,
}

impl Default for EnrichmentEngineBuilder {
    fn default() -> Self {
        Self {
            enrichers: Vec::new(),
            cache: None,
            privacy_policy: PrivacyPolicy::default(),
            default_budget: ProviderBudget::default(),
            provider_budgets: HashMap::new(),
            cache_policy: CachePolicy::default(),
            provider_cache_policies: HashMap::new(),
            tier1_latency_budget: Duration::from_millis(1500),
        }
    }
}

impl EnrichmentEngineBuilder {
    /// Register an adapter.
    pub fn add_enricher(mut self, enricher: Arc<dyn Enricher>) -> Self {
        self.enrichers.push(enricher);
        self
    }

    /// Attach a cache implementation.
    pub fn cache<C>(mut self, cache: C) -> Self
    where
        C: EnrichmentCache + 'static,
    {
        self.cache = Some(Arc::new(cache));
        self
    }

    /// Override entity egress privacy policy.
    pub fn privacy_policy(mut self, policy: PrivacyPolicy) -> Self {
        self.privacy_policy = policy;
        self
    }

    /// Set the default provider budget.
    pub fn default_provider_budget(mut self, budget: ProviderBudget) -> Self {
        self.default_budget = budget;
        self
    }

    /// Set a provider-specific budget. Matching is by exact `Enricher::name()`.
    pub fn provider_budget(mut self, provider: impl Into<String>, budget: ProviderBudget) -> Self {
        self.provider_budgets.insert(provider.into(), budget);
        self
    }

    /// Set default cache TTL policy.
    pub fn cache_policy(mut self, policy: CachePolicy) -> Self {
        self.cache_policy = policy;
        self
    }

    /// Set a provider-specific cache TTL policy.
    pub fn provider_cache_policy(
        mut self,
        provider: impl Into<String>,
        policy: CachePolicy,
    ) -> Self {
        self.provider_cache_policies.insert(provider.into(), policy);
        self
    }

    /// Aggregate latency budget for all concurrent tier-1 calls.
    pub fn tier1_latency_budget(mut self, budget: Duration) -> Self {
        self.tier1_latency_budget = budget;
        self
    }

    /// Build the engine.
    pub fn build(self) -> EnrichmentEngine {
        EnrichmentEngine {
            shared: Arc::new(EngineShared {
                enrichers: self.enrichers,
                cache: self.cache,
                privacy_policy: self.privacy_policy,
                default_budget: self.default_budget,
                provider_budgets: self.provider_budgets,
                controllers: Mutex::new(HashMap::new()),
                cache_policy: self.cache_policy,
                provider_cache_policies: self.provider_cache_policies,
                tier1_latency_budget: self.tier1_latency_budget,
            }),
        }
    }
}

struct EngineShared {
    enrichers: Vec<Arc<dyn Enricher>>,
    cache: Option<Arc<dyn EnrichmentCache>>,
    privacy_policy: PrivacyPolicy,
    default_budget: ProviderBudget,
    provider_budgets: HashMap<String, ProviderBudget>,
    controllers: Mutex<HashMap<String, Arc<ProviderController>>>,
    cache_policy: CachePolicy,
    provider_cache_policies: HashMap<String, CachePolicy>,
    tier1_latency_budget: Duration,
}

/// Tiered, budgeted, privacy-preserving enrichment engine.
///
/// Tier 0 always runs. Tier 1 runs concurrently inside an aggregate latency
/// budget by default. Tier 2 runs only when [`EnrichmentOptions::include_tier2`]
/// is true. Output ordering is deterministic even though execution is
/// concurrent.
#[derive(Clone)]
pub struct EnrichmentEngine {
    shared: Arc<EngineShared>,
}

impl EnrichmentEngine {
    /// Start building an engine.
    pub fn builder() -> EnrichmentEngineBuilder {
        EnrichmentEngineBuilder::default()
    }

    /// Construct a minimal engine with default controls from shared adapters.
    pub fn from_enrichers(enrichers: Vec<Arc<dyn Enricher>>) -> Self {
        let mut builder = Self::builder();
        for enricher in enrichers {
            builder = builder.add_enricher(enricher);
        }
        builder.build()
    }

    /// Enrich all entities on an alert using the alert tenant.
    pub async fn enrich_alert(
        &self,
        alert: &Alert,
        options: &EnrichmentOptions,
    ) -> EnrichmentReport {
        self.enrich_alert_context(alert, options, true).await
    }

    /// Enrich alert context without invoking external adapters.
    pub async fn enrich_alert_offline(
        &self,
        alert: &Alert,
        options: &EnrichmentOptions,
    ) -> EnrichmentReport {
        self.enrich_alert_context(alert, options, false).await
    }

    async fn enrich_alert_context(
        &self,
        alert: &Alert,
        options: &EnrichmentOptions,
        allow_external: bool,
    ) -> EnrichmentReport {
        let mut entities = alert.entities.clone();
        entities.extend(
            alert
                .mitre
                .iter()
                .map(|id| id.trim().to_ascii_uppercase())
                .filter(|id| crate::adapters::snapshot::is_attack_id(id))
                .take(32)
                .map(|id| Entity::new(EntityType::Other, id)),
        );
        self.enrich_context(
            &alert.tenant_id,
            &entities,
            options,
            Some(alert.time),
            allow_external,
        )
        .await
    }

    /// Enrich a single entity.
    pub async fn enrich_entity(
        &self,
        tenant_id: &str,
        entity: &Entity,
        options: &EnrichmentOptions,
    ) -> EnrichmentReport {
        self.enrich_entities(tenant_id, std::slice::from_ref(entity), options)
            .await
    }

    /// Enrich entities as an isolated batch.
    pub async fn enrich_entities(
        &self,
        tenant_id: &str,
        entities: &[Entity],
        options: &EnrichmentOptions,
    ) -> EnrichmentReport {
        self.enrich_context(tenant_id, entities, options, None, true)
            .await
    }

    async fn enrich_context(
        &self,
        tenant_id: &str,
        entities: &[Entity],
        options: &EnrichmentOptions,
        as_of: Option<DateTime<Utc>>,
        allow_external: bool,
    ) -> EnrichmentReport {
        let entities = dedupe_entities(entities);
        let mut tier0 = Vec::new();
        let mut tier1 = Vec::new();
        let mut tier2 = Vec::new();
        let mut next_id = 0usize;

        for entity in entities {
            for enricher in &self.shared.enrichers {
                if !enricher.supports(entity.kind)
                    || (!allow_external && enricher.egress_class() == EgressClass::External)
                {
                    continue;
                }
                let spec = TaskSpec {
                    id: next_id,
                    enricher: enricher.clone(),
                    entity: entity.clone(),
                    as_of,
                };
                next_id += 1;
                match enricher.tier() {
                    EnrichmentTier::Tier0 => tier0.push(spec),
                    EnrichmentTier::Tier1 => tier1.push(spec),
                    EnrichmentTier::Tier2 => tier2.push(spec),
                }
            }
        }

        let mut outputs = self.run_group(tenant_id, tier0, None).await;
        if options.include_tier1 {
            let budget = options
                .tier1_latency_budget
                .unwrap_or(self.shared.tier1_latency_budget);
            outputs.extend(self.run_group(tenant_id, tier1, Some(budget)).await);
        }
        if options.include_tier2 {
            outputs.extend(self.run_group(tenant_id, tier2, None).await);
        }

        let mut facts: Vec<Fact> = outputs
            .iter()
            .flat_map(|output| output.facts.iter().cloned())
            .collect();
        facts.sort_by_key(fact_sort_key);
        let mut outcomes: Vec<EnrichmentOutcome> =
            outputs.into_iter().map(|output| output.outcome).collect();
        outcomes.sort_by_key(outcome_sort_key);
        EnrichmentReport { facts, outcomes }
    }

    async fn run_group(
        &self,
        tenant_id: &str,
        specs: Vec<TaskSpec>,
        aggregate_budget: Option<Duration>,
    ) -> Vec<TaskOutput> {
        if specs.is_empty() {
            return Vec::new();
        }
        let original_specs = specs.clone();
        let tenant: Arc<str> = Arc::from(tenant_id);
        let mut join_set = JoinSet::new();
        for spec in specs {
            let engine = self.clone();
            let tenant = tenant.clone();
            join_set.spawn(async move { engine.run_one(tenant, spec).await });
        }

        let mut outputs = Vec::new();
        let mut completed = HashSet::new();
        let mut timed_out = false;
        if let Some(budget) = aggregate_budget {
            let sleep = tokio::time::sleep(budget);
            tokio::pin!(sleep);
            loop {
                if join_set.is_empty() {
                    break;
                }
                tokio::select! {
                    joined = join_set.join_next() => {
                        match joined {
                            Some(Ok(output)) => {
                                completed.insert(output.task_id);
                                outputs.push(output);
                            }
                            Some(Err(_join_error)) => {
                                // The missing task is converted into a structured error below.
                            }
                            None => break,
                        }
                    }
                    _ = &mut sleep => {
                        timed_out = true;
                        break;
                    }
                }
            }
        } else {
            while let Some(joined) = join_set.join_next().await {
                if let Ok(output) = joined {
                    completed.insert(output.task_id);
                    outputs.push(output);
                }
            }
        }

        if timed_out {
            join_set.abort_all();
            let mut settled_after_deadline = HashSet::new();
            while let Some(joined) = join_set.join_next().await {
                if let Ok(output) = joined {
                    settled_after_deadline.insert(output.task_id);
                }
            }
            for spec in original_specs
                .iter()
                .filter(|spec| !completed.contains(&spec.id))
            {
                if !settled_after_deadline.contains(&spec.id) {
                    self.controller_for(spec.enricher.name()).record_failure();
                }
                outputs.push(TaskOutput::timeout(
                    spec,
                    "tier_latency_budget_exceeded",
                    format!(
                        "aggregate tier latency budget of {} ms elapsed",
                        aggregate_budget.map(|d| d.as_millis()).unwrap_or(0)
                    ),
                ));
            }
        } else {
            for spec in original_specs
                .iter()
                .filter(|spec| !completed.contains(&spec.id))
            {
                outputs.push(TaskOutput::error(
                    spec,
                    "task_join_error",
                    "enrichment task terminated before returning a result",
                ));
            }
        }
        outputs
    }

    async fn run_one(&self, tenant: Arc<str>, spec: TaskSpec) -> TaskOutput {
        let started = Instant::now();
        let provider = spec.enricher.name().to_string();
        let entity = spec.entity.clone();

        if spec.enricher.egress_class() == EgressClass::External {
            if let Some(reason) = self.shared.privacy_policy.block_reason(&entity) {
                let detail = match reason {
                    crate::privacy::PrivacyBlockReason::InternalIp => {
                        "private/internal IP addresses are never sent to external enrichers"
                    }
                    crate::privacy::PrivacyBlockReason::InternalDomain => {
                        "internal domains/hostnames are never sent to external enrichers"
                    }
                    crate::privacy::PrivacyBlockReason::SensitiveUrl => {
                        "URLs carrying credentials, queries or fragments are not sent externally"
                    }
                    crate::privacy::PrivacyBlockReason::SensitiveEntity => {
                        "entity type is not approved for external lookups"
                    }
                };
                let fact = missing_fact(&provider, &entity, reason.as_str(), detail, Utc::now());
                return TaskOutput::new(
                    spec.id,
                    provider,
                    entity,
                    EnrichmentStatus::PrivacyBlocked,
                    vec![fact],
                    Some(reason.as_str().to_string()),
                    started,
                );
            }
        }

        let mut cache_warning: Option<String> = None;
        let cacheable = spec.enricher.cacheable();
        if let Some(cache) = self.shared.cache.as_ref().filter(|_| cacheable) {
            match cache.entries_for_entity(&tenant, &entity, &provider).await {
                Ok(entries) => {
                    if let Some(hit) = cache_hit(entries) {
                        return match hit {
                            CacheHit::Positive(facts) => {
                                let facts = normalize_facts(&provider, &entity, facts);
                                TaskOutput::new(
                                    spec.id,
                                    provider,
                                    entity,
                                    EnrichmentStatus::CacheHit,
                                    facts,
                                    None,
                                    started,
                                )
                            }
                            CacheHit::Negative {
                                reason,
                                message,
                                observed_at,
                            } => {
                                let fact =
                                    missing_fact(&provider, &entity, &reason, message, observed_at);
                                TaskOutput::new(
                                    spec.id,
                                    provider,
                                    entity,
                                    EnrichmentStatus::NegativeCacheHit,
                                    vec![fact],
                                    Some(reason),
                                    started,
                                )
                            }
                        };
                    }
                }
                Err(_) => {
                    cache_warning = Some("cache_read_failed".into());
                }
            }
        }

        let controller = self.controller_for(&provider);
        let timeout = controller.budget().timeout.max(Duration::from_millis(1));
        let call_controller = controller.clone();
        let call_enricher = spec.enricher.clone();
        let call_entity = entity.clone();
        let call_tenant = tenant.clone();
        let as_of = spec.as_of;
        let call = async move {
            let permit = call_controller
                .acquire()
                .await
                .map_err(CallFailure::Budget)?;
            match call_enricher
                .enrich_at(&call_entity, &call_tenant, as_of)
                .await
            {
                Ok(facts) => {
                    permit.success();
                    Ok(facts)
                }
                Err(error) => {
                    permit.failure();
                    Err(CallFailure::Provider(error))
                }
            }
        };

        match tokio::time::timeout(timeout, call).await {
            Ok(Ok(raw_facts)) => {
                let facts = normalize_facts(&provider, &entity, raw_facts);
                if facts.is_empty() {
                    let observed = if cacheable {
                        Utc::now()
                    } else {
                        as_of.unwrap_or_else(Utc::now)
                    };
                    if cacheable {
                        if let Some(error) = self
                            .store_negative(&tenant, &entity, &provider, observed)
                            .await
                        {
                            cache_warning = merge_detail(cache_warning, error);
                        }
                    }
                    let fact = missing_fact(
                        &provider,
                        &entity,
                        "no_data",
                        "provider completed successfully but returned no facts",
                        observed,
                    );
                    return TaskOutput::new(
                        spec.id,
                        provider,
                        entity,
                        EnrichmentStatus::NoData,
                        vec![fact],
                        cache_warning,
                        started,
                    );
                }
                if cacheable {
                    if let Some(error) = self
                        .store_positive(&tenant, &entity, &provider, &facts)
                        .await
                    {
                        cache_warning = merge_detail(cache_warning, error);
                    }
                }
                TaskOutput::new(
                    spec.id,
                    provider,
                    entity,
                    EnrichmentStatus::Success,
                    facts,
                    cache_warning,
                    started,
                )
            }
            Ok(Err(CallFailure::Budget(denial))) => {
                let reason = denial.reason.as_str();
                let mut detail = reason.to_string();
                if let Some(retry) = denial.retry_after_seconds {
                    detail.push_str(&format!("; retry_after_seconds={retry}"));
                }
                let fact = missing_fact(&provider, &entity, reason, detail, Utc::now());
                TaskOutput::new(
                    spec.id,
                    provider,
                    entity,
                    EnrichmentStatus::BudgetDenied,
                    vec![fact],
                    Some(reason.to_string()),
                    started,
                )
            }
            Ok(Err(CallFailure::Provider(error))) => {
                let detail = error.public_detail();
                let fact = error_fact(&provider, &entity, "provider_error", &detail);
                TaskOutput::new(
                    spec.id,
                    provider,
                    entity,
                    EnrichmentStatus::Error,
                    vec![fact],
                    Some(detail),
                    started,
                )
            }
            Err(_) => {
                controller.record_failure();
                let detail = format!("provider timed out after {} ms", timeout.as_millis());
                let fact = error_fact(&provider, &entity, "timeout", &detail);
                TaskOutput::new(
                    spec.id,
                    provider,
                    entity,
                    EnrichmentStatus::Timeout,
                    vec![fact],
                    Some(detail),
                    started,
                )
            }
        }
    }

    fn controller_for(&self, provider: &str) -> Arc<ProviderController> {
        let mut controllers = self
            .shared
            .controllers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(controller) = controllers.get(provider) {
            return controller.clone();
        }
        let budget = self
            .shared
            .provider_budgets
            .get(provider)
            .cloned()
            .unwrap_or_else(|| self.shared.default_budget.clone());
        let controller = ProviderController::shared(provider, budget);
        controllers.insert(provider.to_string(), controller.clone());
        controller
    }

    fn cache_policy_for(&self, provider: &str) -> CachePolicy {
        self.shared
            .provider_cache_policies
            .get(provider)
            .copied()
            .unwrap_or(self.shared.cache_policy)
    }

    async fn store_positive(
        &self,
        tenant: &str,
        entity: &Entity,
        provider: &str,
        facts: &[Fact],
    ) -> Option<String> {
        let cache = self.shared.cache.as_ref()?;
        let expires_at = Utc::now()
            + chrono::Duration::from_std(self.cache_policy_for(provider).positive_ttl)
                .unwrap_or_else(|_| chrono::Duration::seconds(1));
        for fact in facts {
            let key = CacheKey::new(tenant, entity, provider, fact.key.clone());
            if cache
                .put(key, CacheEntry::positive(fact.clone(), expires_at))
                .await
                .is_err()
            {
                return Some("cache_write_failed".into());
            }
        }
        None
    }

    async fn store_negative(
        &self,
        tenant: &str,
        entity: &Entity,
        provider: &str,
        observed_at: chrono::DateTime<Utc>,
    ) -> Option<String> {
        let cache = self.shared.cache.as_ref()?;
        let expires_at = Utc::now()
            + chrono::Duration::from_std(self.cache_policy_for(provider).negative_ttl)
                .unwrap_or_else(|_| chrono::Duration::seconds(1));
        let key = CacheKey::new(tenant, entity, provider, NEGATIVE_CACHE_KEY);
        cache
            .put(
                key,
                CacheEntry::negative(
                    "no_data",
                    "provider completed successfully but returned no facts",
                    observed_at,
                    expires_at,
                ),
            )
            .await
            .err()
            .map(|_| "cache_write_failed".into())
    }
}

#[derive(Clone)]
struct TaskSpec {
    id: usize,
    enricher: Arc<dyn Enricher>,
    entity: Entity,
    as_of: Option<DateTime<Utc>>,
}

struct TaskOutput {
    task_id: usize,
    facts: Vec<Fact>,
    outcome: EnrichmentOutcome,
}

impl TaskOutput {
    #[allow(clippy::too_many_arguments)]
    fn new(
        task_id: usize,
        provider: String,
        entity: Entity,
        status: EnrichmentStatus,
        facts: Vec<Fact>,
        detail: Option<String>,
        started: Instant,
    ) -> Self {
        let facts_count = facts.len();
        let cache_hit = matches!(
            status,
            EnrichmentStatus::CacheHit | EnrichmentStatus::NegativeCacheHit
        );
        let observed_at = match status {
            EnrichmentStatus::Success
            | EnrichmentStatus::CacheHit
            | EnrichmentStatus::NoData
            | EnrichmentStatus::NegativeCacheHit => facts.iter().map(|fact| fact.observed_at).max(),
            _ => None,
        };
        Self {
            task_id,
            facts,
            outcome: EnrichmentOutcome {
                provider,
                entity_type: entity.kind,
                entity: entity.value,
                status,
                detail,
                facts_count,
                duration_ms: started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64,
                retrieved_at: Utc::now(),
                observed_at,
                cache_hit,
            },
        }
    }

    fn timeout(spec: &TaskSpec, kind: &str, detail: String) -> Self {
        let provider = spec.enricher.name().to_string();
        let fact = error_fact(&provider, &spec.entity, kind, &detail);
        let facts_count = 1;
        Self {
            task_id: spec.id,
            facts: vec![fact],
            outcome: EnrichmentOutcome {
                provider,
                entity_type: spec.entity.kind,
                entity: spec.entity.value.clone(),
                status: EnrichmentStatus::Timeout,
                detail: Some(detail),
                facts_count,
                duration_ms: 0,
                retrieved_at: Utc::now(),
                observed_at: None,
                cache_hit: false,
            },
        }
    }

    fn error(spec: &TaskSpec, kind: &str, detail: &str) -> Self {
        let provider = spec.enricher.name().to_string();
        let fact = error_fact(&provider, &spec.entity, kind, detail);
        Self {
            task_id: spec.id,
            facts: vec![fact],
            outcome: EnrichmentOutcome {
                provider,
                entity_type: spec.entity.kind,
                entity: spec.entity.value.clone(),
                status: EnrichmentStatus::Error,
                detail: Some(detail.to_string()),
                facts_count: 1,
                duration_ms: 0,
                retrieved_at: Utc::now(),
                observed_at: None,
                cache_hit: false,
            },
        }
    }
}

enum CacheHit {
    Positive(Vec<Fact>),
    Negative {
        reason: String,
        message: String,
        observed_at: chrono::DateTime<Utc>,
    },
}

fn cache_hit(entries: Vec<(String, CacheEntry)>) -> Option<CacheHit> {
    let mut facts = Vec::new();
    let mut negative = None;
    for (key, entry) in entries {
        match entry {
            CacheEntry::Positive { fact, .. } => facts.push(fact),
            CacheEntry::Negative {
                reason,
                message,
                observed_at,
                ..
            } => {
                if key == NEGATIVE_CACHE_KEY {
                    negative = Some((reason, message, observed_at));
                }
            }
        }
    }
    if !facts.is_empty() {
        return Some(CacheHit::Positive(facts));
    }
    negative.map(|(reason, message, observed_at)| CacheHit::Negative {
        reason,
        message,
        observed_at,
    })
}

enum CallFailure {
    Budget(BudgetDenial),
    Provider(EnrichError),
}

fn dedupe_entities(entities: &[Entity]) -> Vec<Entity> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for entity in entities {
        if seen.insert(entity.clone()) {
            out.push(entity.clone());
        }
    }
    out
}

fn merge_detail(existing: Option<String>, addition: String) -> Option<String> {
    match existing {
        Some(existing) if !existing.is_empty() => Some(format!("{existing}; {addition}")),
        _ => Some(addition),
    }
}

fn fact_sort_key(fact: &Fact) -> (String, String, String, String, String, String) {
    (
        fact.entity.clone(),
        fact.source.clone(),
        fact.key.clone(),
        serde_json::to_string(&fact.value).unwrap_or_default(),
        fact.confidence
            .map(|confidence| confidence.to_string())
            .unwrap_or_default(),
        fact.observed_at.to_rfc3339(),
    )
}

fn outcome_sort_key(outcome: &EnrichmentOutcome) -> (String, String, String, String) {
    (
        outcome.entity.clone(),
        outcome.entity_type.as_str().to_string(),
        outcome.provider.clone(),
        format!("{:?}", outcome.status),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tier_zero_is_not_gated_by_options_and_tier_two_defaults_off() {
        let options = EnrichmentOptions::default();
        assert!(options.include_tier1);
        assert!(!options.include_tier2);
    }
}
