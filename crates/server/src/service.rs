//! Production ingestion pipeline wiring normalization, enrichment, decision, policy,
//! persistence, and durable outbound delivery.

use crate::auth::hash_api_key;
use crate::pipeline::{IngestOutcome, Pipeline, PipelineError};
use crate::store::{AlertRecord, CaseRecord, Store};
use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Instant;
use triage_core::{
    assess_prompt_injection, injection_probability_floor, Alert, Answer, DecisionRequest,
    EntityType, Fact, ModelInfo, PolicyAction, PolicyError, PolicyExplanation, PolicyOutcome,
    PolicySet, PromptInjectionAssessment, QuestionPack, RedactionConfig, Redactor, StateBuilder,
    Usage,
};
use triage_enrich::{
    EgressClass, Enricher, EnrichmentEngine, EnrichmentEngineBuilder, EnrichmentOptions,
    EnrichmentOutcome, EnrichmentTier, ENRICHMENT_ERROR_KEY, MISSING_ENRICHMENT_KEY,
};
use triage_ingest::{normalize_source, parse_time_value, FieldMap, GenericNormalizer, Normalizer};
use triage_providers::{DecisionProvider, ProviderError};
use triage_sinks::{CaseDecision, CaseInput, CasePayloadBuilder, SecretString};
use uuid::Uuid;

const DEFAULT_PACK: &str = include_str!("../../../packs/soc-triage/v1/pack.yaml");
const DEFAULT_POLICY: &str = include_str!("../../../packs/soc-triage/v1/policy.yaml");

/// Options for non-persisting evaluation.
#[derive(Debug, Clone, Default)]
pub struct EvalOptions {
    /// Include the same guard, trusted, and local facts as production.
    pub include_enrichment: bool,
    /// Caller-supplied, explicitly trusted facts.
    pub trusted_facts: Vec<Fact>,
}

/// Result of the provider call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvaluationStatus {
    /// Provider returned answers.
    Scored,
    /// Provider failed; the policy outcome is fail-open.
    ProviderError,
}

/// Provider-ready state and associated internal facts, prepared without a provider call.
#[derive(Debug, Clone)]
pub struct PreparedEvaluation {
    /// Normalized alert.
    pub alert: Alert,
    /// Facts used for policy evaluation.
    pub facts: Vec<Fact>,
    /// Per-lookup audit outcomes, not part of the model state.
    pub enrichment_outcomes: Vec<EnrichmentOutcome>,
    /// Exact state to send to the provider.
    pub state: Value,
    /// Deterministic injection assessment.
    pub guard: PromptInjectionAssessment,
}

/// A normalized alert and all information needed to analyze its evaluation.
#[derive(Debug, Clone)]
pub struct AlertEvaluation {
    /// The normalized alert.
    pub alert: Alert,
    /// Provider outcome.
    pub status: EvaluationStatus,
    /// Coarse provider error category.
    pub error_kind: Option<String>,
    /// Provider error description, if any.
    pub error: Option<String>,
    /// Facts supplied to the provider and policy.
    pub facts: Vec<Fact>,
    /// Per-lookup audit outcomes, not part of the model state.
    pub enrichment_outcomes: Vec<EnrichmentOutcome>,
    /// Model-visible state.
    pub state: Value,
    /// Deterministic injection assessment.
    pub guard: PromptInjectionAssessment,
    /// Answers before the injection floor.
    pub raw_answers: BTreeMap<String, Answer>,
    /// Answers supplied to policy.
    pub effective_answers: BTreeMap<String, Answer>,
    /// Evaluated or fail-open policy.
    pub policy: PolicyOutcome,
    /// Provider identity when available.
    pub model: Option<ModelInfo>,
    /// Provider usage when available.
    pub usage: Usage,
    /// Provider call latency in milliseconds.
    pub latency_ms: f64,
}

/// Which enrichment inputs the pipeline may use.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnrichmentMode {
    /// No enrichment facts.
    Off,
    /// Local context only.
    #[default]
    Local,
    /// Local context and explicitly configured network lookups.
    Live,
    /// Pinned, local point-in-time snapshots only.
    Frozen,
}

/// Standard pipeline. External decision providers can be injected; enrichment is local by default.
pub struct StandardPipeline {
    store: Store,
    provider: Arc<dyn DecisionProvider>,
    pack: QuestionPack,
    policy: PolicySet,
    public_base_url: String,
    redactor: Option<Redactor>,
    enrichment: EnrichmentEngine,
    enrichment_mode: EnrichmentMode,
}

impl std::fmt::Debug for StandardPipeline {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StandardPipeline").finish_non_exhaustive()
    }
}

impl StandardPipeline {
    /// Construct a pipeline with explicit dependencies.
    pub fn new(
        store: Store,
        provider: Arc<dyn DecisionProvider>,
        public_base_url: impl Into<String>,
    ) -> Result<Self, PipelineError> {
        let pack = QuestionPack::from_yaml(DEFAULT_PACK)
            .map_err(|e| PipelineError::Internal(e.to_string()))?;
        let policy = PolicySet::from_yaml(DEFAULT_POLICY)
            .map_err(|e| PipelineError::Internal(e.to_string()))?;
        Ok(Self {
            store,
            provider,
            pack,
            policy,
            public_base_url: public_base_url.into().trim_end_matches('/').to_string(),
            redactor: None,
            enrichment: Self::enrichment_builder().build(),
            enrichment_mode: EnrichmentMode::Local,
        })
    }

    /// Start from the default deterministic local adapter.
    pub fn enrichment_builder() -> EnrichmentEngineBuilder {
        EnrichmentEngine::builder().add_enricher(Arc::new(LocalHeuristicEnricher))
    }

    /// Configure enrichment once; provider budgets and caches survive requests.
    pub fn with_enrichment(mut self, mode: EnrichmentMode, engine: EnrichmentEngine) -> Self {
        self.enrichment_mode = mode;
        self.enrichment = engine;
        self
    }

    /// Explicitly select shadow/enforce mode for the packaged policy.
    pub fn with_shadow_mode(mut self, shadow_mode: bool) -> Self {
        self.policy = self.policy.with_shadow_mode(shadow_mode);
        self
    }

    /// Configure redaction of the state sent to decision providers.
    pub fn with_redaction(mut self, config: RedactionConfig) -> Result<Self, PipelineError> {
        self.redactor = Some(Redactor::from_config(&config).map_err(|error| {
            PipelineError::Internal(format!("invalid redaction configuration: {error}"))
        })?);
        Ok(self)
    }

    /// Access the backing store for local CLI/evaluation reporting.
    pub fn store(&self) -> &Store {
        &self.store
    }

    /// Construct with explicit pack/policy YAML.
    pub fn with_pack_policy(
        mut self,
        pack_yaml: &str,
        policy_yaml: &str,
    ) -> Result<Self, PipelineError> {
        self.pack = QuestionPack::from_yaml(pack_yaml)
            .map_err(|e| PipelineError::Internal(e.to_string()))?;
        self.policy = PolicySet::from_yaml(policy_yaml)
            .map_err(|e| PipelineError::Internal(e.to_string()))?;
        Ok(self)
    }
}

#[async_trait]
impl Pipeline for StandardPipeline {
    async fn submit(
        &self,
        tenant_id: &str,
        source: &str,
        payload: Value,
    ) -> Result<IngestOutcome, PipelineError> {
        self.submit_inner(tenant_id, source, payload, Vec::new(), false)
            .await
    }
}

impl StandardPipeline {
    /// Submit an offline evaluation fixture whose `enrichment` snapshot is
    /// treated as already-trusted enrichment evidence.
    ///
    /// This method is deliberately not used by the network ingestion path:
    /// attacker-controlled SIEM payloads must never be able to mint trusted
    /// facts. It exists so the labelled eval corpus can faithfully replay the
    /// enrichment snapshot that informed its ground-truth labels.
    pub async fn submit_eval_fixture(
        &self,
        tenant_id: &str,
        source: &str,
        payload: Value,
    ) -> Result<IngestOutcome, PipelineError> {
        let trusted = eval_fixture_facts(&payload);
        self.submit_inner(tenant_id, source, payload, trusted, true)
            .await
    }

    /// Normalize and score each alert independently without writing to the store.
    pub async fn evaluate_alerts(
        &self,
        tenant_id: &str,
        source: &str,
        payload: Value,
        opts: &EvalOptions,
    ) -> Result<Vec<AlertEvaluation>, PipelineError> {
        let alerts = normalize_alerts(tenant_id, source, payload, Utc::now(), true)?;
        let mut evaluations = Vec::with_capacity(alerts.len());
        for alert in alerts {
            let fingerprint = alert.fingerprint();
            let mut result = self
                .evaluate_case(std::slice::from_ref(&alert), &fingerprint, opts, false)
                .await?;
            result.alert = alert;
            evaluations.push(result);
        }
        Ok(evaluations)
    }

    /// Prepare provider-ready states without making any provider calls.
    pub async fn prepare_alerts(
        &self,
        tenant_id: &str,
        source: &str,
        payload: Value,
        opts: &EvalOptions,
    ) -> Result<Vec<PreparedEvaluation>, PipelineError> {
        let alerts = normalize_alerts(tenant_id, source, payload, Utc::now(), true)?;
        let mut prepared = Vec::with_capacity(alerts.len());
        for alert in alerts {
            let fingerprint = alert.fingerprint();
            prepared.push(
                self.prepare_case(std::slice::from_ref(&alert), &fingerprint, opts, false)
                    .await?,
            );
        }
        Ok(prepared)
    }

    async fn submit_inner(
        &self,
        tenant_id: &str,
        source: &str,
        payload: Value,
        trusted_facts: Vec<Fact>,
        fixture: bool,
    ) -> Result<IngestOutcome, PipelineError> {
        let received_at = Utc::now();
        let alerts = normalize_alerts(tenant_id, source, payload.clone(), received_at, fixture)?;
        let mut alert_ids = Vec::new();
        let mut case_ids = Vec::new();
        let mut duplicates = 0usize;
        for alert in alerts {
            let fingerprint = alert.fingerprint();
            let duplicate = self
                .store
                .get_alert(tenant_id, &alert.id)
                .map_err(|e| PipelineError::Internal(e.to_string()))?
                .is_some();
            if duplicate {
                duplicates += 1;
                if let Some(case_id) = self
                    .store
                    .case_id_for_alert(tenant_id, &alert.id)
                    .map_err(|e| PipelineError::Internal(e.to_string()))?
                {
                    alert_ids.push(alert.id.clone());
                    if !case_ids.contains(&case_id) {
                        case_ids.push(case_id);
                    }
                    continue;
                }
            }
            let record = AlertRecord {
                id: alert.id.clone(),
                tenant_id: tenant_id.into(),
                source: source.into(),
                fingerprint: fingerprint.clone(),
                received_at,
                alert: serde_json::to_value(&alert)
                    .map_err(|e| PipelineError::Internal(e.to_string()))?,
                status: "processing".into(),
            };
            self.store
                .upsert_alert(&record)
                .map_err(|e| PipelineError::Internal(e.to_string()))?;
            alert_ids.push(alert.id.clone());

            let case_id = existing_or_new_case_id(&self.store, tenant_id, &fingerprint)?;
            self.process_case(
                tenant_id,
                &case_id,
                &fingerprint,
                vec![alert],
                trusted_facts.clone(),
                !fixture,
            )
            .await?;
            if !case_ids.contains(&case_id) {
                case_ids.push(case_id);
            }
        }
        Ok(IngestOutcome {
            tenant_id: tenant_id.into(),
            source: source.into(),
            alert_ids,
            case_ids,
            duplicate: duplicates > 0,
            payload,
        })
    }
}

/// Small tier-0 deterministic enricher used when no external/local databases are configured.
struct LocalHeuristicEnricher;

#[async_trait]
impl Enricher for LocalHeuristicEnricher {
    fn name(&self) -> &str {
        "local"
    }

    fn supports(&self, entity_type: EntityType) -> bool {
        matches!(
            entity_type,
            EntityType::Ip
                | EntityType::Domain
                | EntityType::User
                | EntityType::Email
                | EntityType::Hash
        )
    }

    fn tier(&self) -> EnrichmentTier {
        EnrichmentTier::Tier0
    }

    fn egress_class(&self) -> EgressClass {
        EgressClass::Local
    }

    fn cacheable(&self) -> bool {
        false
    }

    async fn enrich_at(
        &self,
        entity: &triage_core::Entity,
        _tenant: &str,
        as_of: Option<DateTime<Utc>>,
    ) -> triage_enrich::Result<Vec<Fact>> {
        let mut facts = self.enrich(entity).await?;
        if let Some(as_of) = as_of {
            for fact in &mut facts {
                fact.observed_at = as_of;
            }
        }
        Ok(facts)
    }

    async fn enrich(&self, entity: &triage_core::Entity) -> triage_enrich::Result<Vec<Fact>> {
        let mut facts = Vec::new();
        match entity.kind {
            EntityType::Ip => {
                if let Ok(ip) = entity.value.parse::<std::net::IpAddr>() {
                    let private = match ip {
                        std::net::IpAddr::V4(v4) => {
                            v4.is_private()
                                || v4.is_loopback()
                                || v4.is_link_local()
                                || v4.is_documentation()
                        }
                        std::net::IpAddr::V6(v6) => v6.is_loopback() || v6.is_unique_local(),
                    };
                    facts.push(Fact::new(
                        "local",
                        entity.value.clone(),
                        "ip_scope",
                        json!({"private_or_reserved": private, "version": if ip.is_ipv4() { 4 } else { 6 }}),
                    ));
                }
            }
            EntityType::Domain => {
                let lower = entity.value.to_lowercase();
                let suspicious_tld = ["zip", "mov", "top", "xyz", "click"]
                    .iter()
                    .any(|tld| lower.ends_with(&format!(".{tld}")));
                facts.push(Fact::new(
                    "local",
                    entity.value.clone(),
                    "domain_shape",
                    json!({"label_count": lower.split('.').count(), "suspicious_tld": suspicious_tld}),
                ));
            }
            EntityType::User | EntityType::Email => {
                let lower = entity.value.to_lowercase();
                let privileged_name = [
                    "admin",
                    "administrator",
                    "root",
                    "system",
                    "svc-",
                    "service",
                ]
                .iter()
                .any(|prefix| lower.starts_with(prefix));
                facts.push(Fact::new(
                    "local",
                    entity.value.clone(),
                    "identity_shape",
                    json!({"privileged_name": privileged_name, "external_email": entity.kind == EntityType::Email}),
                ));
            }
            EntityType::Hash => {
                facts.push(Fact::new(
                    "local",
                    entity.value.clone(),
                    "hash_shape",
                    json!({"length": entity.value.len(), "algorithm_guess": match entity.value.len() { 32 => "md5", 40 => "sha1", 64 => "sha256", _ => "unknown" }}),
                ));
            }
            _ => {}
        }
        Ok(facts)
    }
}

/// Extract explicitly trusted facts from a schema-marked offline fixture.
pub fn eval_fixture_facts(payload: &Value) -> Vec<Fact> {
    if payload.get("schema").and_then(Value::as_str) != Some("1triage.eval-alert/v1") {
        return Vec::new();
    }
    let fallback_time = payload
        .get("time")
        .map(|time| parse_time_value(time, DateTime::<Utc>::UNIX_EPOCH).0)
        .unwrap_or(DateTime::<Utc>::UNIX_EPOCH);
    payload
        .get("enrichment")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|entry| {
            let source = entry.get("source").and_then(Value::as_str)?;
            let entity = entry.get("entity").and_then(Value::as_str)?;
            let key = entry.get("key").and_then(Value::as_str)?;
            let value = entry.get("value").cloned().unwrap_or(Value::Null);
            let mut fact = Fact::new(source, entity, key, value);
            fact.observed_at = fallback_time;
            fact.confidence = entry.get("confidence").and_then(Value::as_f64);
            if let Some(observed_at) = entry.get("observed_at").and_then(Value::as_str) {
                if let Ok(parsed) = DateTime::parse_from_rfc3339(observed_at) {
                    fact.observed_at = parsed.with_timezone(&Utc);
                }
            }
            fact.validate().ok().map(|_| fact)
        })
        .collect()
}

fn normalize_alerts(
    tenant_id: &str,
    source: &str,
    mut payload: Value,
    received_at: DateTime<Utc>,
    allow_fixture: bool,
) -> Result<Vec<Alert>, PipelineError> {
    let fixture = allow_fixture
        && source == "generic"
        && payload.get("schema").and_then(Value::as_str) == Some("1triage.eval-alert/v1");
    let alerts = if fixture {
        if let Some(object) = payload.as_object_mut() {
            object.remove("enrichment");
        }
        let map = FieldMap::from_yaml(
            r#"
id: id
rule:
  id: source.rule_id
  name: source.rule
severity: severity_original
time: time
entities:
  host: entities.host
  user: entities.user
  ip: [entities.ip, entities.host_ip, entities.src_ip, entities.dst_ip]
  domain: entities.domain
  hash: entities.hash
  process: entities.process
mitre: mitre
raw: "@"
"#,
        )
        .map_err(PipelineError::Internal)?;
        GenericNormalizer::new(map).normalize_at(tenant_id, payload, received_at)
    } else {
        normalize_source(tenant_id, source, payload, received_at)
    }
    .map_err(|e| PipelineError::InvalidInput(e.to_string()))?;
    if alerts.is_empty() {
        return Err(PipelineError::InvalidInput(
            "payload produced no alerts".into(),
        ));
    }
    Ok(alerts)
}

fn escalation_fallback(shadow_mode: bool, name: &str, reason: String) -> PolicyOutcome {
    PolicyOutcome {
        action: if shadow_mode {
            PolicyAction::Annotate
        } else {
            PolicyAction::Escalate
        },
        requested_action: PolicyAction::Escalate,
        policy_name: name.into(),
        sink: None,
        shadowed: shadow_mode,
        reason,
        explanation: PolicyExplanation {
            expression: None,
            result: None,
            inputs: BTreeMap::new(),
            missing_paths: Vec::new(),
            errors: Vec::new(),
            default: false,
        },
    }
}

fn resolve_policy_result(
    result: Result<PolicyOutcome, PolicyError>,
    shadow_mode: bool,
) -> PolicyOutcome {
    result.unwrap_or_else(|error| {
        tracing::warn!(%error, "policy evaluation failed");
        escalation_fallback(
            shadow_mode,
            "policy-error",
            format!("policy evaluation failed: {error}"),
        )
    })
}

fn error_kind(error: &ProviderError) -> &'static str {
    match error {
        ProviderError::Timeout { .. } => "timeout",
        ProviderError::Transport { .. } => "transport",
        ProviderError::Schema { .. } => "schema",
        ProviderError::Unsupported(_) | ProviderError::Capability(_) => "unsupported",
        _ => "other",
    }
}

impl StandardPipeline {
    async fn evaluate_case(
        &self,
        alerts: &[Alert],
        fingerprint: &str,
        opts: &EvalOptions,
        allow_live: bool,
    ) -> Result<AlertEvaluation, PipelineError> {
        let prepared = self
            .prepare_case(alerts, fingerprint, opts, allow_live)
            .await?;
        self.evaluate_prepared(prepared).await
    }

    async fn prepare_case(
        &self,
        alerts: &[Alert],
        fingerprint: &str,
        opts: &EvalOptions,
        allow_live: bool,
    ) -> Result<PreparedEvaluation, PipelineError> {
        let guard = assess_prompt_injection(alerts);
        let mut facts = Vec::new();
        let mut enrichment_outcomes = Vec::new();
        if opts.include_enrichment && self.enrichment_mode != EnrichmentMode::Off {
            let mut guard_fact = Fact::new(
                "1triage_guard",
                fingerprint,
                "prompt_injection",
                json!({
                    "detected": guard.detected,
                    "score": guard.score,
                    "hits": guard.hits,
                    "scanned_strings": guard.scanned_strings,
                    "truncated": guard.truncated,
                    "guardrail": "deterministic_floor_v1"
                }),
            );
            guard_fact.confidence = Some(if guard.detected { 0.95 } else { 0.80 });
            guard_fact.observed_at = alerts[0].time;
            facts.push(guard_fact);
            facts.extend(opts.trusted_facts.clone());
            for alert in alerts {
                let options = EnrichmentOptions::default();
                let report = if allow_live && self.enrichment_mode == EnrichmentMode::Live {
                    self.enrichment.enrich_alert(alert, &options).await
                } else {
                    self.enrichment.enrich_alert_offline(alert, &options).await
                };
                facts.extend(report.facts.into_iter().filter(|fact| {
                    !matches!(
                        fact.key.as_str(),
                        MISSING_ENRICHMENT_KEY | ENRICHMENT_ERROR_KEY
                    )
                }));
                enrichment_outcomes.extend(report.outcomes);
            }
        }
        let mut builder = StateBuilder::default();
        if let Some(redactor) = &self.redactor {
            builder = builder.with_redactor(redactor.clone());
        }
        let state = builder
            .build(alerts, &facts)
            .map_err(|e| PipelineError::InvalidInput(e.to_string()))?;
        Ok(PreparedEvaluation {
            alert: alerts[0].clone(),
            facts,
            enrichment_outcomes,
            state,
            guard,
        })
    }

    /// Score exactly the provider-ready state returned by `prepare_alerts`.
    pub async fn evaluate_prepared(
        &self,
        prepared: PreparedEvaluation,
    ) -> Result<AlertEvaluation, PipelineError> {
        let PreparedEvaluation {
            alert,
            facts,
            enrichment_outcomes,
            state,
            guard,
        } = prepared;
        let request = DecisionRequest {
            state: state.clone(),
            questions: self.pack.question_map(),
        };
        let start = Instant::now();
        let response = self.provider.decide(&request).await;
        let latency_ms = start.elapsed().as_secs_f64() * 1000.0;
        let (status, error_kind, error, raw_answers, model, usage) = match response {
            Ok(response) => (
                EvaluationStatus::Scored,
                None,
                None,
                response.answers,
                Some(response.model),
                response.usage,
            ),
            Err(error) => (
                EvaluationStatus::ProviderError,
                Some(error_kind(&error).into()),
                Some(error.to_string()),
                BTreeMap::new(),
                None,
                Usage::default(),
            ),
        };
        let mut effective_answers = raw_answers.clone();
        if status == EvaluationStatus::Scored {
            let probability = raw_answers
                .get("is_prompt_injection")
                .and_then(Answer::probability);
            if let Some(floored) = injection_probability_floor(probability, &guard) {
                if guard.score > 0.0 {
                    effective_answers.insert(
                        "is_prompt_injection".into(),
                        Answer::noul_with_confidence(floored, 0.95),
                    );
                }
            }
        }
        let policy = if status == EvaluationStatus::ProviderError {
            escalation_fallback(
                self.policy.shadow_mode(),
                "fail-open",
                "provider unavailable; escalated fail-open".into(),
            )
        } else {
            resolve_policy_result(
                self.policy.evaluate(&effective_answers, &facts),
                self.policy.shadow_mode(),
            )
        };
        Ok(AlertEvaluation {
            alert,
            status,
            error_kind,
            error,
            facts,
            enrichment_outcomes,
            state,
            guard,
            raw_answers,
            effective_answers,
            policy,
            model,
            usage,
            latency_ms,
        })
    }

    async fn process_case(
        &self,
        tenant_id: &str,
        case_id: &str,
        fingerprint: &str,
        alerts: Vec<triage_core::Alert>,
        trusted_facts: Vec<Fact>,
        allow_live: bool,
    ) -> Result<(), PipelineError> {
        let evaluation = self
            .evaluate_case(
                &alerts,
                fingerprint,
                &EvalOptions {
                    include_enrichment: true,
                    trusted_facts,
                },
                allow_live,
            )
            .await?;
        let injection_assessment = evaluation.guard;
        let model_probability = evaluation
            .raw_answers
            .get("is_prompt_injection")
            .and_then(Answer::probability);
        let outcome = evaluation.policy;
        let facts = evaluation.facts;
        let enrichment_outcomes: Vec<_> = evaluation
            .enrichment_outcomes
            .into_iter()
            .map(|mut outcome| {
                outcome.entity = hash_api_key(&outcome.entity);
                outcome
            })
            .collect();
        let state = evaluation.state;
        let answers = evaluation.effective_answers;
        let model = evaluation.model.unwrap_or_else(|| ModelInfo {
            provider: "unavailable".into(),
            model: "unscored".into(),
            version: None,
        });
        let usage = evaluation.usage;
        let now = Utc::now();
        let callback_token = format!("cb_{}", Uuid::new_v4().simple());
        let context_url = format!("{}/v1/cases/{}", self.public_base_url, case_id);
        let callback_url = format!("{}/v1/cases/{}/verdict", self.public_base_url, case_id);
        let decision_json = json!({
            "action": outcome.action,
            "requested_action": outcome.requested_action,
            "policy": outcome.policy_name,
            "reason": outcome.reason,
            "shadowed": outcome.shadowed,
            "mode": if self.policy.shadow_mode() { "shadow" } else { "enforce" },
            "unscored": evaluation.status == EvaluationStatus::ProviderError,
            "answers": answers,
            "raw_answers": evaluation.raw_answers,
            "facts": facts,
            "enrichment_outcomes": enrichment_outcomes,
            "model": model,
            "usage": usage,
            "prompt_injection_guard": {
                "detected": injection_assessment.detected,
                "score": injection_assessment.score,
                "hit_count": injection_assessment.hits.len(),
                "truncated": injection_assessment.truncated,
                "model_probability": model_probability,
                "effective_probability": answers.get("is_prompt_injection").and_then(Answer::probability),
            },
        });
        let input = CaseInput {
            case_id: case_id.into(),
            source: alerts[0].source.clone(),
            decision: CaseDecision {
                action: outcome.action,
                policy: outcome.policy_name.clone(),
                answers: answers.clone(),
                model: model.clone(),
                pack: format!("{}/{}", self.pack.id, self.pack.version),
            },
            enrichment: facts,
            alerts: alerts.clone(),
            context_url: Some(context_url),
            callback_url: Some(callback_url),
            callback_token: Some(SecretString::new(callback_token.clone())),
        };
        let outbound = CasePayloadBuilder::new()
            .build(&input)
            .map_err(|e| PipelineError::Internal(e.to_string()))?;
        // The outbox payload must carry the one-time callback credential so
        // the delivery sink can transmit it. The at-rest case representation
        // must not: case reads are broader than the intended verdict-writer
        // audience. Keep only a non-secret presence marker.
        let mut stored_payload = outbound.clone();
        if let Some(object) = stored_payload.as_object_mut() {
            if object.remove("callback_token").is_some() {
                object.insert("callback_token_present".into(), Value::Bool(true));
            }
        }
        let case = CaseRecord {
            id: case_id.into(),
            tenant_id: tenant_id.into(),
            fingerprint: fingerprint.into(),
            created_at: now,
            updated_at: now,
            status: if outcome.action == PolicyAction::Escalate {
                "open"
            } else {
                "annotated"
            }
            .into(),
            decision: Some(decision_json),
            state: Some(state),
            payload: Some(stored_payload),
            callback_token_hash: Some(hash_api_key(&callback_token)),
            callback_token_expires_at: Some(now + Duration::hours(24)),
        };
        self.store
            .upsert_case(&case)
            .map_err(|e| PipelineError::Internal(e.to_string()))?;
        for alert in &alerts {
            self.store
                .attach_alert_to_case(case_id, &alert.id)
                .map_err(|e| PipelineError::Internal(e.to_string()))?;
        }
        if outcome.action != PolicyAction::Drop {
            let sink = if outcome.action == PolicyAction::Escalate {
                outcome.sink.as_deref().unwrap_or("default")
            } else {
                "siem_writeback"
            };
            self.store
                .enqueue_outbox(
                    tenant_id,
                    case_id,
                    sink,
                    &outbound,
                    priority(&outcome.action),
                    5,
                )
                .map_err(|e| PipelineError::Internal(e.to_string()))?;
        }
        self.store
            .audit(
                tenant_id,
                "case_processed",
                "case",
                case_id,
                json!({"action": outcome.action.to_string(), "policy": outcome.policy_name}),
            )
            .map_err(|e| PipelineError::Internal(e.to_string()))?;
        Ok(())
    }
}

fn priority(action: &PolicyAction) -> i64 {
    match action {
        PolicyAction::Escalate => 100,
        PolicyAction::Annotate => 20,
        PolicyAction::Drop => 0,
    }
}

fn existing_or_new_case_id(
    store: &Store,
    tenant_id: &str,
    fingerprint: &str,
) -> Result<String, PipelineError> {
    // Keep lookup bounded: open cases are the correlation window/system of record.
    for case in store
        .list_open_cases(tenant_id, 500)
        .map_err(|e| PipelineError::Internal(e.to_string()))?
    {
        if case.fingerprint == fingerprint {
            return Ok(case.id);
        }
    }
    Ok(format!("c_{}", Uuid::new_v4().simple()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_errors_are_distinct_and_respect_shadow_mode() {
        for shadow in [true, false] {
            let result =
                resolve_policy_result(Err(PolicyError::Expression("test failure".into())), shadow);
            assert_eq!(result.policy_name, "policy-error");
            assert!(result.reason.contains("test failure"));
            assert_eq!(result.requested_action, PolicyAction::Escalate);
            assert_eq!(result.shadowed, shadow);
            assert_eq!(
                result.action,
                if shadow {
                    PolicyAction::Annotate
                } else {
                    PolicyAction::Escalate
                }
            );
        }
    }
}
