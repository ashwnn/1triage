//! Resumable, budgeted scoring engine shared by `eval` and `replay`.
//!
//! The scoring phase is the only phase that talks to a decision provider. It
//! writes one [`ScoredRecord`] per `(alert_id, arm)` and never computes
//! metrics: all analysis lives in `triage-eval`.

use anyhow::{bail, Context, Result};
use async_trait::async_trait;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{File, OpenOptions};
use std::io::{BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use triage_core::{
    canonical_json_value, sha256_hex, Alert, DecisionRequest, DecisionResponse, Fact, StateBuilder,
};
use triage_eval::record::{
    load_scored, AlertFeatures, FactLite, PolicyDecision, ScoreStatus, ScoredRecord, ScoringArm,
    UsageLite, SCORED_SCHEMA,
};
use triage_providers::{DecisionProvider, MockProvider, ProviderCapabilities, ProviderError};
use triage_server::service::{AlertEvaluation, EvalOptions, EvaluationStatus, StandardPipeline};

/// Default price assumption used when a provider reports tokens but no cost.
pub const DEFAULT_USD_PER_MTOK: f64 = 0.30;

/// Progress is reported to stderr every this many records.
const PROGRESS_EVERY: usize = 25;

/// Parse a comma-separated arm list such as `unenriched,enriched`.
pub fn parse_arms(text: &str) -> Result<Vec<ScoringArm>> {
    let mut arms = Vec::new();
    for part in text.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let arm = match part {
            "unenriched" => ScoringArm::Unenriched,
            "enriched" => ScoringArm::Enriched,
            other => bail!("unknown arm `{other}` (expected unenriched or enriched)"),
        };
        if !arms.contains(&arm) {
            arms.push(arm);
        }
    }
    if arms.is_empty() {
        bail!("--arms must name at least one arm");
    }
    Ok(arms)
}

/// Stable lowercase arm name.
pub fn arm_name(arm: ScoringArm) -> &'static str {
    match arm {
        ScoringArm::Unenriched => "unenriched",
        ScoringArm::Enriched => "enriched",
    }
}

/// Stable lowercase status name.
pub fn status_name(status: ScoreStatus) -> &'static str {
    match status {
        ScoreStatus::Scored => "scored",
        ScoreStatus::ProviderError => "provider_error",
        ScoreStatus::Skipped => "skipped",
    }
}

/// One provider-independent input payload.
#[derive(Debug, Clone)]
pub struct ScoringUnit {
    /// Human-readable origin (`eval-001.json`, `line 3`).
    pub origin: String,
    /// SIEM-shaped payload.
    pub payload: Value,
    /// Explicitly trusted facts (eval fixtures only).
    pub trusted_facts: Vec<Fact>,
}

/// A unit after local normalization, carrying arm-independent features.
#[derive(Debug, Clone)]
pub struct PreparedUnit {
    /// The original unit.
    pub unit: ScoringUnit,
    /// Features of each alert the payload normalizes into.
    pub alerts: Vec<AlertFeatures>,
}

impl PreparedUnit {
    /// Selection key: the first alert id.
    pub fn key(&self) -> &str {
        self.alerts
            .first()
            .map(|a| a.alert_id.as_str())
            .unwrap_or("")
    }
}

/// A unit that could not be normalized.
#[derive(Debug, Clone, serde::Serialize)]
pub struct UnitError {
    /// Origin of the failing unit.
    pub origin: String,
    /// Error description.
    pub error: String,
}

/// Result of preparing units.
#[derive(Debug, Default)]
pub struct Prepared {
    /// Normalized units.
    pub units: Vec<PreparedUnit>,
    /// Units that failed normalization.
    pub errors: Vec<UnitError>,
    /// Alert ids seen more than once; only the first occurrence is scored.
    pub duplicate_alert_ids: Vec<String>,
}

/// Provider that never answers. Used to run the production normalization and
/// enrichment path locally (zero network, zero cost) so arm-independent
/// features are known before any paid request is scheduled.
struct ProbeProvider;

#[async_trait]
impl DecisionProvider for ProbeProvider {
    fn capabilities(&self) -> ProviderCapabilities {
        MockProvider::default().capabilities()
    }

    async fn decide(&self, _request: &DecisionRequest) -> Result<DecisionResponse, ProviderError> {
        Err(ProviderError::Unsupported("local feature probe".into()))
    }
}

/// Normalize every unit with the production path and compute features.
pub async fn prepare_units(
    tenant: &str,
    source: &str,
    units: Vec<ScoringUnit>,
) -> Result<Prepared> {
    let store = triage_server::store::Store::open_memory().context("open probe store")?;
    store
        .create_tenant(tenant, "Feature probe")
        .context("create probe tenant")?;
    let probe = StandardPipeline::new(store, Arc::new(ProbeProvider), "http://localhost")
        .map_err(|e| anyhow::anyhow!(e.to_string()))?;
    let mut prepared = Prepared::default();
    let mut seen = BTreeSet::new();
    for unit in units {
        let opts = EvalOptions {
            include_enrichment: true,
            trusted_facts: unit.trusted_facts.clone(),
        };
        match probe
            .evaluate_alerts(tenant, source, unit.payload.clone(), &opts)
            .await
        {
            Ok(evaluations) => {
                let mut alerts = Vec::new();
                for evaluation in &evaluations {
                    let features = base_features(evaluation, source)?;
                    if seen.insert(features.alert_id.clone()) {
                        alerts.push(features);
                    } else {
                        prepared.duplicate_alert_ids.push(features.alert_id);
                    }
                }
                if !alerts.is_empty() {
                    prepared.units.push(PreparedUnit { unit, alerts });
                }
            }
            Err(error) => prepared.errors.push(UnitError {
                origin: unit.origin,
                error: error.to_string(),
            }),
        }
    }
    Ok(prepared)
}

fn time_known(alert: &Alert) -> bool {
    !alert
        .metadata
        .get("normalization_warnings")
        .and_then(Value::as_array)
        .is_some_and(|warnings| {
            warnings
                .iter()
                .filter_map(Value::as_str)
                .any(|w| w.starts_with("time_"))
        })
}

/// SHA-256 of canonical alert-only state after removing each alert's `id`,
/// `time`, and `tenant_id`, and recursively removing `id`, `time`, `timestamp`,
/// `@timestamp`, and `schema` keys from its raw payload. This internal duplicate
/// detection uses unredacted content so redaction does not collapse distinct alerts.
pub fn content_hash(alert: &Alert) -> Result<String> {
    let mut alert = alert.clone();
    if !time_known(&alert) {
        alert.time = chrono::DateTime::<chrono::Utc>::UNIX_EPOCH;
    }
    let mut state = StateBuilder::default()
        .build(std::slice::from_ref(&alert), &[])
        .map_err(|e| anyhow::anyhow!("build alert-only state: {e}"))?;
    if let Some(alerts) = state.get_mut("alerts").and_then(Value::as_array_mut) {
        for alert in alerts {
            if let Some(alert) = alert.as_object_mut() {
                for key in ["id", "time", "tenant_id"] {
                    alert.remove(key);
                }
                if let Some(raw) = alert.get_mut("raw_payload_untrusted_data") {
                    strip_raw_identifiers(raw);
                }
            }
        }
    }
    Ok(sha256_hex(canonical_json_value(&state)))
}

fn strip_raw_identifiers(value: &mut Value) {
    match value {
        Value::Object(map) => {
            map.retain(|key, _| {
                !matches!(
                    key.as_str(),
                    "id" | "time" | "timestamp" | "@timestamp" | "schema"
                )
            });
            for value in map.values_mut() {
                strip_raw_identifiers(value);
            }
        }
        Value::Array(values) => {
            for value in values {
                strip_raw_identifiers(value);
            }
        }
        _ => {}
    }
}

fn fact_lite(facts: &[Fact]) -> Vec<FactLite> {
    facts
        .iter()
        .map(|fact| FactLite {
            source: fact.source.clone(),
            entity: fact.entity.clone(),
            key: fact.key.clone(),
            value: fact.value.clone(),
        })
        .collect()
}

fn non_empty(text: &str) -> Option<String> {
    (!text.trim().is_empty()).then(|| text.to_string())
}

/// Arm-independent features from an evaluation that included enrichment.
pub fn base_features(evaluation: &AlertEvaluation, source: &str) -> Result<AlertFeatures> {
    let alert = &evaluation.alert;
    Ok(AlertFeatures {
        alert_id: alert.id.clone(),
        source: source.to_string(),
        rule_id: non_empty(&alert.rule.id),
        rule_name: non_empty(&alert.rule.name),
        severity_rank: alert.normalized_severity().map(|s| s.rank()),
        time: time_known(alert).then_some(alert.time),
        correlation_key: alert.correlation_key(),
        content_hash: content_hash(alert)?,
        guard_detected: evaluation.guard.detected,
        guard_score: evaluation.guard.score,
        facts: fact_lite(&evaluation.facts),
    })
}

/// Convert a provider evaluation into a scored record for `arm`.
pub fn record_from_evaluation(
    evaluation: &AlertEvaluation,
    base: &AlertFeatures,
    arm: ScoringArm,
) -> ScoredRecord {
    let mut features = base.clone();
    features.guard_detected = evaluation.guard.detected;
    features.guard_score = evaluation.guard.score;
    if arm == ScoringArm::Enriched {
        features.facts = fact_lite(&evaluation.facts);
    }
    let policy = &evaluation.policy;
    ScoredRecord {
        schema: SCORED_SCHEMA.into(),
        arm,
        status: match evaluation.status {
            EvaluationStatus::Scored => ScoreStatus::Scored,
            EvaluationStatus::ProviderError => ScoreStatus::ProviderError,
        },
        error_kind: evaluation.error_kind.clone(),
        error: evaluation.error.clone(),
        features,
        raw_answers: evaluation.raw_answers.clone(),
        effective_answers: evaluation.effective_answers.clone(),
        policy: Some(PolicyDecision {
            action: policy.action.to_string(),
            requested_action: policy.requested_action.to_string(),
            rule: non_empty(&policy.policy_name),
            shadowed: policy.shadowed,
        }),
        latency_ms: evaluation.latency_ms,
        usage: UsageLite {
            input_tokens: evaluation.usage.input_tokens,
            output_tokens: evaluation.usage.output_tokens,
            cost_usd: evaluation.usage.cost,
        },
        model: evaluation.model.as_ref().map(|m| m.qualified_name()),
        state_bytes: canonical_json_value(&evaluation.state).len(),
    }
}

/// A record for an alert that was not (successfully) sent to the provider.
pub fn unscored_record(
    base: &AlertFeatures,
    arm: ScoringArm,
    status: ScoreStatus,
    error_kind: &str,
    error: String,
) -> ScoredRecord {
    ScoredRecord {
        schema: SCORED_SCHEMA.into(),
        arm,
        status,
        error_kind: Some(error_kind.into()),
        error: Some(error),
        features: base.clone(),
        raw_answers: BTreeMap::new(),
        effective_answers: BTreeMap::new(),
        policy: None,
        latency_ms: 0.0,
        usage: UsageLite::default(),
        model: None,
        state_bytes: 0,
    }
}

/// Cost attributed to one record: provider-reported cost when present,
/// otherwise total tokens priced at `usd_per_mtok` per million tokens.
pub fn record_cost(usage: &UsageLite, usd_per_mtok: f64) -> f64 {
    match usage.cost_usd {
        Some(cost) if cost.is_finite() && cost >= 0.0 => cost,
        _ => {
            let tokens = usage.input_tokens.saturating_add(usage.output_tokens);
            tokens as f64 * usd_per_mtok / 1_000_000.0
        }
    }
}

/// Hard spend cap for provider requests made in this run.
///
/// The cap is checked before each request is scheduled. With concurrency
/// `N`, up to `N` requests may already be in flight when the cap is crossed,
/// so the overshoot is bounded by `N` times the cost of one request.
#[derive(Debug, Clone)]
pub struct Budget {
    cap_usd: Option<f64>,
    usd_per_mtok: f64,
    spent_usd: f64,
    exhausted: bool,
}

impl Budget {
    /// New budget. `cap_usd = None` means unlimited.
    pub fn new(cap_usd: Option<f64>, usd_per_mtok: f64) -> Self {
        Self {
            cap_usd,
            usd_per_mtok,
            spent_usd: 0.0,
            exhausted: false,
        }
    }

    /// Account for one record's usage and return its attributed cost.
    pub fn charge(&mut self, usage: &UsageLite) -> f64 {
        let cost = record_cost(usage, self.usd_per_mtok);
        self.spent_usd += cost;
        cost
    }

    /// Whether another request may be scheduled. Once refused, stays refused.
    pub fn allows_request(&mut self) -> bool {
        if self.exhausted {
            return false;
        }
        if let Some(cap) = self.cap_usd {
            if self.spent_usd >= cap {
                self.exhausted = true;
                return false;
            }
        }
        true
    }

    /// Cumulative cost charged in this run.
    pub fn spent_usd(&self) -> f64 {
        self.spent_usd
    }

    /// Whether the cap stopped scheduling.
    pub fn exhausted(&self) -> bool {
        self.exhausted
    }
}

/// Deterministic unit selection.
pub fn select_units(
    mut units: Vec<PreparedUnit>,
    sample: Option<usize>,
    seed: u64,
    limit: Option<usize>,
) -> Vec<PreparedUnit> {
    if let Some(n) = sample {
        let mut keyed: Vec<(String, PreparedUnit)> = units
            .into_iter()
            .map(|unit| {
                let mut material = seed.to_be_bytes().to_vec();
                material.extend_from_slice(unit.key().as_bytes());
                (sha256_hex(material), unit)
            })
            .collect();
        keyed.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.key().cmp(b.1.key())));
        units = keyed.into_iter().take(n).map(|(_, unit)| unit).collect();
    }
    units.sort_by(|a, b| a.key().cmp(b.key()));
    if let Some(n) = limit {
        units.truncate(n);
    }
    units
}

/// Destination for scored records: an append-only JSONL file and/or memory.
pub struct RecordSink {
    file: Option<File>,
    /// Records written in this run, in write order.
    pub written: Vec<ScoredRecord>,
    started: Instant,
    total: usize,
    errors: usize,
    cost_usd: f64,
}

impl RecordSink {
    fn push(&mut self, record: ScoredRecord, cost: f64) -> Result<()> {
        if let Some(file) = self.file.as_mut() {
            let mut line = serde_json::to_string(&record).context("serialize scored record")?;
            line.push('\n');
            file.write_all(line.as_bytes())
                .context("append scored record")?;
            file.flush().context("flush scored record")?;
        }
        if record.status == ScoreStatus::ProviderError {
            self.errors += 1;
        }
        self.cost_usd += cost;
        self.written.push(record);
        let done = self.written.len();
        if done % PROGRESS_EVERY == 0 || done == self.total {
            let elapsed = self.started.elapsed().as_secs_f64();
            let eta = if done > 0 && self.total > done {
                elapsed / done as f64 * (self.total - done) as f64
            } else {
                0.0
            };
            eprintln!(
                "[1triage] progress {done}/{} records errors={} run_cost_usd={:.4} elapsed={elapsed:.1}s eta={eta:.1}s",
                self.total, self.errors, self.cost_usd
            );
        }
        Ok(())
    }
}

/// Records already present in an output directory.
#[derive(Debug, Default)]
pub struct PriorRecords {
    /// Complete records from the existing file.
    pub records: Vec<ScoredRecord>,
    /// Incomplete trailing lines that were discarded (zero or one).
    pub truncated_lines: usize,
}

/// Path of the scored JSONL file inside an output directory.
pub fn scored_path(out: &Path) -> PathBuf {
    out.join("scored.jsonl")
}

/// Open `<out>/scored.jsonl` for appending.
///
/// With `resume`, existing records are loaded, an incomplete final line is
/// truncated, and a newline is inserted if needed. Without `resume`, a
/// non-empty existing file is an error so runs are never silently mixed.
pub fn open_scored(out: &Path, resume: bool) -> Result<(File, PriorRecords)> {
    std::fs::create_dir_all(out).with_context(|| format!("create {}", out.display()))?;
    let path = scored_path(out);
    let mut prior = PriorRecords::default();
    if path.exists() {
        let size = std::fs::metadata(&path)?.len();
        if !resume && size > 0 {
            bail!(
                "{} already exists; pass --resume to continue it or choose a new --out",
                path.display()
            );
        }
        if resume {
            let loaded = load_scored(BufReader::new(File::open(&path)?))
                .with_context(|| format!("load {}", path.display()))?;
            let file = OpenOptions::new().write(true).open(&path)?;
            if loaded.truncated_lines > 0 {
                eprintln!(
                    "[1triage] warning: discarding incomplete final line of {}",
                    path.display()
                );
                file.set_len(loaded.valid_bytes)?;
            }
            drop(file);
            if loaded.needs_newline {
                OpenOptions::new()
                    .append(true)
                    .open(&path)?
                    .write_all(b"\n")?;
            }
            prior.records = loaded.records;
            prior.truncated_lines = loaded.truncated_lines;
        }
    }
    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .with_context(|| format!("open {}", path.display()))?;
    Ok((file, prior))
}

/// Scoring run settings.
#[derive(Debug, Clone)]
pub struct ScoringSettings {
    /// Tenant used for evaluation.
    pub tenant: String,
    /// Source normalizer name.
    pub source: String,
    /// Arms to score.
    pub arms: Vec<ScoringArm>,
    /// Maximum concurrent provider requests.
    pub concurrency: usize,
    /// Delay after each request, per worker.
    pub request_delay_ms: u64,
    /// Hard spend cap for this run.
    pub max_cost_usd: Option<f64>,
    /// Price assumption when cost is not reported.
    pub usd_per_mtok: f64,
}

/// Outcome of a scoring run.
#[derive(Debug)]
pub struct ScoringOutcome {
    /// Records written in this run.
    pub written: Vec<ScoredRecord>,
    /// Cost charged in this run.
    pub run_cost_usd: f64,
    /// Whether the budget stopped scheduling.
    pub budget_exhausted: bool,
}

/// Score every pending `(alert, arm)` pair.
///
/// Keys in `already_scored` are skipped; everything else (new, provider
/// errors, budget skips) is (re)attempted.
pub async fn score_units(
    pipeline: Arc<StandardPipeline>,
    units: &[PreparedUnit],
    already_scored: &BTreeSet<(String, ScoringArm)>,
    settings: &ScoringSettings,
    file: Option<File>,
) -> Result<ScoringOutcome> {
    let mut jobs: Vec<(usize, ScoringArm, Vec<AlertFeatures>)> = Vec::new();
    for (index, unit) in units.iter().enumerate() {
        for &arm in &settings.arms {
            let pending: Vec<AlertFeatures> = unit
                .alerts
                .iter()
                .filter(|a| !already_scored.contains(&(a.alert_id.clone(), arm)))
                .cloned()
                .collect();
            if !pending.is_empty() {
                jobs.push((index, arm, pending));
            }
        }
    }
    let total = jobs.iter().map(|(_, _, p)| p.len()).sum();
    let sink = Arc::new(Mutex::new(RecordSink {
        file,
        written: Vec::new(),
        started: Instant::now(),
        total,
        errors: 0,
        cost_usd: 0.0,
    }));
    let budget = Arc::new(Mutex::new(Budget::new(
        settings.max_cost_usd,
        settings.usd_per_mtok,
    )));
    let semaphore = Arc::new(Semaphore::new(settings.concurrency.max(1)));
    let mut tasks: JoinSet<Result<()>> = JoinSet::new();
    let mut warned = false;

    for (index, arm, pending) in jobs {
        let mut allowed = lock(&budget).allows_request();
        let permit = if allowed {
            let permit = semaphore.clone().acquire_owned().await?;
            // Re-check: in-flight requests may have crossed the cap while
            // this job waited for a permit.
            allowed = lock(&budget).allows_request();
            Some(permit)
        } else {
            None
        };
        if !allowed {
            drop(permit);
            if !warned {
                warned = true;
                eprintln!(
                    "[1triage] WARNING: BUDGET EXHAUSTED: run cost {:.4} USD reached --max-cost-usd {:.4}; remaining alerts are recorded as skipped (error_kind=budget) and can be retried with --resume",
                    lock(&budget).spent_usd(),
                    settings.max_cost_usd.unwrap_or(0.0)
                );
            }
            let mut sink = lock(&sink);
            for alert in &pending {
                sink.push(
                    unscored_record(
                        alert,
                        arm,
                        ScoreStatus::Skipped,
                        "budget",
                        "budget cap reached before this request was scheduled".into(),
                    ),
                    0.0,
                )?;
            }
            continue;
        }
        let permit = permit.expect("permit acquired when allowed");
        let pipeline = pipeline.clone();
        let sink = sink.clone();
        let budget = budget.clone();
        let unit = units[index].unit.clone();
        let tenant = settings.tenant.clone();
        let source = settings.source.clone();
        let delay = settings.request_delay_ms;
        tasks.spawn(async move {
            let opts = EvalOptions {
                include_enrichment: arm == ScoringArm::Enriched,
                trusted_facts: if arm == ScoringArm::Enriched {
                    unit.trusted_facts.clone()
                } else {
                    Vec::new()
                },
            };
            let result = pipeline
                .evaluate_alerts(&tenant, &source, unit.payload.clone(), &opts)
                .await;
            // A multi-alert payload is re-evaluated as a whole, so alerts that
            // were already scored still cost money: charge them too.
            let unrecorded: Vec<UsageLite> = match &result {
                Ok(evaluations) => evaluations
                    .iter()
                    .filter(|e| !pending.iter().any(|p| p.alert_id == e.alert.id))
                    .map(|e| UsageLite {
                        input_tokens: e.usage.input_tokens,
                        output_tokens: e.usage.output_tokens,
                        cost_usd: e.usage.cost,
                    })
                    .collect(),
                Err(_) => Vec::new(),
            };
            let records = convert_results(result, &pending, arm);
            let costs: Vec<f64> = {
                let mut budget = lock(&budget);
                for usage in &unrecorded {
                    budget.charge(usage);
                }
                records.iter().map(|r| budget.charge(&r.usage)).collect()
            };
            {
                let mut sink = lock(&sink);
                for (record, cost) in records.into_iter().zip(costs) {
                    sink.push(record, cost)?;
                }
            }
            if delay > 0 {
                tokio::time::sleep(Duration::from_millis(delay)).await;
            }
            drop(permit);
            Ok(())
        });
    }
    while let Some(joined) = tasks.join_next().await {
        joined.context("scoring task panicked")??;
    }
    let budget = lock(&budget).clone();
    let sink = Arc::try_unwrap(sink)
        .map_err(|_| anyhow::anyhow!("record sink still shared"))?
        .into_inner()
        .map_err(|_| anyhow::anyhow!("record sink poisoned"))?;
    Ok(ScoringOutcome {
        written: sink.written,
        run_cost_usd: budget.spent_usd(),
        budget_exhausted: budget.exhausted(),
    })
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn convert_results(
    result: Result<Vec<AlertEvaluation>, triage_server::pipeline::PipelineError>,
    pending: &[AlertFeatures],
    arm: ScoringArm,
) -> Vec<ScoredRecord> {
    match result {
        Ok(evaluations) => {
            let mut by_id: HashMap<&str, &AlertEvaluation> = HashMap::new();
            for evaluation in &evaluations {
                by_id
                    .entry(evaluation.alert.id.as_str())
                    .or_insert(evaluation);
            }
            pending
                .iter()
                .map(|base| match by_id.get(base.alert_id.as_str()) {
                    Some(evaluation) => record_from_evaluation(evaluation, base, arm),
                    None => unscored_record(
                        base,
                        arm,
                        ScoreStatus::ProviderError,
                        "pipeline",
                        "alert missing from pipeline evaluation".into(),
                    ),
                })
                .collect()
        }
        Err(error) => pending
            .iter()
            .map(|base| {
                unscored_record(
                    base,
                    arm,
                    ScoreStatus::ProviderError,
                    "pipeline",
                    error.to_string(),
                )
            })
            .collect(),
    }
}

/// Collapse records to one per `(alert_id, arm)`: a `Scored` record wins,
/// otherwise the latest. Output is sorted by key so downstream analysis is
/// independent of write order.
pub fn effective_records(records: Vec<ScoredRecord>) -> Vec<ScoredRecord> {
    let mut map: BTreeMap<(String, ScoringArm), ScoredRecord> = BTreeMap::new();
    for record in records {
        let key = (record.features.alert_id.clone(), record.arm);
        match map.get(&key) {
            Some(existing)
                if existing.status == ScoreStatus::Scored
                    && record.status != ScoreStatus::Scored => {}
            _ => {
                map.insert(key, record);
            }
        }
    }
    map.into_values().collect()
}

/// Keys that already have a successful score.
pub fn scored_keys(records: &[ScoredRecord]) -> BTreeSet<(String, ScoringArm)> {
    records
        .iter()
        .filter(|r| r.status == ScoreStatus::Scored)
        .map(|r| (r.features.alert_id.clone(), r.arm))
        .collect()
}

/// Record counts by status name.
pub fn status_counts(records: &[ScoredRecord]) -> BTreeMap<String, usize> {
    let mut counts = BTreeMap::new();
    for name in ["scored", "provider_error", "skipped"] {
        counts.insert(name.to_string(), 0);
    }
    for record in records {
        *counts
            .entry(status_name(record.status).to_string())
            .or_default() += 1;
    }
    counts
}

/// Sorted distinct model identities observed in records.
pub fn models_observed(records: &[ScoredRecord]) -> Vec<String> {
    records
        .iter()
        .filter_map(|r| r.model.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn content_hash_ignores_ids_and_timestamps_but_not_content() {
        let fixture = json!({
            "schema": "1triage.eval-alert/v1", "id": "a", "time": "2026-01-01T00:00:00Z",
            "source": {"rule_id":"r", "rule":"rule"}, "severity_original":"high",
            "evidence": [{"id":"inner-a", "timestamp":"old", "@timestamp":"old",
                "nested":{"time":"old", "schema":"v1", "description":"same"}}]
        });
        let mut twin = fixture.clone();
        twin["id"] = json!("b");
        twin["time"] = json!("2026-01-02T00:00:00Z");
        twin["evidence"][0]["id"] = json!("inner-b");
        twin["evidence"][0]["timestamp"] = json!("new");
        twin["evidence"][0]["@timestamp"] = json!("new");
        twin["evidence"][0]["nested"]["time"] = json!("new");
        twin["evidence"][0]["nested"]["schema"] = json!("v2");
        let mut changed = twin.clone();
        changed["evidence"][0]["nested"]["description"] = json!("different");
        let pipeline = StandardPipeline::new(
            triage_server::store::Store::open_memory().unwrap(),
            Arc::new(MockProvider::default()),
            "http://localhost",
        )
        .unwrap();
        let mut hashes = Vec::new();
        for payload in [fixture, twin, changed] {
            let result = pipeline
                .evaluate_alerts("tenant", "generic", payload, &EvalOptions::default())
                .await
                .unwrap();
            hashes.push(content_hash(&result[0].alert).unwrap());
        }
        assert_eq!(hashes[0], hashes[1]);
        assert_ne!(hashes[0], hashes[2]);
    }

    fn features(id: &str) -> AlertFeatures {
        AlertFeatures {
            alert_id: id.into(),
            source: "generic".into(),
            rule_id: None,
            rule_name: None,
            severity_rank: None,
            time: None,
            correlation_key: "k".into(),
            content_hash: "h".into(),
            guard_detected: false,
            guard_score: 0.0,
            facts: Vec::new(),
        }
    }

    #[test]
    fn reported_cost_wins_over_token_estimate() {
        let usage = UsageLite {
            input_tokens: 1_000_000,
            output_tokens: 0,
            cost_usd: Some(0.01),
        };
        assert_eq!(record_cost(&usage, 0.30), 0.01);
        let usage = UsageLite {
            input_tokens: 600_000,
            output_tokens: 400_000,
            cost_usd: None,
        };
        assert!((record_cost(&usage, 0.30) - 0.30).abs() < 1e-12);
        let usage = UsageLite {
            input_tokens: 1000,
            output_tokens: 0,
            cost_usd: Some(f64::NAN),
        };
        assert!((record_cost(&usage, 2.0) - 0.002).abs() < 1e-12);
    }

    #[test]
    fn cap_stops_scheduling_and_stays_stopped() {
        let mut budget = Budget::new(Some(0.05), 0.30);
        assert!(budget.allows_request());
        budget.charge(&UsageLite {
            input_tokens: 0,
            output_tokens: 0,
            cost_usd: Some(0.03),
        });
        assert!(budget.allows_request());
        budget.charge(&UsageLite {
            input_tokens: 100_000,
            output_tokens: 0,
            cost_usd: None,
        });
        // 0.03 + 0.03 = 0.06 >= 0.05
        assert!(!budget.allows_request());
        assert!(budget.exhausted());
        assert!((budget.spent_usd() - 0.06).abs() < 1e-12);
        assert!(!budget.allows_request());
    }

    #[test]
    fn unlimited_budget_never_exhausts() {
        let mut budget = Budget::new(None, 0.30);
        budget.charge(&UsageLite {
            input_tokens: u64::MAX,
            output_tokens: u64::MAX,
            cost_usd: None,
        });
        assert!(budget.allows_request());
        assert!(!budget.exhausted());
    }

    #[test]
    fn zero_cap_skips_everything() {
        let mut budget = Budget::new(Some(0.0), 0.30);
        assert!(!budget.allows_request());
    }

    #[test]
    fn effective_records_prefers_scored_then_latest() {
        let skipped = unscored_record(
            &features("a"),
            ScoringArm::Enriched,
            ScoreStatus::Skipped,
            "budget",
            "x".into(),
        );
        let mut scored = skipped.clone();
        scored.status = ScoreStatus::Scored;
        let error = unscored_record(
            &features("a"),
            ScoringArm::Enriched,
            ScoreStatus::ProviderError,
            "timeout",
            "y".into(),
        );
        let out = effective_records(vec![skipped.clone(), scored.clone(), error.clone()]);
        assert_eq!(out, vec![scored]);
        let out = effective_records(vec![skipped, error.clone()]);
        assert_eq!(out, vec![error]);
    }

    #[test]
    fn selection_is_deterministic() {
        let units: Vec<PreparedUnit> = ["c", "a", "d", "b", "e"]
            .iter()
            .map(|id| PreparedUnit {
                unit: ScoringUnit {
                    origin: id.to_string(),
                    payload: Value::Null,
                    trusted_facts: Vec::new(),
                },
                alerts: vec![features(id)],
            })
            .collect();
        let keys = |units: Vec<PreparedUnit>| {
            units
                .iter()
                .map(|u| u.key().to_string())
                .collect::<Vec<_>>()
        };
        assert_eq!(
            keys(select_units(units.clone(), None, 0, Some(2))),
            ["a", "b"]
        );
        let first = keys(select_units(units.clone(), Some(3), 7, None));
        let again = keys(select_units(units.clone(), Some(3), 7, None));
        assert_eq!(first.len(), 3);
        assert_eq!(first, again);
        let mut sorted = first.clone();
        sorted.sort();
        assert_eq!(first, sorted);
    }

    #[test]
    fn arms_parse_and_dedupe() {
        assert_eq!(
            parse_arms("enriched, unenriched,enriched").unwrap(),
            vec![ScoringArm::Enriched, ScoringArm::Unenriched]
        );
        assert!(parse_arms("bogus").is_err());
        assert!(parse_arms("").is_err());
    }
}
