//! Resumable, budgeted scoring engine shared by `eval` and `replay`.
//!
//! The scoring phase is the only phase that talks to a decision provider. It
//! writes one [`ScoredRecord`] per `(alert_id, arm)` and never computes
//! metrics: all analysis lives in `triage-eval`.

use anyhow::{bail, Context, Result};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions};
use std::io::{BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use triage_core::{
    canonical_json_value, sha256_hex, Alert, Fact, PromptInjectionAssessment, StateBuilder,
};
use triage_eval::record::{
    load_scored, AlertFeatures, FactLite, PolicyDecision, ScoreStatus, ScoredRecord, ScoringArm,
    UsageLite, SCORED_SCHEMA,
};
use triage_server::service::{
    AlertEvaluation, EvalOptions, EvaluationStatus, PreparedEvaluation, StandardPipeline,
};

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
    /// Features of each alert the payload normalizes into.
    pub alerts: Vec<AlertFeatures>,
    /// Exact provider-ready states for each alert and arm.
    pub states: BTreeMap<(String, ScoringArm), PreparedEvaluation>,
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

/// Normalize every unit with the production path and compute features.
pub async fn prepare_units(
    tenant: &str,
    source: &str,
    units: Vec<ScoringUnit>,
    pipeline: &StandardPipeline,
) -> Result<Prepared> {
    let mut prepared = Prepared::default();
    let mut seen = BTreeSet::new();
    for unit in units {
        let opts = EvalOptions {
            include_enrichment: true,
            trusted_facts: unit.trusted_facts.clone(),
        };
        match pipeline
            .prepare_alerts(tenant, source, unit.payload.clone(), &opts)
            .await
        {
            Ok(evaluations) => {
                let mut alerts = Vec::new();
                let mut states = BTreeMap::new();
                for evaluation in evaluations {
                    let features = features_from_parts(
                        &evaluation.alert,
                        &evaluation.facts,
                        &evaluation.guard,
                        source,
                    )?;
                    if seen.insert(features.alert_id.clone()) {
                        states.insert(
                            (features.alert_id.clone(), ScoringArm::Enriched),
                            evaluation,
                        );
                        alerts.push(features);
                    } else {
                        prepared.duplicate_alert_ids.push(features.alert_id);
                    }
                }
                if !alerts.is_empty() {
                    let plain = pipeline
                        .prepare_alerts(
                            tenant,
                            source,
                            unit.payload.clone(),
                            &EvalOptions {
                                include_enrichment: false,
                                trusted_facts: Vec::new(),
                            },
                        )
                        .await
                        .map_err(|e| anyhow::anyhow!("prepare alert-only state: {e}"))?;
                    for evaluation in plain {
                        states
                            .entry((evaluation.alert.id.clone(), ScoringArm::Unenriched))
                            .or_insert(evaluation);
                    }
                    prepared.units.push(PreparedUnit { alerts, states });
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

pub fn features_from_parts(
    alert: &Alert,
    facts: &[Fact],
    guard: &PromptInjectionAssessment,
    source: &str,
) -> Result<AlertFeatures> {
    Ok(AlertFeatures {
        alert_id: alert.id.clone(),
        source: source.to_string(),
        rule_id: non_empty(&alert.rule.id),
        rule_name: non_empty(&alert.rule.name),
        severity_rank: alert.normalized_severity().map(|s| s.rank()),
        time: time_known(alert).then_some(alert.time),
        correlation_key: alert.correlation_key(),
        content_hash: content_hash(alert)?,
        guard_detected: guard.detected,
        guard_score: guard.score,
        facts: fact_lite(facts),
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
            mode: None,
        }),
        latency_ms: evaluation.latency_ms,
        latency_unknown: false,
        usage: UsageLite {
            input_tokens: evaluation.usage.input_tokens,
            output_tokens: evaluation.usage.output_tokens,
            cost_usd: evaluation.usage.cost,
            cost_complete: evaluation.usage.cost_complete,
            unpriced_tokens: evaluation.usage.unpriced_tokens,
            unknown_cost_calls: evaluation.usage.unknown_cost_calls,
        },
        model: evaluation.model.as_ref().map(|m| m.qualified_name()),
        state_bytes: canonical_json_value(&evaluation.state).len(),
        charged_usd: 0.0,
        run_id: String::new(),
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
        latency_unknown: true,
        usage: UsageLite::default(),
        model: None,
        state_bytes: 0,
        charged_usd: 0.0,
        run_id: String::new(),
    }
}

/// Cost attributed to one record: provider-reported cost when present,
/// otherwise total tokens priced at `usd_per_mtok` per million tokens.
pub fn record_cost(usage: &UsageLite, usd_per_mtok: f64) -> f64 {
    match usage.cost_usd {
        Some(cost) if cost.is_finite() && cost >= 0.0 => {
            cost + if usage.cost_complete {
                0.0
            } else {
                usage.unpriced_tokens as f64 * usd_per_mtok / 1_000_000.0
            }
        }
        _ => {
            let tokens = usage.input_tokens.saturating_add(usage.output_tokens);
            tokens as f64 * usd_per_mtok / 1_000_000.0
        }
    }
}

/// Estimated reservation-based spend limit for this run.
#[derive(Debug, Clone)]
pub struct Budget {
    cap_usd: Option<f64>,
    usd_per_mtok: f64,
    spent_usd: f64,
    outstanding_usd: f64,
    exhausted: bool,
}

impl Budget {
    /// New budget. `cap_usd = None` means unlimited.
    pub fn new(cap_usd: Option<f64>, usd_per_mtok: f64) -> Self {
        Self {
            cap_usd,
            usd_per_mtok,
            spent_usd: 0.0,
            outstanding_usd: 0.0,
            exhausted: false,
        }
    }

    /// Reserve an estimated cost before starting a request.
    pub fn reserve(&mut self, amount: f64) -> bool {
        if self
            .cap_usd
            .is_some_and(|cap| self.spent_usd + self.outstanding_usd + amount > cap)
        {
            self.exhausted = true;
            return false;
        }
        self.outstanding_usd += amount;
        true
    }

    /// Settle reported usage, retaining the reservation on error.
    pub fn settle(&mut self, reserved: f64, calls: usize, usage: Option<&UsageLite>) -> f64 {
        self.outstanding_usd = (self.outstanding_usd - reserved).max(0.0);
        let charged = usage.map_or(reserved, |usage| {
            if usage.cost_usd.is_none() && usage.input_tokens == 0 && usage.output_tokens == 0 {
                reserved
            } else {
                let unknown = if calls == 0 {
                    0.0
                } else {
                    reserved * usage.unknown_cost_calls.min(calls) as f64 / calls as f64
                };
                record_cost(usage, self.usd_per_mtok) + unknown
            }
        });
        self.spent_usd += charged;
        charged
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
    /// Number of HTTP calls to reserve for each decision.
    pub reservation_calls: usize,
    /// Current invocation.
    pub run_id: String,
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
    let mut jobs: Vec<(usize, ScoringArm, AlertFeatures)> = Vec::new();
    for (index, unit) in units.iter().enumerate() {
        for &arm in &settings.arms {
            for alert in &unit.alerts {
                if !already_scored.contains(&(alert.alert_id.clone(), arm)) {
                    jobs.push((index, arm, alert.clone()));
                }
            }
        }
    }
    let total = jobs.len();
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

    for (index, arm, alert) in jobs {
        let prepared = units[index]
            .states
            .get(&(alert.alert_id.clone(), arm))
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("missing prepared state size for {}", alert.alert_id))?;
        let state_bytes = canonical_json_value(&prepared.state).len();
        let estimate = (state_bytes as f64 / 3.5 + 64.0)
            * settings.reservation_calls as f64
            * settings.usd_per_mtok
            / 1_000_000.0;
        let permit = semaphore.clone().acquire_owned().await?;
        if !lock(&budget).reserve(estimate) {
            drop(permit);
            if !warned {
                warned = true;
                eprintln!(
                    "[1triage] WARNING: ESTIMATED SPEND LIMIT: settled cost {:.4} USD plus reservations exceeds --max-cost-usd {:.4}; unscheduled alerts are recorded as skipped (error_kind=budget)",
                    lock(&budget).spent_usd(),
                    settings.max_cost_usd.unwrap_or(0.0)
                );
            }
            let mut record = unscored_record(
                &alert,
                arm,
                ScoreStatus::Skipped,
                "budget",
                "estimated spend limit prevented scheduling".into(),
            );
            record.run_id = settings.run_id.clone();
            lock(&sink).push(record, 0.0)?;
            continue;
        }
        let pipeline = pipeline.clone();
        let sink = sink.clone();
        let budget = budget.clone();
        let delay = settings.request_delay_ms;
        let calls = settings.reservation_calls;
        let run_id = settings.run_id.clone();
        tasks.spawn(async move {
            let result = pipeline.evaluate_prepared(prepared).await;
            let mut record = match result {
                Ok(evaluation) => record_from_evaluation(&evaluation, &alert, arm),
                Err(error) => unscored_record(
                    &alert,
                    arm,
                    ScoreStatus::ProviderError,
                    "pipeline",
                    error.to_string(),
                ),
            };
            let usage = (record.status == ScoreStatus::Scored).then_some(&record.usage);
            record.charged_usd = lock(&budget).settle(estimate, calls, usage);
            record.run_id = run_id;
            let cost = record.charged_usd;
            lock(&sink).push(record, cost)?;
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
    use triage_providers::MockProvider;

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
            ..UsageLite::default()
        };
        assert_eq!(record_cost(&usage, 0.30), 0.01);
        let usage = UsageLite {
            input_tokens: 600_000,
            output_tokens: 400_000,
            cost_usd: None,
            ..UsageLite::default()
        };
        assert!((record_cost(&usage, 0.30) - 0.30).abs() < 1e-12);
        let usage = UsageLite {
            input_tokens: 1000,
            output_tokens: 0,
            cost_usd: Some(f64::NAN),
            ..UsageLite::default()
        };
        assert!((record_cost(&usage, 2.0) - 0.002).abs() < 1e-12);
        let usage = UsageLite {
            input_tokens: 1_000_000,
            output_tokens: 0,
            cost_usd: Some(0.01),
            cost_complete: false,
            unpriced_tokens: 100_000,
            unknown_cost_calls: 0,
        };
        assert!((record_cost(&usage, 0.30) - 0.04).abs() < 1e-12);
    }

    #[test]
    fn reservations_include_outstanding_and_errors_keep_the_estimate() {
        let mut budget = Budget::new(Some(0.05), 0.30);
        assert!(budget.reserve(0.03));
        assert!(!budget.reserve(0.03));
        assert!(budget.exhausted());
        assert_eq!(budget.settle(0.03, 1, None), 0.03);
        assert!(budget.reserve(0.02));
        assert_eq!(
            budget.settle(
                0.02,
                1,
                Some(&UsageLite {
                    cost_usd: Some(0.01),
                    ..UsageLite::default()
                })
            ),
            0.01
        );
        assert!((budget.spent_usd() - 0.04).abs() < 1e-12);
    }

    #[test]
    fn unlimited_budget_never_exhausts() {
        let mut budget = Budget::new(None, 0.30);
        assert!(budget.reserve(1.0));
        budget.settle(
            1.0,
            1,
            Some(&UsageLite {
                input_tokens: u64::MAX,
                output_tokens: u64::MAX,
                cost_usd: None,
                ..UsageLite::default()
            }),
        );
        assert!(budget.reserve(1.0));
        assert!(!budget.exhausted());
    }

    #[test]
    fn zero_cap_skips_everything() {
        let mut budget = Budget::new(Some(0.0), 0.30);
        assert!(!budget.reserve(0.001));
    }

    #[test]
    fn successful_fallback_charges_for_failed_provider_estimate() {
        let mut budget = Budget::new(Some(1.0), 1.0);
        assert!(budget.reserve(0.08));
        let usage = UsageLite {
            cost_usd: Some(0.01),
            cost_complete: false,
            unknown_cost_calls: 1,
            ..UsageLite::default()
        };
        assert!((budget.settle(0.08, 2, Some(&usage)) - 0.05).abs() < 1e-12);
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
        assert!(
            skipped.latency_unknown,
            "non-attempts have no measured latency"
        );
        assert!(
            error.latency_unknown,
            "pipeline construction failures have no measured latency"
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
                alerts: vec![features(id)],
                states: BTreeMap::new(),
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
