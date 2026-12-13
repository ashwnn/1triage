//! Export persisted case decisions without contacting a provider.

use crate::scoring::features_from_parts;
use anyhow::{bail, Context, Result};
use chrono::{DateTime, Utc};
use clap::Args;
use rusqlite::{params, Connection, OpenFlags};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use triage_core::{
    assess_prompt_injection, canonical_json_value, Alert, Answer, Fact, ModelInfo, Usage,
};
use triage_eval::record::{
    PolicyDecision, ScoreStatus, ScoredRecord, ScoringArm, UsageLite, SCORED_SCHEMA,
};
use uuid::Uuid;

#[derive(Debug, Clone, Args)]
pub struct ExportArgs {
    /// SQLite database containing stored cases.
    #[arg(long)]
    pub database: PathBuf,
    /// Limit to a tenant (default: all tenants).
    #[arg(long)]
    pub tenant: Option<String>,
    /// Include alerts received at or after this RFC3339 time.
    #[arg(long, value_parser = parse_time)]
    pub since: Option<DateTime<Utc>>,
    /// Include alerts received before this RFC3339 time.
    #[arg(long, value_parser = parse_time)]
    pub until: Option<DateTime<Utc>>,
    /// Scored JSONL output; export_manifest.json is written beside it.
    #[arg(long)]
    pub out: PathBuf,
}

fn parse_time(text: &str) -> std::result::Result<DateTime<Utc>, String> {
    DateTime::parse_from_rfc3339(text)
        .map(|time| time.with_timezone(&Utc))
        .map_err(|_| "expected an RFC3339 timestamp".into())
}

#[derive(Deserialize)]
struct StoredDecision {
    action: String,
    requested_action: String,
    #[serde(default)]
    policy: Option<String>,
    #[serde(default)]
    shadowed: bool,
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    unscored: bool,
    #[serde(default)]
    answers: BTreeMap<String, Answer>,
    #[serde(default)]
    raw_answers: Option<BTreeMap<String, Answer>>,
    #[serde(default)]
    facts: Option<Vec<Fact>>,
    #[serde(default)]
    model: Option<ModelInfo>,
    #[serde(default)]
    usage: Usage,
    #[serde(default)]
    prompt_injection_guard: StoredGuard,
}

#[derive(Default, Deserialize)]
struct StoredGuard {
    #[serde(default)]
    score: f64,
    #[serde(default)]
    model_probability: Option<f64>,
}

#[derive(Default)]
struct Counts {
    records: usize,
    scored: usize,
    provider_error: usize,
    shadow: usize,
    enforce: usize,
    unknown_mode: usize,
    compacted_facts: usize,
    missing_facts: usize,
    reconstructed_raw_answers: usize,
    missing_decisions: usize,
}

impl Counts {
    fn policy_mode(&self) -> &'static str {
        match (self.shadow > 0, self.enforce > 0, self.unknown_mode > 0) {
            (_, _, true) | (false, false, false) => "unknown",
            (true, true, false) => "mixed",
            (true, false, false) => "shadow",
            (false, true, false) => "enforce",
        }
    }
}

fn restored_answers(decision: &StoredDecision) -> BTreeMap<String, Answer> {
    if let Some(answers) = &decision.raw_answers {
        return answers.clone();
    }
    let mut answers = decision.answers.clone();
    match decision.prompt_injection_guard.model_probability {
        Some(original) => match answers.get_mut("is_prompt_injection") {
            Some(Answer::Noul {
                probability,
                confidence,
            }) => {
                if decision.prompt_injection_guard.score > 0.0 {
                    *confidence = None;
                }
                *probability = original;
            }
            _ => {
                answers.insert("is_prompt_injection".into(), Answer::noul(original));
            }
        },
        None if decision.prompt_injection_guard.score > 0.0 => {
            answers.remove("is_prompt_injection");
        }
        None => {}
    }
    answers
}

fn record(
    alert: Alert,
    source: &str,
    decision: StoredDecision,
    state: Option<Value>,
    payload: Option<Value>,
    counts: &mut Counts,
) -> Result<ScoredRecord> {
    let facts = if let Some(facts) = &decision.facts {
        facts.clone()
    } else if let Some(facts) = payload.as_ref().and_then(|value| value.get("enrichment")) {
        counts.compacted_facts += 1;
        serde_json::from_value::<Vec<Fact>>(facts.clone()).context("invalid stored enrichment")?
    } else {
        counts.missing_facts += 1;
        Vec::new()
    };
    if decision.raw_answers.is_none() {
        counts.reconstructed_raw_answers += 1;
    }
    let raw_answers = restored_answers(&decision);
    let guard = assess_prompt_injection(std::slice::from_ref(&alert));
    let features = features_from_parts(&alert, &facts, &guard, source)?;
    let status = if decision.unscored {
        counts.provider_error += 1;
        ScoreStatus::ProviderError
    } else {
        counts.scored += 1;
        ScoreStatus::Scored
    };
    match decision.mode.as_deref() {
        Some("shadow") => counts.shadow += 1,
        Some("enforce") => counts.enforce += 1,
        _ => counts.unknown_mode += 1,
    }
    counts.records += 1;
    Ok(ScoredRecord {
        schema: SCORED_SCHEMA.into(),
        arm: ScoringArm::Enriched,
        status,
        error_kind: decision.unscored.then(|| "provider_error".into()),
        error: None,
        features,
        raw_answers,
        effective_answers: decision.answers,
        policy: Some(PolicyDecision {
            action: decision.action,
            requested_action: decision.requested_action,
            rule: decision.policy,
            shadowed: decision.shadowed,
            mode: decision.mode,
        }),
        latency_ms: 0.0,
        latency_unknown: true,
        usage: UsageLite {
            input_tokens: decision.usage.input_tokens,
            output_tokens: decision.usage.output_tokens,
            cost_usd: decision.usage.cost,
            cost_complete: decision.usage.cost_complete,
            unpriced_tokens: decision.usage.unpriced_tokens,
            unknown_cost_calls: decision.usage.unknown_cost_calls,
        },
        model: decision.model.map(|model| model.qualified_name()),
        state_bytes: state
            .as_ref()
            .map(|state| canonical_json_value(state).len())
            .unwrap_or(0),
        charged_usd: 0.0,
        run_id: String::new(),
    })
}

struct TemporaryFile(PathBuf);

impl TemporaryFile {
    fn create(directory: &Path) -> Result<(Self, File)> {
        let path = directory.join(format!(".1triage-export-{}.tmp", Uuid::new_v4().simple()));
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .with_context(|| format!("create {}", path.display()))?;
        Ok((Self(path), file))
    }

    fn replace(&self, target: &Path) -> Result<()> {
        fs::rename(&self.0, target).with_context(|| format!("write {}", target.display()))
    }
}

impl Drop for TemporaryFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// Execute `export`.
pub fn run(args: ExportArgs) -> Result<()> {
    if args
        .since
        .zip(args.until)
        .is_some_and(|(since, until)| since >= until)
    {
        bail!("--since must be earlier than --until");
    }
    let database = fs::canonicalize(&args.database)
        .with_context(|| format!("open database {}", args.database.display()))?;
    let directory = args
        .out
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let manifest_path = directory.join("export_manifest.json");
    if args
        .out
        .file_name()
        .is_some_and(|name| name == "export_manifest.json")
    {
        bail!("--out cannot be named export_manifest.json");
    }
    let mut protected = vec![database.clone()];
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut name = database.as_os_str().to_os_string();
        name.push(suffix);
        protected.push(PathBuf::from(name));
    }
    for path in [&args.out, &manifest_path] {
        let resolved = if path.exists() {
            Some(fs::canonicalize(path)?)
        } else {
            path.parent()
                .filter(|parent| !parent.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."))
                .canonicalize()
                .ok()
                .and_then(|parent| path.file_name().map(|name| parent.join(name)))
        };
        if resolved.is_some_and(|path| protected.contains(&path)) {
            bail!("output cannot overwrite the database or its SQLite sidecars");
        }
    }
    let conn = Connection::open_with_flags(&database, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .with_context(|| format!("open database {}", database.display()))?;
    conn.busy_timeout(std::time::Duration::from_secs(5))?;
    let mut stmt = conn
        .prepare(
            "SELECT c.id, c.tenant_id, a.tenant_id, a.source, a.received_at, a.alert_json,
                c.decision_json, c.state_json, c.payload_json
         FROM cases c JOIN case_alerts ca ON ca.case_id = c.id
         JOIN alerts a ON a.id = ca.alert_id
         WHERE (?1 IS NULL OR a.tenant_id = ?1)
         ORDER BY a.received_at, a.tenant_id, a.id, c.id",
        )
        .context("query stored case decisions")?;
    fs::create_dir_all(directory).with_context(|| format!("create {}", directory.display()))?;
    let (temporary, file) = TemporaryFile::create(directory)?;
    let mut writer = BufWriter::new(file);
    let mut rows = stmt.query(params![args.tenant])?;
    let mut counts = Counts::default();
    let mut cases = BTreeSet::new();
    let mut alerts = BTreeSet::new();
    while let Some(row) = rows.next()? {
        let case_id: String = row.get(0)?;
        let case_tenant: String = row.get(1)?;
        let alert_tenant: String = row.get(2)?;
        let source: String = row.get(3)?;
        let received_text: String = row.get(4)?;
        let received = parse_time(&received_text)
            .map_err(|error| anyhow::anyhow!("case {case_id}: {error}"))?;
        if args.since.is_some_and(|since| received < since)
            || args.until.is_some_and(|until| received >= until)
        {
            continue;
        }
        if case_tenant != alert_tenant {
            bail!("case {case_id} has an alert from another tenant");
        }
        let decision_text: Option<String> = row.get(6)?;
        let Some(decision_text) = decision_text else {
            counts.missing_decisions += 1;
            continue;
        };
        let alert_text: String = row.get(5)?;
        let alert: Alert = serde_json::from_str(&alert_text)
            .with_context(|| format!("invalid alert in case {case_id}"))?;
        if alert.tenant_id != alert_tenant {
            bail!("case {case_id} has inconsistent alert tenant");
        }
        if !alerts.insert((alert_tenant, alert.id.clone())) {
            bail!("alert {} is attached to multiple cases", alert.id);
        }
        let decision: StoredDecision = serde_json::from_str(&decision_text)
            .with_context(|| format!("invalid decision in case {case_id}"))?;
        let state = row
            .get::<_, Option<String>>(7)?
            .map(|text| serde_json::from_str(&text))
            .transpose()
            .with_context(|| format!("invalid state in case {case_id}"))?;
        let payload = row
            .get::<_, Option<String>>(8)?
            .map(|text| serde_json::from_str(&text))
            .transpose()
            .with_context(|| format!("invalid payload in case {case_id}"))?;
        let record = record(alert, &source, decision, state, payload, &mut counts)
            .with_context(|| format!("export case {case_id}"))?;
        serde_json::to_writer(&mut writer, &record)?;
        writer.write_all(b"\n")?;
        cases.insert(case_id);
    }
    writer.flush()?;
    drop(writer);
    let manifest = json!({
        "schema": "1triage.export-manifest/v1",
        "database": database,
        "tenant": args.tenant,
        "since": args.since,
        "until": args.until,
        "time_field": "received_at",
        "time_window": "[since, until)",
        "policy_mode": counts.policy_mode(),
        "binary_commit": env!("TRIAGE_BINARY_GIT_COMMIT"),
        "usage_accounting": "case usage is repeated per attached alert and may double-count case spend",
        "counts": {
            "records": counts.records,
            "cases": cases.len(),
            "scored": counts.scored,
            "provider_error": counts.provider_error,
            "shadow": counts.shadow,
            "enforce": counts.enforce,
            "unknown_mode": counts.unknown_mode,
            "compacted_facts": counts.compacted_facts,
            "missing_facts": counts.missing_facts,
            "reconstructed_raw_answers": counts.reconstructed_raw_answers,
            "latency_unknown": counts.records,
            "missing_decisions": counts.missing_decisions,
        }
    });
    let (manifest_temp, mut manifest_file) = TemporaryFile::create(directory)?;
    serde_json::to_writer_pretty(&mut manifest_file, &manifest)?;
    writeln!(manifest_file)?;
    manifest_file.flush()?;
    drop(manifest_file);
    temporary.replace(&args.out)?;
    manifest_temp.replace(&manifest_path)?;
    eprintln!("[1triage] exported {} alerts from {} cases ({} scored, {} provider errors, {} without decisions; policy_mode: {}); manifest: {}",
        counts.records, cases.len(), counts.scored, counts.provider_error, counts.missing_decisions, counts.policy_mode(), manifest_path.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_guard_only_restores_known_original_injection_probability() {
        let mut decision: StoredDecision = serde_json::from_value(json!({
            "action": "annotate", "requested_action": "escalate", "shadowed": true,
            "answers": {"is_prompt_injection": {"type": "noul", "probability": 0.95, "confidence": 0.95}},
            "prompt_injection_guard": {"score": 0.95, "model_probability": 0.12}
        })).unwrap();
        let restored = restored_answers(&decision);
        assert_eq!(restored["is_prompt_injection"], Answer::noul(0.12));
        decision.prompt_injection_guard.model_probability = Some(0.95);
        assert_eq!(
            restored_answers(&decision)["is_prompt_injection"],
            Answer::noul(0.95)
        );
        decision.prompt_injection_guard.model_probability = None;
        assert!(!restored_answers(&decision).contains_key("is_prompt_injection"));
        decision.prompt_injection_guard.score = 0.0;
        assert_eq!(restored_answers(&decision), decision.answers);
        decision.raw_answers = Some(
            [(
                "is_prompt_injection".into(),
                Answer::noul_with_confidence(0.3, 0.7),
            )]
            .into_iter()
            .collect(),
        );
        assert_eq!(restored_answers(&decision), decision.raw_answers.unwrap());
    }
}
