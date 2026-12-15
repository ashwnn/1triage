//! `1triage replay`: score historical SIEM alerts (JSONL), optionally
//! joined with analyst dispositions for analysis.

use crate::args::{self, AnalysisArgs, EvidenceClass, GateArgs, ScoringArgs, SplitArg};
use crate::eval_cmd::run_summary;
use crate::outputs::{coverage_failures, emit, finish, Finish};
use crate::scoring::{self, arm_name, ScoringUnit, UnitError};
use crate::{manifest, session};
use anyhow::{bail, Context, Result};
use clap::Args;
use serde::Serialize;
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::path::PathBuf;
use triage_eval::record::ScoredRecord;
use triage_eval::ReportContext;

/// Stdout schema for replay without labels.
pub const REPLAY_SCHEMA: &str = "1triage.replay-result/v1";

/// `replay` flags.
#[derive(Debug, Clone, Args, Serialize)]
pub struct ReplayArgs {
    /// Source normalizer (generic, wazuh, sentinel, elastic, splunk, opensearch, graylog).
    #[arg(long, default_value = "generic")]
    pub source: String,
    /// JSONL input: one SIEM payload per line.
    #[arg(long = "input", value_name = "FILE")]
    pub input: Option<PathBuf>,
    /// JSONL input (positional alias for --input).
    #[arg(value_name = "INPUT", conflicts_with = "input")]
    pub input_positional: Option<PathBuf>,
    /// Analyst dispositions / labels JSONL.
    #[arg(long)]
    pub labels: Option<PathBuf>,
    /// Show deterministic baselines in the report (analysis.json always has them).
    #[arg(long)]
    pub compare_baselines: bool,
    /// Calibration/test split.
    #[arg(long, value_enum, default_value = "temporal")]
    pub split: SplitArg,
    /// Evidence class.
    #[arg(long, value_enum, default_value = "replay")]
    pub evidence_class: EvidenceClass,
    /// Scoring flags.
    #[command(flatten)]
    #[serde(flatten)]
    pub scoring: ScoringArgs,
    /// Analysis flags.
    #[command(flatten)]
    #[serde(flatten)]
    pub analysis: AnalysisArgs,
    /// Quality gates.
    #[command(flatten)]
    #[serde(flatten)]
    pub gates: GateArgs,
}

/// Parse JSONL into units; malformed lines are returned, never fatal.
pub fn parse_lines(text: &str) -> (Vec<ScoringUnit>, Vec<UnitError>) {
    let mut units = Vec::new();
    let mut malformed = Vec::new();
    for (index, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let origin = format!("line {}", index + 1);
        match serde_json::from_str::<Value>(line) {
            Ok(payload) => units.push(ScoringUnit {
                origin,
                payload,
                // Replayed SIEM payloads are untrusted: they never mint facts.
                trusted_facts: Vec::new(),
            }),
            Err(error) => malformed.push(UnitError {
                origin,
                error: error.to_string(),
            }),
        }
    }
    (units, malformed)
}

fn line_number(origin: &str) -> Option<usize> {
    origin.strip_prefix("line ")?.parse().ok()
}

fn errors_json(errors: &[UnitError]) -> Value {
    Value::Array(
        errors
            .iter()
            .map(|e| json!({"line": line_number(&e.origin), "error": e.error}))
            .collect(),
    )
}

fn action_distribution(records: &[ScoredRecord]) -> Value {
    let mut arms: BTreeMap<&str, Value> = BTreeMap::new();
    let mut grouped: BTreeMap<&str, Vec<&ScoredRecord>> = BTreeMap::new();
    for record in records {
        grouped
            .entry(arm_name(record.arm))
            .or_default()
            .push(record);
    }
    for (arm, items) in grouped {
        let mut actions: BTreeMap<String, usize> = BTreeMap::new();
        let mut requested: BTreeMap<String, usize> = BTreeMap::new();
        let mut statuses: BTreeMap<String, usize> = BTreeMap::new();
        let mut error_kinds: BTreeMap<String, usize> = BTreeMap::new();
        for record in &items {
            *statuses
                .entry(scoring::status_name(record.status).to_string())
                .or_default() += 1;
            if let Some(kind) = &record.error_kind {
                *error_kinds.entry(kind.clone()).or_default() += 1;
            }
            if let Some(policy) = &record.policy {
                *actions.entry(policy.action.clone()).or_default() += 1;
                *requested
                    .entry(policy.requested_action.clone())
                    .or_default() += 1;
            }
        }
        arms.insert(
            arm,
            json!({
                "records": items.len(),
                "by_status": statuses,
                "error_kinds": error_kinds,
                "actions": actions,
                "requested_actions": requested,
            }),
        );
    }
    json!(arms)
}

/// Execute `replay`.
pub async fn run(args: ReplayArgs) -> Result<i32> {
    args.scoring.validate()?;
    if args.labels.is_none() && args.gates.enabled() {
        eprintln!("gate unmeasurable: no labels");
        return Ok(2);
    }
    let Some(input_path) = args.input.clone().or(args.input_positional.clone()) else {
        bail!("replay requires --input FILE");
    };
    let text = std::fs::read_to_string(&input_path)
        .with_context(|| format!("read {}", input_path.display()))?;
    let (units, malformed) = parse_lines(&text);
    let line_count = units.len() + malformed.len();
    let pipeline = session::pipeline_under_test(args.scoring.config.as_deref())?;
    let prepared = scoring::prepare_units(
        pipeline.tenant.as_deref().unwrap_or("replay"),
        &args.source,
        units,
        &pipeline.pipeline,
    )
    .await?;
    if prepared.units.is_empty() {
        bail!(
            "no alerts parsed from {} ({} malformed lines, {} normalization errors)",
            input_path.display(),
            malformed.len(),
            prepared.errors.len()
        );
    }
    let alert_count: usize = prepared.units.iter().map(|u| u.alerts.len()).sum();
    let selected = scoring::select_units(
        prepared.units,
        args.scoring.sample,
        args.scoring.seed,
        args.scoring.limit,
    );
    let labels = args
        .labels
        .as_deref()
        .map(args::load_labels_file)
        .transpose()?;
    if labels
        .as_ref()
        .is_some_and(|labels| labels.labels.is_empty())
        && args.gates.enabled()
    {
        eprintln!("gate unmeasurable: no labels");
        return Ok(2);
    }
    let (fact_rules_path, rules) = args::resolve_fact_rules(args.analysis.fact_rules.as_deref())?;
    let config = args::analysis_config(&args.analysis, args.split, rules)?;
    let input = json!({
        "file": input_path.display().to_string(),
        "source": args.source,
        "lines": line_count,
        "alerts": alert_count,
        "selected_alerts": selected.iter().map(|u| u.alerts.len()).sum::<usize>(),
        "malformed_line_count": malformed.len(),
        "malformed_lines": errors_json(&malformed),
        "normalization_error_count": prepared.errors.len(),
        "normalization_errors": errors_json(&prepared.errors),
        "duplicate_alert_ids": prepared.duplicate_alert_ids,
        "labels": labels.as_ref().map(|l| l.labels.len()),
        "labels_rejected": labels.as_ref().map(|l| l.rejected),
        "duplicate_label_ids": labels.as_ref().map(|l| l.duplicate_label_ids),
        "contradictory_labels": labels.as_ref().map(|l| l.contradictory_labels),
    });
    let root = input_path
        .parent()
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    let corpus = manifest::corpus_info(
        &root,
        std::slice::from_ref(&input_path),
        args.labels.as_deref(),
    )?;
    let evidence_class = args.evidence_class.as_str().to_string();

    let session = session::run(session::SessionInput {
        pipeline,
        command: "replay",
        arguments: serde_json::to_value(&args)?,
        scoring: &args.scoring,
        source: args.source.clone(),
        units: selected,
        corpus,
        fact_rules: fact_rules_path.clone(),
        evidence_class: evidence_class.clone(),
        input: input.clone(),
    })
    .await?;

    let Some(labels) = labels else {
        let failures = coverage_failures(
            &session.records,
            None,
            session.manifest.budget_exhausted
                || session
                    .records
                    .iter()
                    .any(|r| r.status == triage_eval::record::ScoreStatus::Skipped),
        );
        let passed = failures.is_empty();
        let mut value = json!({
            "schema": REPLAY_SCHEMA,
            "input": input,
            "run": run_summary(&session.manifest),
            "arms": action_distribution(&session.records),
            "out": args.scoring.out.as_ref().map(|p| p.display().to_string()),
        });
        if !passed {
            value["quality_gates"] = json!({"passed": false, "failures": failures});
        }
        return emit(&value, passed);
    };

    let mut extra = Map::new();
    extra.insert("input".into(), input);
    extra.insert("run".into(), run_summary(&session.manifest));
    extra.insert("arms".into(), action_distribution(&session.records));
    let (value, passed) = finish(Finish {
        records: &session.records,
        labels: &labels.labels,
        config,
        gates: args.gates.gates(),
        min_coverage: args.gates.min_coverage,
        analysis_overrides: Vec::new(),
        fact_rules_path,
        out: args.scoring.out.as_deref(),
        report: args.analysis.report.as_deref(),
        ctx: ReportContext {
            title: args
                .analysis
                .title
                .clone()
                .unwrap_or_else(|| "1triage historical replay".into()),
            evidence_class,
            manifest: Some(session.manifest.to_value()),
            show_baselines: args.compare_baselines,
            mock_provider: session.mock,
        },
        extra,
    })?;
    emit(&value, passed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_lines_are_counted_with_line_numbers() {
        let (units, malformed) = parse_lines("{\"a\":1}\n\nnot json\n{\"b\":2}\n");
        assert_eq!(units.len(), 2);
        assert_eq!(malformed.len(), 1);
        assert_eq!(line_number(&malformed[0].origin), Some(3));
        assert_eq!(units[1].origin, "line 4");
    }
}
