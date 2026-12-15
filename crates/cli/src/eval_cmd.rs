//! `1triage eval`: score labelled fixtures in both arms, then analyze.

use crate::args::{self, AnalysisArgs, EvidenceClass, GateArgs, ScoringArgs, SplitArg};
use crate::outputs::{emit, finish, Finish};
use crate::scoring::{self, ScoringUnit};
use crate::{manifest, session};
use anyhow::{Context, Result};
use clap::Args;
use serde::Serialize;
use serde_json::{json, Map, Value};
use std::path::{Path, PathBuf};
use triage_eval::ReportContext;

/// Fixture schema marker.
const FIXTURE_SCHEMA: &str = "1triage.eval-alert/v1";

/// `eval` flags.
#[derive(Debug, Clone, Args, Serialize)]
pub struct EvalArgs {
    /// Directory containing eval JSON fixtures.
    #[arg(long, default_value = "eval/alerts")]
    pub directory: PathBuf,
    /// Labels JSONL (default: labels.jsonl in the directory or its parent).
    #[arg(long)]
    pub labels: Option<PathBuf>,
    /// Calibration/test split.
    #[arg(long, value_enum, default_value = "stratified")]
    pub split: SplitArg,
    /// Evidence class (default synthetic for eval/alerts, else benchmark).
    #[arg(long, value_enum)]
    pub evidence_class: Option<EvidenceClass>,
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

fn default_evidence_class(directory: &Path) -> EvidenceClass {
    let components: Vec<String> = directory
        .components()
        .map(|c| c.as_os_str().to_string_lossy().to_string())
        .collect();
    let synthetic = components
        .windows(2)
        .any(|w| w[0] == "eval" && w[1] == "alerts");
    if synthetic {
        EvidenceClass::Synthetic
    } else {
        EvidenceClass::Benchmark
    }
}

fn find_labels(directory: &Path) -> Option<PathBuf> {
    [
        directory.join("labels.jsonl"),
        directory.parent().unwrap_or(directory).join("labels.jsonl"),
    ]
    .into_iter()
    .find(|p| p.is_file())
}

/// Execute `eval`.
pub async fn run(args: EvalArgs) -> Result<i32> {
    args.scoring.validate()?;
    let mut paths = std::fs::read_dir(&args.directory)
        .with_context(|| format!("read {}", args.directory.display()))?
        .filter_map(|entry| entry.ok().map(|e| e.path()))
        .filter(|p| p.is_file() && p.extension().is_some_and(|e| e == "json"))
        .collect::<Vec<_>>();
    paths.sort();

    let mut units = Vec::new();
    let mut skipped_non_fixture = Vec::new();
    for path in &paths {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        let text =
            std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
        let payload: Value =
            serde_json::from_str(&text).with_context(|| format!("parse {}", path.display()))?;
        // Directories may contain non-fixture JSON (for example a converter's
        // CONVERSION_REPORT.json). Scoring it would waste provider calls and
        // pollute results, so count the skip instead.
        if payload.get("schema").and_then(Value::as_str) != Some(FIXTURE_SCHEMA) {
            skipped_non_fixture.push(name);
            continue;
        }
        let trusted_facts = triage_server::service::eval_fixture_facts(&payload);
        units.push(ScoringUnit {
            origin: name,
            payload,
            trusted_facts,
        });
    }
    let fixture_count = units.len();

    let labels_path = args.labels.clone().or_else(|| find_labels(&args.directory));
    let labels = match &labels_path {
        Some(path) => args::load_labels_file(path)?,
        None => {
            eprintln!(
                "[1triage] warning: no labels.jsonl found for {}; analysis has no ground truth",
                args.directory.display()
            );
            Default::default()
        }
    };

    let pipeline = session::pipeline_under_test(args.scoring.config.as_deref())?;
    let prepared = scoring::prepare_units(
        pipeline.tenant.as_deref().unwrap_or("eval"),
        "generic",
        units,
        &pipeline.pipeline,
    )
    .await?;
    let selected = scoring::select_units(
        prepared.units,
        args.scoring.sample,
        args.scoring.seed,
        args.scoring.limit,
    );
    let (fact_rules_path, rules) = args::resolve_fact_rules(args.analysis.fact_rules.as_deref())?;
    let config = args::analysis_config(&args.analysis, args.split, rules)?;
    let evidence_class = args
        .evidence_class
        .unwrap_or_else(|| default_evidence_class(&args.directory))
        .as_str()
        .to_string();
    let input = json!({
        "directory": args.directory.display().to_string(),
        "json_files": paths.len(),
        "fixtures": fixture_count,
        "skipped_non_fixture": skipped_non_fixture.len(),
        "skipped_non_fixture_files": skipped_non_fixture,
        "normalization_errors": prepared.errors,
        "duplicate_alert_ids": prepared.duplicate_alert_ids,
        "selected_alerts": selected.iter().map(|u| u.alerts.len()).sum::<usize>(),
        "labels": labels.labels.len(),
        "labels_rejected": labels.rejected,
        "duplicate_label_ids": labels.duplicate_label_ids,
        "contradictory_labels": labels.contradictory_labels,
    });
    let corpus = manifest::corpus_info(&args.directory, &paths, labels_path.as_deref())?;

    let session = session::run(session::SessionInput {
        pipeline,
        command: "eval",
        arguments: serde_json::to_value(&args)?,
        scoring: &args.scoring,
        source: "generic".into(),
        units: selected,
        corpus,
        fact_rules: fact_rules_path.clone(),
        evidence_class: evidence_class.clone(),
        input: input.clone(),
    })
    .await?;

    let mut extra = Map::new();
    extra.insert("input".into(), input);
    extra.insert("run".into(), run_summary(&session.manifest));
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
                .unwrap_or_else(|| "1triage comparative evaluation".into()),
            evidence_class,
            manifest: Some(session.manifest.to_value()),
            show_baselines: true,
            mock_provider: session.mock,
        },
        extra,
    })?;
    emit(&value, passed)
}

/// Compact run summary for stdout.
pub fn run_summary(manifest: &manifest::RunManifest) -> Value {
    json!({
        "provider": manifest.invocations.last().and_then(|i| i.provenance.get("provider")).cloned()
            .unwrap_or_else(|| json!(manifest.provider)),
        "arms": manifest.invocations.last().and_then(|i| i.provenance.get("arms")).cloned()
            .unwrap_or_else(|| json!(manifest.arms)),
        "records": manifest.records,
        "run_records": manifest.run_records,
        "run_cost_usd": manifest.run_cost_usd,
        "prior_cost_usd": manifest.prior_cost_usd,
        "budget_exhausted": manifest.budget_exhausted,
        "models_observed": manifest.models_observed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evidence_class_defaults_by_directory() {
        assert_eq!(
            default_evidence_class(Path::new("eval/alerts")),
            EvidenceClass::Synthetic
        );
        assert_eq!(
            default_evidence_class(Path::new("./eval/alerts/")),
            EvidenceClass::Synthetic
        );
        assert_eq!(
            default_evidence_class(Path::new("eval/external/oracle")),
            EvidenceClass::Benchmark
        );
    }
}
