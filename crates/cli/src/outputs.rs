//! Output stage shared by `eval`, `analyze`, and `replay`: run the analysis,
//! write analysis.json / report / charts, and build the stdout result.

use anyhow::{Context, Result};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use triage_eval::record::{Label, ScoreStatus, ScoredRecord, ScoringArm};
use triage_eval::{
    analyze, evaluate_gates, render_html, summary, write_charts, AnalysisConfig, GateFailure,
    Gates, ReportContext,
};

/// Stdout schema for eval/analyze/replay-with-labels results.
pub const RESULT_SCHEMA: &str = "1triage.eval-result/v3";

/// Everything the output stage needs.
pub struct Finish<'a> {
    /// Effective scored records.
    pub records: &'a [ScoredRecord],
    /// Ground-truth labels.
    pub labels: &'a [Label],
    /// Analysis configuration.
    pub config: AnalysisConfig,
    /// Gates.
    pub gates: Gates,
    /// Minimum scoring coverage.
    pub min_coverage: Option<f64>,
    /// Explicit offline analysis overrides.
    pub analysis_overrides: Vec<String>,
    /// Resolved fact-rules path, if used.
    pub fact_rules_path: Option<PathBuf>,
    /// Output directory, if any.
    pub out: Option<&'a Path>,
    /// Explicit report path, if any.
    pub report: Option<&'a Path>,
    /// Report context.
    pub ctx: ReportContext,
    /// Extra top-level stdout fields (input accounting, run info).
    pub extra: Map<String, Value>,
}

/// Enforce scoring coverage over every arm present in the input records.
pub fn coverage_failures(
    records: &[ScoredRecord],
    threshold: Option<f64>,
    automatic: bool,
) -> Vec<GateFailure> {
    let threshold = if automatic { Some(1.0) } else { threshold };
    let Some(threshold) = threshold else {
        return Vec::new();
    };
    let mut arms = BTreeSet::new();
    let mut alerts: BTreeMap<&str, BTreeSet<ScoringArm>> = BTreeMap::new();
    for record in records {
        arms.insert(record.arm);
        let scored = alerts.entry(record.features.alert_id.as_str()).or_default();
        if record.status == ScoreStatus::Scored {
            scored.insert(record.arm);
        }
    }
    let unscored = alerts
        .values()
        .filter(|scored| !arms.is_subset(scored))
        .count();
    let actual =
        (!alerts.is_empty()).then(|| (alerts.len() - unscored) as f64 / alerts.len() as f64);
    if actual.is_none_or(|value| value < threshold) {
        vec![GateFailure {
            metric: format!("coverage: {unscored} alerts unscored"),
            threshold,
            actual,
        }]
    } else {
        Vec::new()
    }
}

/// Run analysis, write outputs, and return `(stdout JSON, gates passed)`.
pub fn finish(input: Finish<'_>) -> Result<(Value, bool)> {
    let mut analysis = analyze(input.records, input.labels, &input.config);
    analysis.config["evidence_class"] = json!(input.ctx.evidence_class);
    if let Some(input_counts) = input.extra.get("input") {
        for key in ["labels_rejected", "contradictory_labels"] {
            if let Some(count) = input_counts.get(key).and_then(Value::as_u64) {
                analysis.data_quality[key] = json!(count);
            }
        }
        if let Some(count) = input_counts
            .get("duplicate_label_ids")
            .and_then(Value::as_u64)
        {
            analysis.data_quality["duplicate_label_ids"] = json!(
                analysis.data_quality["duplicate_label_ids"]
                    .as_u64()
                    .unwrap_or(0)
                    + count
            );
        }
    }
    analysis.config["fact_rules_path"] = json!(input.fact_rules_path);
    analysis.config["fact_rules_sha256"] = json!(input
        .fact_rules_path
        .as_deref()
        .map(crate::manifest::file_sha256)
        .transpose()?);
    if !input.analysis_overrides.is_empty() {
        analysis.config["overrides"] = json!(input.analysis_overrides);
    }
    let mut failures = evaluate_gates(&analysis, &input.gates);
    let budget_exhausted = input
        .ctx
        .manifest
        .as_ref()
        .and_then(|m| m.get("budget_exhausted"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let skipped = input
        .records
        .iter()
        .any(|r| r.status == ScoreStatus::Skipped);
    failures.extend(coverage_failures(
        input.records,
        input.min_coverage,
        budget_exhausted || skipped,
    ));
    let report_path = input
        .report
        .map(Path::to_path_buf)
        .or_else(|| input.out.map(|out| out.join("report.html")));
    if let Some(out) = input.out {
        std::fs::create_dir_all(out).with_context(|| format!("create {}", out.display()))?;
        let mut text = serde_json::to_string_pretty(&analysis)?;
        text.push('\n');
        let path = out.join("analysis.json");
        std::fs::write(&path, text).with_context(|| format!("write {}", path.display()))?;
        write_charts(&analysis, &out.join("charts")).context("write charts")?;
    }
    if let Some(path) = &report_path {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(path, render_html(&analysis, &input.ctx))
            .with_context(|| format!("write {}", path.display()))?;
    }
    let passed = failures.is_empty();
    let mut result = Map::new();
    result.insert("schema".into(), json!(RESULT_SCHEMA));
    result.insert("summary".into(), summary(&analysis));
    result.insert(
        "quality_gates".into(),
        json!({"passed": passed, "failures": failures}),
    );
    result.insert(
        "out".into(),
        json!(input.out.map(|p| p.display().to_string())),
    );
    result.insert(
        "report".into(),
        json!(report_path.map(|p| p.display().to_string())),
    );
    for (key, value) in input.extra {
        result.entry(key).or_insert(value);
    }
    Ok((Value::Object(result), passed))
}

/// Print a JSON value to stdout and map gate status to an exit code.
pub fn emit(value: &Value, passed: bool) -> Result<i32> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(if passed { 0 } else { 2 })
}
