//! Output stage shared by `eval`, `analyze`, and `replay`: run the analysis,
//! write analysis.json / report / charts, and build the stdout result.

use anyhow::{Context, Result};
use serde_json::{json, Map, Value};
use std::path::Path;
use triage_eval::record::{Label, ScoredRecord};
use triage_eval::{
    analyze, evaluate_gates, render_html, summary, write_charts, AnalysisConfig, Gates,
    ReportContext,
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
    /// Output directory, if any.
    pub out: Option<&'a Path>,
    /// Explicit report path, if any.
    pub report: Option<&'a Path>,
    /// Report context.
    pub ctx: ReportContext,
    /// Extra top-level stdout fields (input accounting, run info).
    pub extra: Map<String, Value>,
}

/// Run analysis, write outputs, and return `(stdout JSON, gates passed)`.
pub fn finish(input: Finish<'_>) -> Result<(Value, bool)> {
    let analysis = analyze(input.records, input.labels, &input.config);
    let failures = evaluate_gates(&analysis, &input.gates);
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
