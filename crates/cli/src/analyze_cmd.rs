//! `1triage analyze`: offline analysis of a scored JSONL file (zero provider
//! calls).

use crate::args::{self, AnalysisArgs, EvidenceClass, GateArgs, SplitArg};
use crate::outputs::{emit, finish, Finish};
use crate::scoring;
use anyhow::{Context, Result};
use clap::Args;
use serde::Serialize;
use serde_json::{json, Map, Value};
use std::io::BufReader;
use std::path::PathBuf;
use triage_eval::record::load_scored;
use triage_eval::ReportContext;

/// `analyze` flags.
#[derive(Debug, Clone, Args, Serialize)]
pub struct AnalyzeArgs {
    /// Scored JSONL produced by `eval` or `replay`.
    #[arg(long)]
    pub scored: PathBuf,
    /// Labels or dispositions JSONL.
    #[arg(long)]
    pub labels: PathBuf,
    /// Output directory for analysis.json, report.html, and charts/.
    #[arg(long)]
    pub out: Option<PathBuf>,
    /// Run manifest to embed in the report.
    #[arg(long)]
    pub manifest: Option<PathBuf>,
    /// Calibration/test split.
    #[arg(long, value_enum, default_value = "stratified")]
    pub split: SplitArg,
    /// Evidence class (default: from --manifest, else benchmark).
    #[arg(long, value_enum)]
    pub evidence_class: Option<EvidenceClass>,
    /// Hide baseline arms in the HTML report (analysis.json always has them).
    #[arg(long)]
    pub hide_baselines: bool,
    /// Analysis flags.
    #[command(flatten)]
    #[serde(flatten)]
    pub analysis: AnalysisArgs,
    /// Quality gates.
    #[command(flatten)]
    #[serde(flatten)]
    pub gates: GateArgs,
}

/// Execute `analyze`.
pub fn run(args: AnalyzeArgs) -> Result<i32> {
    let loaded = load_scored(BufReader::new(
        std::fs::File::open(&args.scored)
            .with_context(|| format!("open {}", args.scored.display()))?,
    ))
    .with_context(|| format!("load {}", args.scored.display()))?;
    if loaded.truncated_lines > 0 {
        eprintln!(
            "[1triage] warning: ignoring incomplete final line of {}",
            args.scored.display()
        );
    }
    let records = scoring::effective_records(loaded.records);
    let labels = args::load_labels_file(&args.labels)?;
    let manifest = args
        .manifest
        .as_ref()
        .map(|path| -> Result<Value> {
            let text = std::fs::read_to_string(path)
                .with_context(|| format!("read {}", path.display()))?;
            serde_json::from_str(&text).with_context(|| format!("parse {}", path.display()))
        })
        .transpose()?;
    let mock_provider = manifest
        .as_ref()
        .and_then(|m| m.get("provider"))
        .and_then(Value::as_str)
        .map(|p| p == "mock")
        .unwrap_or_else(|| {
            records
                .iter()
                .filter_map(|r| r.model.as_deref())
                .any(|m| m.starts_with("mock/"))
        });
    if mock_provider {
        eprintln!("{}", args::MOCK_BANNER);
    }
    let evidence_class = args
        .evidence_class
        .map(|c| c.as_str().to_string())
        .or_else(|| {
            manifest
                .as_ref()
                .and_then(|m| m.get("evidence_class"))
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .unwrap_or_else(|| "benchmark".into());
    let (_, rules) = args::resolve_fact_rules(args.analysis.fact_rules.as_deref())?;
    let config = args::analysis_config(&args.analysis, args.split, rules)?;
    let mut extra = Map::new();
    extra.insert(
        "input".into(),
        json!({
            "scored": args.scored.display().to_string(),
            "records": records.len(),
            "truncated_lines_ignored": loaded.truncated_lines,
            "labels": labels.labels.len(),
            "labels_rejected": labels.rejected,
        }),
    );
    let (value, passed) = finish(Finish {
        records: &records,
        labels: &labels.labels,
        config,
        gates: args.gates.gates(),
        out: args.out.as_deref(),
        report: args.analysis.report.as_deref(),
        ctx: ReportContext {
            title: args
                .analysis
                .title
                .clone()
                .unwrap_or_else(|| "1triage comparative evaluation".into()),
            evidence_class,
            manifest,
            show_baselines: !args.hide_baselines,
            mock_provider,
        },
        extra,
    })?;
    emit(&value, passed)
}
