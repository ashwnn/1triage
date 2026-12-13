//! `1triage analyze`: offline analysis of a scored JSONL file (zero provider
//! calls).

use crate::args::{self, AnalysisArgs, EvidenceClass, GateArgs, SplitArg};
use crate::outputs::{emit, finish, Finish};
use crate::scoring;
use anyhow::{bail, Context, Result};
use clap::Args;
use serde::Serialize;
use serde_json::{json, Map, Value};
use std::collections::BTreeSet;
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
    /// Permit fact rules whose hash differs from the manifest.
    #[arg(long)]
    pub allow_fact_rules_change: bool,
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
pub fn run(args: AnalyzeArgs, explicit: &BTreeSet<String>) -> Result<i32> {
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
    let mut records = scoring::effective_records(loaded.records);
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
    let latest = manifest
        .as_ref()
        .and_then(|m| m["invocations"].as_array())
        .and_then(|items| items.last());
    if let Some(ids) = latest.and_then(|i| i.get("selected_alert_ids")) {
        let selected: BTreeSet<String> = serde_json::from_value(ids.clone())
            .context("invalid selected alert IDs in manifest")?;
        let arms: Vec<triage_eval::record::ScoringArm> = serde_json::from_value(
            latest
                .and_then(|i| i.pointer("/provenance/arms"))
                .cloned()
                .context("missing invocation arms in manifest")?,
        )
        .context("invalid invocation arms in manifest")?;
        records.retain(|r| selected.contains(&r.features.alert_id) && arms.contains(&r.arm));
    }
    let mock_provider = latest
        .and_then(|i| i.pointer("/provenance/provider"))
        .or_else(|| manifest.as_ref().and_then(|m| m.get("provider")))
        .and_then(Value::as_str)
        .is_some_and(|p| p == "mock")
        || records
            .iter()
            .filter_map(|r| r.model.as_deref())
            .any(|m| m.starts_with("mock/"));
    if mock_provider {
        eprintln!("{}", args::MOCK_BANNER);
    }
    let evidence_class = args
        .evidence_class
        .map(|c| c.as_str().to_string())
        .or_else(|| {
            latest
                .and_then(|i| i.pointer("/provenance/evidence_class"))
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .or_else(|| {
            latest
                .and_then(|i| i.pointer("/arguments/evidence_class"))
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .or_else(|| {
            manifest
                .as_ref()
                .and_then(|m| m.get("evidence_class"))
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .unwrap_or_else(|| "benchmark".into());
    let saved_args = latest
        .and_then(|v| v.get("arguments"))
        .or_else(|| manifest.as_ref().and_then(|m| m.get("arguments")));
    let saved_provenance = latest.and_then(|v| v.get("provenance"));
    let mut analysis_value = serde_json::to_value(&args.analysis)?;
    let keys = [
        "calibration_fraction",
        "split_seed",
        "split_repeats",
        "bootstrap",
        "bootstrap_seed",
        "target_recall",
        "dedupe_window",
        "dedupe",
        "uncertainty_confidence",
        "fact_rules",
    ];
    if let Some(saved) = saved_args {
        for key in keys {
            if !explicit.contains(key) {
                if let Some(value) = saved.get(key) {
                    analysis_value[key] = value.clone();
                }
            }
        }
    }
    let effective_args: AnalysisArgs =
        serde_json::from_value(analysis_value).context("invalid analysis arguments in manifest")?;
    let split = if explicit.contains("split") {
        args.split
    } else {
        match saved_args
            .and_then(|a| a.get("split"))
            .and_then(Value::as_str)
        {
            Some("predefined") => SplitArg::Predefined,
            Some("temporal") => SplitArg::Temporal,
            Some("stratified") | None => args.split,
            Some(value) => bail!("invalid split `{value}` in manifest"),
        }
    };
    let saved_field = |name: &str| {
        saved_provenance
            .and_then(|p| p.get(name))
            .or_else(|| manifest.as_ref().and_then(|m| m.get(name)))
    };
    let saved_hash = saved_field("fact_rules_sha256");
    let saved_path = saved_field("fact_rules_path")
        .and_then(Value::as_str)
        .map(PathBuf::from);
    let (fact_rules_path, rules) = if explicit.contains("fact_rules") || manifest.is_none() {
        args::resolve_fact_rules(effective_args.fact_rules.as_deref())?
    } else if let Some(path) = saved_path {
        args::resolve_fact_rules(Some(&path))?
    } else if saved_hash.and_then(Value::as_str).is_some() {
        args::resolve_fact_rules(effective_args.fact_rules.as_deref())?
    } else {
        (None, Vec::new())
    };
    let actual_hash = fact_rules_path
        .as_deref()
        .map(crate::manifest::file_sha256)
        .transpose()?;
    if let Some(expected) = saved_hash {
        if expected.as_str() != actual_hash.as_deref() && !args.allow_fact_rules_change {
            bail!(
                "fact-rules hash differs from manifest (use --allow-fact-rules-change to override)"
            );
        }
    }
    let config = args::analysis_config(&effective_args, split, rules)?;
    let overrides = if manifest.is_some() {
        explicit
            .iter()
            .filter(|name| {
                keys.contains(&name.as_str())
                    || matches!(
                        name.as_str(),
                        "split" | "evidence_class" | "allow_fact_rules_change"
                    )
            })
            .cloned()
            .collect()
    } else {
        Vec::new()
    };
    let mut extra = Map::new();
    extra.insert(
        "input".into(),
        json!({
            "scored": args.scored.display().to_string(),
            "records": records.len(),
            "truncated_lines_ignored": loaded.truncated_lines,
            "labels": labels.labels.len(),
            "labels_rejected": labels.rejected,
            "duplicate_label_ids": labels.duplicate_label_ids,
            "contradictory_labels": labels.contradictory_labels,
        }),
    );
    let (value, passed) = finish(Finish {
        records: &records,
        labels: &labels.labels,
        config,
        gates: args.gates.gates(),
        min_coverage: args.gates.min_coverage,
        analysis_overrides: overrides,
        fact_rules_path,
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
