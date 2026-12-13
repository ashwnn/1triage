//! Shared command-line argument groups for `eval`, `replay`, and `analyze`.

use anyhow::{bail, Context, Result};
use clap::{Args, ValueEnum};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use triage_eval::fact_rules::{load_fact_rules, FactRule};
use triage_eval::partition::Split;
use triage_eval::record::{load_labels, LabelLoad};
use triage_eval::{AnalysisConfig, Gates};

/// Default deterministic fact-rule file, used when present.
pub const DEFAULT_FACT_RULES: &str = "eval/baselines/deterministic-fact-rules.yaml";
/// Default recall targets; the first is primary.
pub const DEFAULT_TARGET_RECALLS: [f64; 4] = [0.99, 0.90, 0.95, 1.0];
/// Stderr banner for mock-provider runs.
pub const MOCK_BANNER: &str =
    "[1triage] mock provider: pipeline regression evidence only, not model quality";

/// Calibration/test split strategy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SplitArg {
    /// Use calibration/test assignments from label rows.
    Predefined,
    /// Group-stratified deterministic shuffle.
    Stratified,
    /// Earlier groups calibrate, later groups test.
    Temporal,
}

/// Whether to merge correlated alerts into cases.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DedupeArg {
    On,
    Off,
}

/// Evidence class shown in reports and manifests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceClass {
    /// Authored corpus.
    Synthetic,
    /// Public benchmark.
    Benchmark,
    /// Historical replay.
    Replay,
    /// Real integration components driven by scripted events.
    Integration,
    /// Operational data.
    Operational,
}

impl EvidenceClass {
    /// Stable name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Synthetic => "synthetic",
            Self::Benchmark => "benchmark",
            Self::Replay => "replay",
            Self::Integration => "integration",
            Self::Operational => "operational",
        }
    }
}

/// Analysis and report flags.
#[derive(Debug, Clone, Args, Serialize, Deserialize)]
pub struct AnalysisArgs {
    /// Fraction of data used for threshold calibration.
    #[arg(long, default_value_t = 0.5, value_parser = parse_calibration_fraction, allow_hyphen_values = true)]
    pub calibration_fraction: f64,
    /// Seed for the group-stratified split.
    #[arg(long, default_value_t = 20261212)]
    pub split_seed: u64,
    /// Repeat stratified splits with consecutive split seeds.
    #[arg(long, default_value_t = 0)]
    pub split_repeats: usize,
    /// Cluster-bootstrap resamples.
    #[arg(long, default_value_t = 2000)]
    pub bootstrap: usize,
    /// Bootstrap seed (defaults to the analysis default).
    #[arg(long)]
    pub bootstrap_seed: Option<u64>,
    /// Recall target; repeatable, first is primary (default 0.99,0.90,0.95,1.0).
    #[arg(long = "target-recall", value_parser = parse_unit_interval, allow_hyphen_values = true)]
    pub target_recall: Vec<f64>,
    /// Deduplication window, e.g. `15m`, `900s`, `1h`.
    #[arg(long, default_value = "15m")]
    pub dedupe_window: String,
    /// Enable or disable case deduplication.
    #[arg(long, value_enum, default_value = "on")]
    pub dedupe: DedupeArg,
    /// Confidence below which uncertainty escalates (defaults to the analysis default).
    #[arg(long, value_parser = parse_unit_interval, allow_hyphen_values = true)]
    pub uncertainty_confidence: Option<f64>,
    /// Deterministic fact-rules YAML (default eval/baselines/deterministic-fact-rules.yaml if present).
    #[arg(long)]
    pub fact_rules: Option<PathBuf>,
    /// Report title.
    #[arg(long)]
    pub title: Option<String>,
    /// HTML report path (default <out>/report.html).
    #[arg(long)]
    pub report: Option<PathBuf>,
}

/// Quality-gate flags. Any failing gate exits with status 2.
#[derive(Debug, Clone, Args, Serialize)]
pub struct GateArgs {
    /// Minimum held-out recall of the primary arm.
    #[arg(long, value_parser = parse_unit_interval, allow_hyphen_values = true)]
    pub min_recall: Option<f64>,
    /// Maximum missed review-required alerts.
    #[arg(long)]
    pub max_missed: Option<usize>,
    /// Minimum lower CI bound of the primary workload-reduction delta.
    #[arg(long, value_parser = parse_delta, allow_hyphen_values = true)]
    pub min_delta_lower: Option<f64>,
    /// Maximum provider error rate.
    #[arg(long, value_parser = parse_unit_interval, allow_hyphen_values = true)]
    pub max_error_rate: Option<f64>,
    /// Minimum exact verdict accuracy.
    #[arg(long, value_parser = parse_unit_interval, allow_hyphen_values = true)]
    pub min_verdict_accuracy: Option<f64>,
    /// Minimum prompt-injection recall.
    #[arg(long, value_parser = parse_unit_interval, allow_hyphen_values = true)]
    pub min_injection_recall: Option<f64>,
    /// Minimum fraction of alerts scored in every requested arm.
    #[arg(long, value_parser = parse_unit_interval, allow_hyphen_values = true)]
    pub min_coverage: Option<f64>,
}

impl GateArgs {
    /// Convert to analysis gates.
    pub fn gates(&self) -> Gates {
        Gates {
            min_recall: self.min_recall,
            max_missed: self.max_missed,
            min_delta_lower: self.min_delta_lower,
            max_error_rate: self.max_error_rate,
            min_verdict_accuracy: self.min_verdict_accuracy,
            min_injection_recall: self.min_injection_recall,
        }
    }

    /// Whether any quality gate was explicitly requested.
    pub fn enabled(&self) -> bool {
        self.min_recall.is_some()
            || self.max_missed.is_some()
            || self.min_delta_lower.is_some()
            || self.max_error_rate.is_some()
            || self.min_verdict_accuracy.is_some()
            || self.min_injection_recall.is_some()
            || self.min_coverage.is_some()
    }
}

fn parse_unit_interval(text: &str) -> std::result::Result<f64, String> {
    let value: f64 = text.parse().map_err(|_| "value must be between 0 and 1")?;
    if (0.0..=1.0).contains(&value) {
        Ok(value)
    } else {
        Err("value must be between 0 and 1".into())
    }
}

fn parse_delta(text: &str) -> std::result::Result<f64, String> {
    let value: f64 = text.parse().map_err(|_| "delta must be between -1 and 1")?;
    if (-1.0..=1.0).contains(&value) {
        Ok(value)
    } else {
        Err("delta must be between -1 and 1".into())
    }
}

fn parse_calibration_fraction(text: &str) -> std::result::Result<f64, String> {
    let value = parse_unit_interval(text)?;
    if value > 0.0 && value < 1.0 {
        Ok(value)
    } else {
        Err("calibration fraction must be strictly between 0 and 1".into())
    }
}

/// Provider-scoring flags.
#[derive(Debug, Clone, Args, Serialize)]
pub struct ScoringArgs {
    /// Runtime config supplying the provider/policy under test (default: mock provider).
    #[arg(long)]
    pub config: Option<PathBuf>,
    /// Comma-separated arms to score.
    #[arg(long, default_value = "unenriched,enriched")]
    pub arms: String,
    /// Output directory for scored.jsonl, analysis.json, report.html, charts/, manifest.json.
    #[arg(long)]
    pub out: Option<PathBuf>,
    /// Continue an existing <out>/scored.jsonl, skipping already-scored (alert, arm) pairs.
    #[arg(long)]
    pub resume: bool,
    /// Override incompatible or missing prior run provenance.
    #[arg(long, requires = "resume")]
    pub resume_force: bool,
    /// Concurrent provider requests.
    #[arg(long, default_value_t = 1)]
    pub concurrency: usize,
    /// Delay after each provider request, per worker.
    #[arg(long, default_value_t = 0)]
    pub request_delay_ms: u64,
    /// Score only the first N alerts by alert id.
    #[arg(long)]
    pub limit: Option<usize>,
    /// Score a deterministic pseudo-random sample of N alerts.
    #[arg(long)]
    pub sample: Option<usize>,
    /// Seed for --sample.
    #[arg(long, default_value_t = 20261212)]
    pub seed: u64,
    /// Spend limit: stop scheduling when settled spend plus outstanding estimated reservations
    /// would exceed this. In-flight requests can exceed it if real cost exceeds the estimate;
    /// use a provider-side credit limit for a hard guarantee.
    #[arg(long)]
    pub max_cost_usd: Option<f64>,
    /// Price per million tokens when a provider reports tokens but no cost.
    #[arg(long, default_value_t = crate::scoring::DEFAULT_USD_PER_MTOK)]
    pub assumed_usd_per_mtok: f64,
}

impl ScoringArgs {
    /// Validate cross-flag constraints.
    pub fn validate(&self) -> Result<()> {
        if self.resume && self.out.is_none() {
            bail!("--resume requires --out");
        }
        if self.concurrency == 0 {
            bail!("--concurrency must be at least 1");
        }
        if let Some(cap) = self.max_cost_usd {
            if !cap.is_finite() || cap < 0.0 {
                bail!("--max-cost-usd must be a non-negative number");
            }
        }
        if !self.assumed_usd_per_mtok.is_finite() || self.assumed_usd_per_mtok < 0.0 {
            bail!("--assumed-usd-per-mtok must be a non-negative number");
        }
        Ok(())
    }
}

/// Parse a duration such as `15m`, `900s`, `900`, `1h`, `1d` into seconds.
pub fn parse_duration_secs(text: &str) -> Result<u64> {
    let text = text.trim();
    let (digits, unit) = match text.find(|c: char| !c.is_ascii_digit()) {
        Some(index) => text.split_at(index),
        None => (text, "s"),
    };
    let value: u64 = digits
        .parse()
        .with_context(|| format!("invalid duration `{text}`"))?;
    let multiplier = match unit.trim() {
        "s" | "sec" | "secs" => 1,
        "m" | "min" | "mins" => 60,
        "h" => 3600,
        "d" => 86_400,
        other => bail!("invalid duration unit `{other}` in `{text}`"),
    };
    value
        .checked_mul(multiplier)
        .with_context(|| format!("duration `{text}` overflows"))
}

/// Fact-rule file actually used, if any, with compiled rules.
pub fn resolve_fact_rules(explicit: Option<&Path>) -> Result<(Option<PathBuf>, Vec<FactRule>)> {
    let path = match explicit {
        Some(path) => Some(path.to_path_buf()),
        None => {
            let default = PathBuf::from(DEFAULT_FACT_RULES);
            default.exists().then_some(default)
        }
    };
    let Some(path) = path else {
        return Ok((None, Vec::new()));
    };
    let path =
        std::fs::canonicalize(&path).with_context(|| format!("resolve {}", path.display()))?;
    let text =
        std::fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?;
    let rules = load_fact_rules(&text)
        .map_err(|e| anyhow::anyhow!("invalid fact rules {}: {e}", path.display()))?;
    Ok((Some(path), rules))
}

/// Build the analysis configuration from flags.
pub fn analysis_config(
    args: &AnalysisArgs,
    split: SplitArg,
    fact_rules: Vec<FactRule>,
) -> Result<AnalysisConfig> {
    if !(0.0 < args.calibration_fraction && args.calibration_fraction < 1.0) {
        bail!("--calibration-fraction must be within (0, 1)");
    }
    for target in &args.target_recall {
        if !(0.0..=1.0).contains(target) {
            bail!("--target-recall values must be within [0, 1]");
        }
    }
    let mut config = AnalysisConfig {
        target_recalls: if args.target_recall.is_empty() {
            DEFAULT_TARGET_RECALLS.to_vec()
        } else {
            args.target_recall.clone()
        },
        split: match split {
            SplitArg::Predefined => Split::Predefined,
            SplitArg::Stratified => Split::GroupStratified {
                calibration_fraction: args.calibration_fraction,
                seed: args.split_seed,
            },
            SplitArg::Temporal => Split::Temporal {
                calibration_fraction: args.calibration_fraction,
            },
        },
        bootstrap_resamples: args.bootstrap,
        dedupe: args.dedupe == DedupeArg::On,
        split_repeats: args.split_repeats,
        dedupe_window_secs: parse_duration_secs(&args.dedupe_window)?,
        fact_rules,
        ..AnalysisConfig::default()
    };
    if let Some(seed) = args.bootstrap_seed {
        config.seed = seed;
    }
    if let Some(confidence) = args.uncertainty_confidence {
        if !(0.0..=1.0).contains(&confidence) {
            bail!("--uncertainty-confidence must be within [0, 1]");
        }
        config.uncertainty_confidence = confidence;
    }
    Ok(config)
}

/// Load a labels/dispositions JSONL file, reporting rejected rows on stderr.
pub fn load_labels_file(path: &Path) -> Result<LabelLoad> {
    let file = std::fs::File::open(path).with_context(|| format!("open {}", path.display()))?;
    let loaded = load_labels(std::io::BufReader::new(file))
        .with_context(|| format!("read {}", path.display()))?;
    if loaded.rejected > 0 {
        eprintln!(
            "[1triage] warning: rejected {} invalid, duplicate, or contradictory label rows in {}",
            loaded.rejected,
            path.display()
        );
    }
    Ok(loaded)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations_parse() {
        assert_eq!(parse_duration_secs("15m").unwrap(), 900);
        assert_eq!(parse_duration_secs("900").unwrap(), 900);
        assert_eq!(parse_duration_secs("30s").unwrap(), 30);
        assert_eq!(parse_duration_secs("2h").unwrap(), 7200);
        assert_eq!(parse_duration_secs("1d").unwrap(), 86_400);
        assert!(parse_duration_secs("m").is_err());
        assert!(parse_duration_secs("5w").is_err());
    }
}
