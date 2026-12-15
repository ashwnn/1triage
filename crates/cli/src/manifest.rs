//! Run manifest (`1triage.run-manifest/v1`) for auditable evaluation runs.
//!
//! The manifest records hashes of every input that influenced a run, never
//! the contents of configuration files (which can hold provider secrets).

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use triage_core::sha256_hex;
use triage_eval::record::{ScoredRecord, ScoringArm};

/// Manifest schema marker.
pub const MANIFEST_SCHEMA: &str = "1triage.run-manifest/v1";
/// Packaged question pack compiled into the binary.
pub const PACK_YAML: &str = include_str!("../../../packs/soc-triage/v1/pack.yaml");
/// Packaged policy compiled into the binary.
pub const POLICY_YAML: &str = include_str!("../../../packs/soc-triage/v1/policy.yaml");

/// Git provenance of the working directory.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitInfo {
    /// `git rev-parse HEAD`, if available.
    pub commit: Option<String>,
    /// Whether the working tree has uncommitted changes, if known.
    pub dirty: Option<bool>,
}

/// Input corpus digest.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CorpusInfo {
    /// SHA-256 over sorted `(relative path, file sha256)` pairs plus labels.
    pub sha256: String,
    /// Number of input files hashed.
    pub file_count: usize,
    /// SHA-256 of the labels file, if any.
    pub labels_sha256: Option<String>,
}

/// Status counts.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RecordCounts {
    /// Number of records.
    pub total: usize,
    /// Counts by status name.
    pub by_status: BTreeMap<String, usize>,
}

impl RecordCounts {
    /// Count records by status.
    pub fn of(records: &[ScoredRecord]) -> Self {
        Self {
            total: records.len(),
            by_status: crate::scoring::status_counts(records),
        }
    }
}

/// Budget configuration and outcome.
#[derive(Debug, Clone, Serialize, Default)]
pub struct BudgetInfo {
    /// Estimated spend limit for this run.
    pub max_cost_usd: Option<f64>,
    /// Price assumption for unreported cost.
    pub assumed_usd_per_mtok: f64,
}

/// One invocation contributing records to this manifest.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Invocation {
    /// Invocation identifier.
    pub run_id: String,
    /// Arguments of this invocation.
    pub arguments: Value,
    /// Invocation start.
    pub started_at: DateTime<Utc>,
    /// Invocation completion, if finished.
    pub finished_at: Option<DateTime<Utc>>,
    /// Records written by this invocation.
    pub records: RecordCounts,
    /// Amount charged during this invocation.
    pub run_cost_usd: f64,
    /// Whether scheduling encountered the spend limit.
    pub budget_exhausted: bool,
    /// Effective provenance for this invocation.
    pub provenance: Value,
    /// Alert IDs selected for this invocation, absent in older manifests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_alert_ids: Option<Vec<String>>,
}

/// `1triage.run-manifest/v1`.
#[derive(Debug, Clone, Serialize)]
pub struct RunManifest {
    /// Schema marker.
    pub schema: String,
    /// Identifier of this invocation.
    pub run_id: String,
    /// `running` or `completed`.
    pub status: String,
    /// CLI version.
    pub cli_version: String,
    /// Git provenance.
    pub git: GitInfo,
    /// Git commit embedded when the binary was compiled.
    pub binary_commit: String,
    /// Whether the working tree was dirty at compile time, if known.
    pub binary_dirty: Option<bool>,
    /// Git commit of the runtime working directory, if known.
    pub workdir_git_commit: Option<String>,
    /// Whether the runtime working directory is dirty, if known.
    pub workdir_git_dirty: Option<bool>,
    /// Subcommand.
    pub command: String,
    /// Source normalizer.
    pub source: String,
    /// Flag values (paths only; never file contents).
    pub arguments: Value,
    /// First invocation's provider classification, `mock` or `configured`.
    pub provider: String,
    /// SHA-256 of the runtime config file, if any.
    pub config_sha256: Option<String>,
    /// SHA-256 of the exact bytes loaded for each pinned enrichment input.
    #[serde(default)]
    pub enrichment_sha256: BTreeMap<String, String>,
    /// Corpus digest.
    pub corpus: CorpusInfo,
    /// SHA-256 of the packaged question pack.
    pub pack_sha256: String,
    /// SHA-256 of the effective policy YAML.
    pub policy_sha256: String,
    /// `packaged` or `inline`.
    pub policy_source: String,
    /// SHA-256 of the fact-rules file, if any.
    pub fact_rules_sha256: Option<String>,
    /// Absolute path of the fact-rules file, if used.
    pub fact_rules_path: Option<PathBuf>,
    /// Distinct provider model identities observed in records.
    pub models_observed: Vec<String>,
    /// Arms scored.
    pub arms: Vec<ScoringArm>,
    /// Run start.
    pub started_at: DateTime<Utc>,
    /// Run end.
    pub finished_at: Option<DateTime<Utc>>,
    /// Effective records (one per alert and arm, including resumed ones).
    pub records: RecordCounts,
    /// Records written by this invocation.
    pub run_records: RecordCounts,
    /// Records loaded from a previous run.
    pub prior_records: usize,
    /// Incomplete trailing lines discarded on resume.
    pub truncated_lines_discarded: usize,
    /// Cost charged in this run.
    pub run_cost_usd: f64,
    /// Cost of records loaded from a previous run.
    pub prior_cost_usd: f64,
    /// Budget settings.
    pub budget: BudgetInfo,
    /// Whether the budget stopped scheduling.
    pub budget_exhausted: bool,
    /// Evidence class.
    pub evidence_class: String,
    /// Input accounting (skips, malformed lines, normalization errors).
    pub input: Value,
    /// Whether resume compatibility checks were overridden.
    pub resume_forced: bool,
    /// Old and new provenance when an override was used.
    pub resume_provenance: Value,
    /// Chronological invocation history.
    pub invocations: Vec<Invocation>,
}

impl RunManifest {
    /// Write as pretty JSON.
    pub fn write(&self, path: &Path) -> Result<()> {
        use std::io::Write;
        let mut text = serde_json::to_string_pretty(self)?;
        text.push('\n');
        let temporary = path.with_extension(format!("{}.tmp", uuid::Uuid::new_v4()));
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)
            .with_context(|| format!("create {}", temporary.display()))?;
        file.write_all(text.as_bytes())
            .with_context(|| format!("write {}", temporary.display()))?;
        file.sync_all()
            .with_context(|| format!("sync {}", temporary.display()))?;
        drop(file);
        std::fs::rename(&temporary, path).with_context(|| format!("replace {}", path.display()))
    }

    /// JSON value form.
    pub fn to_value(&self) -> Value {
        serde_json::to_value(self).unwrap_or(Value::Null)
    }
}

/// SHA-256 of a file's bytes.
pub fn file_sha256(path: &Path) -> Result<String> {
    let bytes = std::fs::read(path).with_context(|| format!("read {}", path.display()))?;
    Ok(sha256_hex(bytes))
}

/// Corpus digest over input files (relative to `root`) plus an optional labels file.
pub fn corpus_info(root: &Path, files: &[PathBuf], labels: Option<&Path>) -> Result<CorpusInfo> {
    let mut entries = Vec::new();
    for file in files {
        let relative = file
            .strip_prefix(root)
            .unwrap_or(file)
            .to_string_lossy()
            .replace(std::path::MAIN_SEPARATOR, "/");
        entries.push((relative, file_sha256(file)?));
    }
    entries.sort();
    let labels_sha256 = labels.map(file_sha256).transpose()?;
    let mut material = String::new();
    for (path, digest) in &entries {
        material.push_str(&format!("{path}\t{digest}\n"));
    }
    if let Some(digest) = &labels_sha256 {
        material.push_str(&format!("labels\t{digest}\n"));
    }
    Ok(CorpusInfo {
        sha256: sha256_hex(material),
        file_count: entries.len(),
        labels_sha256,
    })
}

/// Git commit and dirty flag of the current directory, `None` on failure.
pub fn git_info() -> GitInfo {
    let run = |args: &[&str]| {
        std::process::Command::new("git")
            .args(args)
            .output()
            .ok()
            .filter(|out| out.status.success())
            .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_string())
    };
    let commit = run(&["rev-parse", "HEAD"]).filter(|c| !c.is_empty());
    let dirty = commit
        .as_ref()
        .and_then(|_| run(&["status", "--porcelain"]))
        .map(|s| !s.is_empty());
    GitInfo { commit, dirty }
}

/// Common manifest skeleton.
pub struct ManifestInit {
    /// Subcommand.
    pub command: &'static str,
    /// Source normalizer.
    pub source: String,
    /// Flag values.
    pub arguments: Value,
    /// Config path, if any.
    pub config: Option<PathBuf>,
    /// Pinned enrichment input hashes.
    pub enrichment_sha256: BTreeMap<String, String>,
    /// Inline policy YAML from the config, if any.
    pub inline_policy: Option<String>,
    /// Corpus digest.
    pub corpus: CorpusInfo,
    /// Fact-rules file, if any.
    pub fact_rules: Option<PathBuf>,
    /// Arms.
    pub arms: Vec<ScoringArm>,
    /// Budget.
    pub budget: BudgetInfo,
    /// Evidence class.
    pub evidence_class: String,
}

/// Build a `running` manifest.
pub fn start(init: ManifestInit) -> Result<RunManifest> {
    let (policy_sha256, policy_source) = match &init.inline_policy {
        Some(policy) => (sha256_hex(policy), "inline"),
        None => (sha256_hex(POLICY_YAML), "packaged"),
    };
    let git = git_info();
    let binary_dirty = match env!("TRIAGE_BINARY_GIT_DIRTY") {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    };
    Ok(RunManifest {
        schema: MANIFEST_SCHEMA.into(),
        run_id: String::new(),
        status: "running".into(),
        cli_version: env!("CARGO_PKG_VERSION").into(),
        binary_commit: env!("TRIAGE_BINARY_GIT_COMMIT").into(),
        binary_dirty,
        workdir_git_commit: git.commit.clone(),
        workdir_git_dirty: git.dirty,
        git,
        command: init.command.into(),
        source: init.source,
        arguments: init.arguments,
        provider: if init.config.is_some() {
            "configured"
        } else {
            "mock"
        }
        .into(),
        config_sha256: init.config.as_deref().map(file_sha256).transpose()?,
        enrichment_sha256: init.enrichment_sha256,
        corpus: init.corpus,
        pack_sha256: sha256_hex(PACK_YAML),
        policy_sha256,
        policy_source: policy_source.into(),
        fact_rules_sha256: init.fact_rules.as_deref().map(file_sha256).transpose()?,
        fact_rules_path: init.fact_rules,
        models_observed: Vec::new(),
        arms: init.arms,
        started_at: Utc::now(),
        finished_at: None,
        records: RecordCounts::default(),
        run_records: RecordCounts::default(),
        prior_records: 0,
        truncated_lines_discarded: 0,
        run_cost_usd: 0.0,
        prior_cost_usd: 0.0,
        budget: init.budget,
        budget_exhausted: false,
        evidence_class: init.evidence_class,
        input: Value::Null,
        resume_forced: false,
        resume_provenance: Value::Null,
        invocations: Vec::new(),
    })
}
