//! Scoring-session lifecycle shared by `eval` and `replay`: provider setup,
//! resume, budgeted scoring, and manifest bookkeeping.

use crate::args::{ScoringArgs, MOCK_BANNER};
use crate::manifest::{
    self, BudgetInfo, CorpusInfo, Invocation, ManifestInit, RecordCounts, RunManifest,
};
use crate::scoring::{self, PreparedUnit, ScoringSettings};
use anyhow::{bail, Context, Result};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use triage_eval::record::ScoredRecord;
use triage_providers::MockProvider;
use triage_server::service::StandardPipeline;

/// Pipeline under test.
pub struct PipelineUnderTest {
    /// Shared pipeline.
    pub pipeline: Arc<StandardPipeline>,
    /// Inline policy YAML from the config, if any (hashed, never stored).
    pub inline_policy: Option<String>,
    /// Default tenant specified by a runtime configuration, if used.
    pub tenant: Option<String>,
    /// Pinned enrichment file hashes.
    pub enrichment_sha256: BTreeMap<String, String>,
    /// Whether the built-in mock provider is used.
    pub mock: bool,
    /// Expected HTTP calls per decision.
    pub reservation_calls: usize,
    /// Whether zero assumed pricing is unsafe for this route.
    pub requires_assumed_price: bool,
}

/// Build the pipeline from `--config`, or the mock provider (with banner).
pub fn pipeline_under_test(config: Option<&Path>) -> Result<PipelineUnderTest> {
    match config {
        Some(path) => {
            let runtime = crate::config::load(path)?;
            let mock = runtime.provider.capabilities().provider == "mock";
            let questions = triage_core::QuestionPack::from_yaml(manifest::PACK_YAML)
                .map_err(|e| anyhow::anyhow!("invalid packaged question pack: {e}"))?
                .question_map()
                .len();
            let reservation_calls = runtime.provider.reservation_calls(questions);
            let requires_assumed_price = runtime.provider.requires_assumed_price();
            if mock {
                eprintln!("{MOCK_BANNER}");
            }
            let mut pipeline = crate::memory_pipeline_with_provider(
                runtime.public_base_url(),
                runtime.provider.clone(),
                !runtime.enforce,
                runtime.inline_policy_yaml.as_deref(),
            )?;
            if let Some(redaction) = runtime.redaction.clone() {
                pipeline = pipeline.with_redaction(redaction)?;
            }
            let (pipeline, enrichment_sha256) = runtime.enrichment.configure(pipeline, false)?;
            Ok(PipelineUnderTest {
                pipeline: Arc::new(pipeline),
                inline_policy: runtime.inline_policy_yaml.clone(),
                tenant: Some(runtime.default_tenant),
                enrichment_sha256,
                mock,
                reservation_calls,
                requires_assumed_price,
            })
        }
        None => {
            eprintln!("{MOCK_BANNER}");
            let pipeline = crate::memory_pipeline_with_provider(
                "http://localhost",
                Arc::new(MockProvider::default()) as Arc<dyn triage_providers::DecisionProvider>,
                true,
                None,
            )?;
            Ok(PipelineUnderTest {
                pipeline: Arc::new(pipeline),
                inline_policy: None,
                tenant: None,
                enrichment_sha256: BTreeMap::new(),
                mock: true,
                reservation_calls: 1,
                requires_assumed_price: false,
            })
        }
    }
}

/// Inputs to a scoring session.
pub struct SessionInput<'a> {
    /// Provider and policy used to prepare and score states.
    pub pipeline: PipelineUnderTest,
    /// Subcommand name.
    pub command: &'static str,
    /// Serialized flag values.
    pub arguments: Value,
    /// Scoring flags.
    pub scoring: &'a ScoringArgs,
    /// Source normalizer.
    pub source: String,
    /// Selected units.
    pub units: Vec<PreparedUnit>,
    /// Corpus digest.
    pub corpus: CorpusInfo,
    /// Fact-rules file used, if any.
    pub fact_rules: Option<PathBuf>,
    /// Evidence class.
    pub evidence_class: String,
    /// Input accounting for the manifest.
    pub input: Value,
}

/// Completed scoring session.
pub struct Session {
    /// Final manifest (already written when `--out` is set).
    pub manifest: RunManifest,
    /// Effective records, one per `(alert_id, arm)`, sorted.
    pub records: Vec<ScoredRecord>,
    /// Whether the mock provider was used.
    pub mock: bool,
}

fn inherit_provenance(manifest: &mut RunManifest, old: &Value) -> Result<Vec<Invocation>> {
    if !old.is_object() {
        return Ok(Vec::new());
    }
    let invocations = match old.get("invocations") {
        Some(value) => {
            serde_json::from_value(value.clone()).context("invalid invocation history")?
        }
        None => vec![Invocation {
            run_id: old["run_id"].as_str().unwrap_or("").to_owned(),
            arguments: old["arguments"].clone(),
            started_at: serde_json::from_value(old["started_at"].clone())
                .context("invalid prior start time")?,
            finished_at: serde_json::from_value(old["finished_at"].clone())
                .context("invalid prior finish time")?,
            records: serde_json::from_value(old["run_records"].clone())
                .context("invalid prior run counts")?,
            run_cost_usd: old["run_cost_usd"].as_f64().unwrap_or(0.0),
            budget_exhausted: old["budget_exhausted"].as_bool().unwrap_or(false),
            provenance: json!({
                "config_sha256": old["config_sha256"], "corpus_sha256": old["corpus"]["sha256"],
                "enrichment_sha256": old["enrichment_sha256"],
                "pack_sha256": old["pack_sha256"], "policy_sha256": old["policy_sha256"],
                "arms": old["arms"], "source": old["source"], "provider": old["provider"],
            }),
            selected_alert_ids: None,
        }],
    };
    macro_rules! preserve {
        ($($field:ident),* $(,)?) => {
            $(if let Some(value) = old.get(stringify!($field)) {
                manifest.$field = serde_json::from_value(value.clone())
                    .with_context(|| format!("invalid prior manifest {}", stringify!($field)))?;
            })*
        };
    }
    manifest.enrichment_sha256.clear();
    preserve!(
        cli_version,
        git,
        binary_commit,
        binary_dirty,
        workdir_git_commit,
        workdir_git_dirty,
        command,
        source,
        arguments,
        provider,
        config_sha256,
        enrichment_sha256,
        corpus,
        pack_sha256,
        policy_sha256,
        policy_source,
        fact_rules_sha256,
        fact_rules_path,
        arms,
        started_at,
        evidence_class,
    );
    if old.get("binary_commit").is_none() {
        manifest.binary_commit = "unknown".into();
        manifest.binary_dirty = None;
    }
    if old.get("workdir_git_commit").is_none() {
        manifest.workdir_git_commit = manifest.git.commit.clone();
        manifest.workdir_git_dirty = manifest.git.dirty;
    }
    Ok(invocations)
}

/// Run scoring and maintain `<out>/manifest.json`.
pub async fn run(input: SessionInput<'_>) -> Result<Session> {
    let args = input.scoring;
    args.validate()?;
    let arms = scoring::parse_arms(&args.arms)?;
    let put = input.pipeline;
    if args.max_cost_usd.is_some() && put.requires_assumed_price && args.assumed_usd_per_mtok == 0.0
    {
        bail!(
            "--assumed-usd-per-mtok must be positive for a spend limit with a non-local provider"
        );
    }
    let mut manifest = manifest::start(ManifestInit {
        command: input.command,
        source: input.source.clone(),
        arguments: input.arguments,
        config: args.config.clone(),
        enrichment_sha256: put.enrichment_sha256.clone(),
        inline_policy: put.inline_policy.clone(),
        corpus: input.corpus,
        fact_rules: input.fact_rules,
        arms: arms.clone(),
        budget: BudgetInfo {
            max_cost_usd: args.max_cost_usd,
            assumed_usd_per_mtok: args.assumed_usd_per_mtok,
        },
        evidence_class: input.evidence_class,
    })?;
    manifest.provider = if put.mock { "mock" } else { "configured" }.into();
    manifest.input = input.input;
    manifest.run_id = uuid::Uuid::new_v4().to_string();
    let invocation_arguments = manifest.arguments.clone();
    let invocation_started_at = manifest.started_at;
    let invocation_provenance = json!({
        "config_sha256": manifest.config_sha256, "corpus_sha256": manifest.corpus.sha256,
        "enrichment_sha256": manifest.enrichment_sha256,
        "pack_sha256": manifest.pack_sha256, "policy_sha256": manifest.policy_sha256,
        "arms": manifest.arms, "source": manifest.source, "provider": manifest.provider,
        "fact_rules_path": manifest.fact_rules_path, "fact_rules_sha256": manifest.fact_rules_sha256,
        "evidence_class": manifest.evidence_class,
        "binary_commit": manifest.binary_commit, "binary_dirty": manifest.binary_dirty,
        "workdir_git_commit": manifest.workdir_git_commit, "workdir_git_dirty": manifest.workdir_git_dirty,
    });
    let mut has_prior_manifest = false;

    if args.resume {
        if let Some(out) = &args.out {
            let prior_path = out.join("manifest.json");
            if prior_path.exists() || scoring::scored_path(out).exists() {
                let old = std::fs::read_to_string(&prior_path)
                    .with_context(|| {
                        format!("resume requires prior manifest {}", prior_path.display())
                    })
                    .and_then(|text| {
                        serde_json::from_str::<Value>(&text).context("parse prior resume manifest")
                    });
                let old = match old {
                    Ok(value) => value,
                    Err(error) if args.resume_force => {
                        eprintln!(
                            "[1triage] warning: overriding unavailable prior manifest: {error}"
                        );
                        Value::Null
                    }
                    Err(error) => return Err(error),
                };
                let current = manifest.to_value();
                has_prior_manifest = old.is_object();
                let mut old_values = Map::new();
                let mut new_values = Map::new();
                let mut mismatches = Vec::new();
                for (name, pointer) in [
                    ("config_sha256", "/config_sha256"),
                    ("enrichment_sha256", "/enrichment_sha256"),
                    ("corpus_sha256", "/corpus/sha256"),
                    ("pack_sha256", "/pack_sha256"),
                    ("policy_sha256", "/policy_sha256"),
                    ("arms", "/arms"),
                    ("source", "/source"),
                ] {
                    let previous = if name == "source" {
                        old.pointer(pointer)
                            .cloned()
                            .or_else(|| old.pointer("/arguments/source").cloned())
                            .or_else(|| (old["command"] == "eval").then(|| json!("generic")))
                    } else if name == "enrichment_sha256" && old.is_object() {
                        Some(old.pointer(pointer).cloned().unwrap_or_else(|| json!({})))
                    } else {
                        old.pointer(pointer).cloned()
                    };
                    let next = current.pointer(pointer).cloned().unwrap_or(Value::Null);
                    if previous.as_ref() != Some(&next) {
                        mismatches.push(name);
                    }
                    old_values.insert(name.into(), previous.unwrap_or(Value::Null));
                    new_values.insert(name.into(), next);
                }
                if !mismatches.is_empty() && !args.resume_force {
                    bail!(
                        "resume provenance mismatch: {} (use --resume-force to override)",
                        mismatches.join(", ")
                    );
                }
                if args.resume_force {
                    manifest.resume_forced = true;
                    manifest.resume_provenance = json!({"old": old_values, "new": new_values, "mismatched_fields": mismatches});
                } else if old["resume_forced"] == true {
                    manifest.resume_forced = true;
                    manifest.resume_provenance = old["resume_provenance"].clone();
                }
                manifest.invocations = inherit_provenance(&mut manifest, &old)?;
            }
        }
    }

    let (file, mut prior) = match &args.out {
        Some(out) => {
            let (file, prior) = scoring::open_scored(out, args.resume)?;
            (Some(file), prior)
        }
        None => (None, scoring::PriorRecords::default()),
    };
    manifest.truncated_lines_discarded = prior.truncated_lines;
    manifest.prior_cost_usd = prior
        .records
        .iter()
        .map(|r| r.charged_usd)
        .fold(0.0, |acc, cost| acc + cost);
    for invocation in &mut manifest.invocations {
        if invocation.finished_at.is_none() && !invocation.run_id.is_empty() {
            let records: Vec<ScoredRecord> = prior
                .records
                .iter()
                .filter(|record| record.run_id == invocation.run_id)
                .cloned()
                .collect();
            invocation.records = RecordCounts::of(&records);
            invocation.run_cost_usd = records.iter().map(|record| record.charged_usd).sum();
        }
    }
    let selected: BTreeSet<&str> = input
        .units
        .iter()
        .flat_map(|unit| unit.alerts.iter())
        .map(|alert| alert.alert_id.as_str())
        .collect();
    prior.records.retain(|record| {
        selected.contains(record.features.alert_id.as_str()) && arms.contains(&record.arm)
    });
    manifest.prior_records = prior.records.len();
    manifest.invocations.push(Invocation {
        run_id: manifest.run_id.clone(),
        arguments: invocation_arguments,
        started_at: invocation_started_at,
        finished_at: None,
        records: RecordCounts::default(),
        run_cost_usd: 0.0,
        budget_exhausted: false,
        provenance: invocation_provenance,
        selected_alert_ids: Some(selected.iter().map(|id| (*id).to_owned()).collect()),
    });
    let manifest_path = args.out.as_ref().map(|out| out.join("manifest.json"));
    if let Some(path) = &manifest_path {
        manifest.write(path)?;
    }

    let settings = ScoringSettings {
        arms,
        concurrency: args.concurrency,
        request_delay_ms: args.request_delay_ms,
        max_cost_usd: args.max_cost_usd,
        usd_per_mtok: args.assumed_usd_per_mtok,
        reservation_calls: put.reservation_calls,
        run_id: manifest.run_id.clone(),
    };
    let already = scoring::scored_keys(&prior.records);
    let outcome = scoring::score_units(
        put.pipeline.clone(),
        &input.units,
        &already,
        &settings,
        file,
    )
    .await?;

    let mut all = prior.records;
    all.extend(outcome.written.iter().cloned());
    let records = scoring::effective_records(all);
    let mock = put.mock
        || records
            .iter()
            .filter_map(|record| record.model.as_deref())
            .any(|model| model.starts_with("mock/"));
    if mock && !put.mock {
        eprintln!("{MOCK_BANNER}");
    }
    let current_provider = if mock { "mock" } else { "configured" };
    if !has_prior_manifest {
        manifest.provider = current_provider.into();
    }
    manifest.status = "completed".into();
    manifest.finished_at = Some(chrono::Utc::now());
    manifest.records = RecordCounts::of(&records);
    manifest.run_records = RecordCounts::of(&outcome.written);
    manifest.models_observed = scoring::models_observed(&records);
    manifest.run_cost_usd = outcome.run_cost_usd;
    manifest.budget_exhausted = outcome.budget_exhausted;
    let invocation = manifest
        .invocations
        .last_mut()
        .expect("current invocation exists");
    invocation.finished_at = manifest.finished_at;
    invocation.records = manifest.run_records.clone();
    invocation.run_cost_usd = manifest.run_cost_usd;
    invocation.budget_exhausted = manifest.budget_exhausted;
    invocation.provenance["provider"] = json!(current_provider);
    if let Some(path) = &manifest_path {
        manifest.write(path)?;
    }
    Ok(Session {
        manifest,
        records,
        mock,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use triage_server::service::EvalOptions;

    #[tokio::test]
    async fn configured_scoring_pipeline_redacts_provider_state() {
        let file = std::env::temp_dir().join(format!(
            "1triage-redaction-{}-{}.yaml",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::write(
            &file,
            r#"
providers:
  adapters:
    mock:
      type: mock
  routing:
    default: mock
redaction:
  regexes:
    - pattern: "secret=[a-z0-9]+"
      replacement: "[REDACTED]"
  tokenize_usernames: true
"#,
        )
        .unwrap();
        let pipeline = pipeline_under_test(Some(&file)).unwrap().pipeline;
        std::fs::remove_file(file).unwrap();
        for tenant in ["eval", "replay"] {
            let result = pipeline.evaluate_alerts(tenant, "generic",
                json!({"alert_id":"a", "rule":"r", "user":"alice_ops", "message":"secret=abc123"}),
                &EvalOptions::default()).await.unwrap();
            let state = result[0].state.to_string();
            assert!(!state.contains("alice_ops"));
            assert!(!state.contains("secret=abc123"));
            assert!(state.contains("[REDACTED]"));
        }
    }
}
