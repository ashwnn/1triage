//! Scoring-session lifecycle shared by `eval` and `replay`: provider setup,
//! resume, budgeted scoring, and manifest bookkeeping.

use crate::args::{ScoringArgs, MOCK_BANNER};
use crate::manifest::{self, BudgetInfo, CorpusInfo, ManifestInit, RecordCounts, RunManifest};
use crate::scoring::{self, PreparedUnit, ScoringSettings};
use anyhow::Result;
use serde_json::Value;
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
    /// Whether the built-in mock provider is used.
    pub mock: bool,
}

/// Build the pipeline from `--config`, or the mock provider (with banner).
pub fn pipeline_under_test(config: Option<&Path>) -> Result<PipelineUnderTest> {
    match config {
        Some(path) => {
            let runtime = crate::config::load(path)?;
            let mut pipeline = crate::memory_pipeline_with_provider(
                runtime.public_base_url(),
                runtime.provider.clone(),
                !runtime.enforce,
                runtime.inline_policy_yaml.as_deref(),
            )?;
            if let Some(redaction) = runtime.redaction.clone() {
                pipeline = pipeline.with_redaction(redaction)?;
            }
            Ok(PipelineUnderTest {
                pipeline: Arc::new(pipeline),
                inline_policy: runtime.inline_policy_yaml.clone(),
                mock: false,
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
                mock: true,
            })
        }
    }
}

/// Inputs to a scoring session.
pub struct SessionInput<'a> {
    /// Subcommand name.
    pub command: &'static str,
    /// Serialized flag values.
    pub arguments: Value,
    /// Scoring flags.
    pub scoring: &'a ScoringArgs,
    /// Tenant.
    pub tenant: &'static str,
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

/// Run scoring and maintain `<out>/manifest.json`.
pub async fn run(input: SessionInput<'_>) -> Result<Session> {
    let args = input.scoring;
    args.validate()?;
    let arms = scoring::parse_arms(&args.arms)?;
    let put = pipeline_under_test(args.config.as_deref())?;
    let mut manifest = manifest::start(ManifestInit {
        command: input.command,
        arguments: input.arguments,
        config: args.config.clone(),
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
    manifest.input = input.input;

    let (file, prior) = match &args.out {
        Some(out) => {
            let (file, prior) = scoring::open_scored(out, args.resume)?;
            (Some(file), prior)
        }
        None => (None, scoring::PriorRecords::default()),
    };
    manifest.prior_records = prior.records.len();
    manifest.truncated_lines_discarded = prior.truncated_lines;
    manifest.prior_cost_usd = prior
        .records
        .iter()
        .map(|r| scoring::record_cost(&r.usage, args.assumed_usd_per_mtok))
        .fold(0.0, |acc, cost| acc + cost);
    let manifest_path = args.out.as_ref().map(|out| out.join("manifest.json"));
    if let Some(path) = &manifest_path {
        manifest.write(path)?;
    }

    let settings = ScoringSettings {
        tenant: input.tenant.into(),
        source: input.source,
        arms,
        concurrency: args.concurrency,
        request_delay_ms: args.request_delay_ms,
        max_cost_usd: args.max_cost_usd,
        usd_per_mtok: args.assumed_usd_per_mtok,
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
    manifest.status = "completed".into();
    manifest.finished_at = Some(chrono::Utc::now());
    manifest.records = RecordCounts::of(&records);
    manifest.run_records = RecordCounts::of(&outcome.written);
    manifest.models_observed = scoring::models_observed(&records);
    manifest.run_cost_usd = outcome.run_cost_usd;
    manifest.budget_exhausted = outcome.budget_exhausted;
    if let Some(path) = &manifest_path {
        manifest.write(path)?;
    }
    Ok(Session {
        manifest,
        records,
        mock: put.mock,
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
