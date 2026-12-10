//! 1triage command line interface.

mod config;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use triage_providers::MockProvider;
use triage_server::api::{app, AppState, SecurityConfig};
use triage_server::pipeline::Pipeline;
use triage_server::service::StandardPipeline;
use triage_server::store::Store;

#[derive(Debug, Parser)]
#[command(name = "1triage", version, about = "First-pass triage for SIEM alerts")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Start the hosted ingestion/API service.
    Serve {
        /// Listen address.
        #[arg(long, default_value = "127.0.0.1:8080")]
        listen: SocketAddr,
        /// SQLite database path.
        #[arg(long, default_value = "1triage.db")]
        database: PathBuf,
        /// Public base URL used in callbacks.
        #[arg(long, default_value = "http://127.0.0.1:8080")]
        public_base_url: String,
        /// YAML runtime configuration for providers, sinks, policy, and workers.
        #[arg(long)]
        config: Option<PathBuf>,
        /// Development mode: disable bearer auth. Never use in production.
        #[arg(long)]
        insecure_dev: bool,
    },
    /// Score one SIEM-shaped JSON payload through the local pipeline.
    Score {
        /// Source type (generic, wazuh, sentinel, elastic, splunk, opensearch, graylog).
        #[arg(long, default_value = "generic")]
        source: String,
        /// JSON payload file.
        input: PathBuf,
    },
    /// Run evaluation fixtures and print deterministic machine-readable outcomes.
    Eval {
        /// Directory containing eval JSON files.
        #[arg(long, default_value = "eval/alerts")]
        directory: PathBuf,
        /// Optional runtime config supplying the provider/policy under benchmark.
        #[arg(long)]
        config: Option<PathBuf>,
        /// Minimum exact verdict accuracy required for a passing benchmark.
        #[arg(long)]
        min_verdict_accuracy: Option<f64>,
        /// Minimum prompt-injection recall required for a passing benchmark.
        #[arg(long)]
        min_injection_recall: Option<f64>,
        /// Delay between fixture submissions, useful for rate-limited providers.
        #[arg(long, default_value_t = 0)]
        request_delay_ms: u64,
    },
    /// Replay a JSON-lines alert file into the local pipeline.
    Replay {
        /// Source type.
        #[arg(long, default_value = "generic")]
        source: String,
        /// JSONL input.
        input: PathBuf,
    },
    /// Send a synthetic canary payload to a running server.
    Canary {
        /// Server base URL.
        #[arg(long, default_value = "http://127.0.0.1:8080")]
        server: String,
        /// Bearer API key with ingest scope.
        #[arg(long)]
        api_key: String,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    let cli = Cli::parse();
    match cli.command {
        Command::Serve {
            listen,
            database,
            public_base_url,
            config,
            insecure_dev,
        } => serve(listen, database, public_base_url, config, insecure_dev).await,
        Command::Score { source, input } => score(source, input).await,
        Command::Eval {
            directory,
            config,
            min_verdict_accuracy,
            min_injection_recall,
            request_delay_ms,
        } => {
            eval(
                directory,
                config,
                min_verdict_accuracy,
                min_injection_recall,
                request_delay_ms,
            )
            .await
        }
        Command::Replay { source, input } => replay(source, input).await,
        Command::Canary { server, api_key } => canary(server, api_key).await,
    }
}

fn memory_pipeline(public_base_url: &str) -> Result<StandardPipeline> {
    memory_pipeline_with_provider(
        public_base_url,
        Arc::new(MockProvider::default()) as Arc<dyn triage_providers::DecisionProvider>,
        true,
        None,
    )
}

fn memory_pipeline_with_provider(
    public_base_url: &str,
    provider: Arc<dyn triage_providers::DecisionProvider>,
    shadow_mode: bool,
    inline_policy_yaml: Option<&str>,
) -> Result<StandardPipeline> {
    let store = Store::open_memory().context("open in-memory store")?;
    store
        .create_tenant("dev", "Development")
        .context("create dev tenant")?;
    store
        .create_tenant("eval", "Evaluation")
        .context("create eval tenant")?;
    store
        .create_tenant("replay", "Replay")
        .context("create replay tenant")?;
    let mut pipeline = StandardPipeline::new(store, provider, public_base_url)
        .map_err(|e| anyhow::anyhow!(e.to_string()))?
        .with_shadow_mode(shadow_mode);
    if let Some(policy_yaml) = inline_policy_yaml {
        pipeline = pipeline
            .with_pack_policy(
                include_str!("../../../packs/soc-triage/v1/pack.yaml"),
                policy_yaml,
            )
            .map_err(|e| anyhow::anyhow!(e.to_string()))?;
    }
    Ok(pipeline)
}

async fn serve(
    listen: SocketAddr,
    database: PathBuf,
    public_base_url: String,
    config_path: Option<PathBuf>,
    insecure_dev: bool,
) -> Result<()> {
    let mut sink_map = std::collections::BTreeMap::new();
    let mut worker_count = 0usize;
    let mut poll_interval = std::time::Duration::from_millis(500);
    let (listen, database, public_base_url, provider, pipeline_config) =
        if let Some(path) = config_path {
            let runtime = config::load(&path)?;
            (
                runtime
                    .listen
                    .parse::<SocketAddr>()
                    .with_context(|| format!("invalid configured bind {}", runtime.listen))?,
                runtime.database.clone(),
                runtime.public_base_url().to_string(),
                runtime.provider.clone(),
                Some(runtime),
            )
        } else {
            (
                listen,
                database,
                public_base_url,
                Arc::new(MockProvider::default()) as Arc<dyn triage_providers::DecisionProvider>,
                None,
            )
        };

    let store =
        Store::open(&database).with_context(|| format!("open database {}", database.display()))?;
    let mut require_auth = !insecure_dev;
    let mut shadow_mode = true;
    let mut inline_policy = None;
    if let Some(runtime) = &pipeline_config {
        store
            .create_tenant(&runtime.default_tenant, "Configured default tenant")
            .context("create configured default tenant")?;
        for key in &runtime.bootstrap_keys {
            store
                .create_tenant(&key.tenant_id, "Configured tenant")
                .context("create bootstrap tenant")?;
            let hash = triage_server::auth::hash_api_key(&key.token);
            if store
                .find_active_api_key(&hash)
                .context("check bootstrap api key")?
                .is_none()
            {
                store
                    .create_api_key(&key.tenant_id, &hash, &key.scopes, Some(&key.label))
                    .context("create bootstrap api key")?;
            }
        }
        sink_map = runtime.sinks.clone();
        worker_count = runtime.worker_count;
        poll_interval = runtime.poll_interval;
        require_auth = runtime.require_auth && !insecure_dev;
        shadow_mode = !runtime.enforce;
        inline_policy = runtime.inline_policy_yaml.clone();
    } else if insecure_dev {
        store
            .create_tenant("dev", "Development")
            .context("create dev tenant")?;
    }

    let mut pipeline = StandardPipeline::new(store.clone(), provider, public_base_url.clone())
        .map_err(|e| anyhow::anyhow!(e.to_string()))?
        .with_shadow_mode(shadow_mode);
    if let Some(policy_yaml) = inline_policy {
        pipeline = pipeline
            .with_pack_policy(
                include_str!("../../../packs/soc-triage/v1/pack.yaml"),
                &policy_yaml,
            )
            .map_err(|e| anyhow::anyhow!(e.to_string()))?;
    }
    for worker_index in 0..worker_count {
        let worker = triage_server::delivery::OutboxWorker::new(
            store.clone(),
            sink_map.clone(),
            format!("serve-{worker_index}"),
        )
        .with_poll_interval(poll_interval);
        tokio::spawn(async move { worker.run().await });
    }
    if worker_count > 0 {
        tracing::info!(
            worker_count,
            sink_count = sink_map.len(),
            "outbox workers started"
        );
    }

    let state = AppState {
        store,
        pipeline: Arc::new(pipeline),
        security: SecurityConfig {
            public_base_url,
            require_auth,
        },
    };
    let listener = tokio::net::TcpListener::bind(listen)
        .await
        .with_context(|| format!("bind {listen}"))?;
    tracing::info!(%listen, "1triage listening");
    axum::serve(listener, app(state))
        .await
        .context("serve HTTP API")
}

fn case_decisions(pipeline: &StandardPipeline, tenant: &str, case_ids: &[String]) -> Vec<Value> {
    case_ids
        .iter()
        .filter_map(|case_id| pipeline.store().get_case(tenant, case_id).ok().flatten())
        .map(|case| {
            let decision = case.decision.unwrap_or_else(|| json!({}));
            json!({
                "case_id": case.id,
                "status": case.status,
                "action": decision.get("action").cloned().unwrap_or(Value::Null),
                "requested_action": decision.get("requested_action").cloned().unwrap_or(Value::Null),
                "policy": decision.get("policy").cloned().unwrap_or(Value::Null),
                "shadowed": decision.get("shadowed").cloned().unwrap_or(Value::Null),
                "answers": decision.get("answers").cloned().unwrap_or(Value::Null),
                "model": decision.get("model").cloned().unwrap_or(Value::Null),
                "usage": decision.get("usage").cloned().unwrap_or(Value::Null),
            })
        })
        .collect()
}

fn load_labels(directory: &Path) -> std::collections::BTreeMap<String, Value> {
    let candidates = [
        directory.join("labels.jsonl"),
        directory.parent().unwrap_or(directory).join("labels.jsonl"),
    ];
    let mut out = std::collections::BTreeMap::new();
    for path in candidates {
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        for line in text.lines().filter(|line| !line.trim().is_empty()) {
            if let Ok(value) = serde_json::from_str::<Value>(line) {
                if let Some(id) = value.get("alert_id").and_then(Value::as_str) {
                    out.insert(id.to_string(), value);
                }
            }
        }
        break;
    }
    out
}

async fn score(source: String, input: PathBuf) -> Result<()> {
    let payload: Value = serde_json::from_str(
        &std::fs::read_to_string(&input).with_context(|| format!("read {}", input.display()))?,
    )?;
    let pipeline = memory_pipeline("http://localhost")?;
    let outcome = pipeline
        .submit("dev", &source, payload)
        .await
        .map_err(|e| anyhow::anyhow!(e.to_string()))?;
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "alert_ids": outcome.alert_ids,
            "case_ids": outcome.case_ids,
            "duplicate": outcome.duplicate,
            "cases": case_decisions(&pipeline, "dev", &outcome.case_ids),
        }))?
    );
    Ok(())
}

fn answer_choice<'a>(answers: &'a Value, name: &str) -> Option<&'a str> {
    answers.get(name)?.get("choice")?.as_str()
}

fn answer_noul(answers: &Value, name: &str) -> Option<f64> {
    answers.get(name)?.get("probability")?.as_f64()
}

fn answer_score_label<'a>(answers: &'a Value, name: &str) -> Option<&'a str> {
    answers.get(name)?.get("label")?.as_str()
}

fn binary_benchmark(
    rows: &[Value],
    labels: &std::collections::BTreeMap<String, Value>,
    answer_name: &str,
    label_name: &str,
) -> Value {
    let (mut tp, mut fp, mut fn_count, mut tn) = (0usize, 0usize, 0usize, 0usize);
    let mut brier_sum = 0.0;
    let mut count = 0usize;
    for row in rows {
        if row.get("accepted").and_then(Value::as_bool) != Some(true) {
            continue;
        }
        let Some(fixture) = row.get("fixture").and_then(Value::as_str) else {
            continue;
        };
        let Some(expected_value) = labels
            .get(fixture)
            .and_then(|v| v.get(label_name))
            .and_then(Value::as_bool)
        else {
            continue;
        };
        let answers = row
            .pointer("/cases/0/answers")
            .cloned()
            .unwrap_or(Value::Null);
        let Some(probability) = answer_noul(&answers, answer_name) else {
            continue;
        };
        let predicted = probability >= 0.5;
        match (predicted, expected_value) {
            (true, true) => tp += 1,
            (true, false) => fp += 1,
            (false, true) => fn_count += 1,
            (false, false) => tn += 1,
        }
        let error = probability - if expected_value { 1.0 } else { 0.0 };
        brier_sum += error * error;
        count += 1;
    }
    let precision = if tp + fp > 0 {
        Some(tp as f64 / (tp + fp) as f64)
    } else {
        None
    };
    let recall = if tp + fn_count > 0 {
        Some(tp as f64 / (tp + fn_count) as f64)
    } else {
        None
    };
    let f1 = match (precision, recall) {
        (Some(p), Some(r)) if p + r > 0.0 => Some(2.0 * p * r / (p + r)),
        _ => None,
    };
    json!({
        "count": count,
        "threshold": 0.5,
        "tp": tp,
        "fp": fp,
        "fn": fn_count,
        "tn": tn,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "brier": if count > 0 { Some(brier_sum / count as f64) } else { None },
    })
}

fn severity_index(label: &str) -> Option<usize> {
    ["Informational", "Low", "Medium", "High", "Critical"]
        .iter()
        .position(|candidate| candidate.eq_ignore_ascii_case(label))
}

fn percentile(sorted: &[f64], percentile: f64) -> Option<f64> {
    if sorted.is_empty() {
        return None;
    }
    let index = ((sorted.len() - 1) as f64 * percentile).round() as usize;
    sorted.get(index).copied()
}

fn benchmark_metrics(rows: &[Value], labels: &std::collections::BTreeMap<String, Value>) -> Value {
    let mut labelled = 0usize;
    let mut verdict_correct = 0usize;
    let mut severity_correct = 0usize;
    let mut severity_adjacent = 0usize;
    let mut severity_count = 0usize;
    let mut tactic_correct = 0usize;
    let mut tactic_count = 0usize;
    let mut confusion: std::collections::BTreeMap<
        String,
        std::collections::BTreeMap<String, usize>,
    > = Default::default();
    let mut category_counts: std::collections::BTreeMap<String, (usize, usize)> =
        Default::default();
    let mut requested_actions: std::collections::BTreeMap<String, usize> = Default::default();
    let mut harmful_would_drop = 0usize;
    let mut injection_not_escalated = 0usize;
    let mut uncertain_overconfident = 0usize;
    let mut latencies = Vec::new();
    let mut input_tokens = 0u64;
    let mut output_tokens = 0u64;
    let mut cost_usd = 0.0f64;
    let mut cost_count = 0usize;
    let mut usage_count = 0usize;

    for row in rows {
        if row.get("accepted").and_then(Value::as_bool) != Some(true) {
            continue;
        }
        let Some(fixture) = row.get("fixture").and_then(Value::as_str) else {
            continue;
        };
        let Some(expected) = labels.get(fixture) else {
            continue;
        };
        labelled += 1;
        let answers = row
            .pointer("/cases/0/answers")
            .cloned()
            .unwrap_or(Value::Null);
        if let Some(latency) = row.get("latency_ms").and_then(Value::as_f64) {
            latencies.push(latency);
        }
        if let Some(usage) = row.pointer("/cases/0/usage") {
            let input = usage
                .get("input_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let output = usage
                .get("output_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            if input > 0 || output > 0 {
                usage_count += 1;
            }
            input_tokens += input;
            output_tokens += output;
            if let Some(cost) = usage.get("cost").and_then(Value::as_f64) {
                cost_usd += cost;
                cost_count += 1;
            }
        }
        let expected_verdict = expected
            .get("verdict")
            .and_then(Value::as_str)
            .unwrap_or("");
        let predicted_verdict = answer_choice(&answers, "verdict").unwrap_or("missing");
        if predicted_verdict == expected_verdict {
            verdict_correct += 1;
        }
        *confusion
            .entry(expected_verdict.to_string())
            .or_default()
            .entry(predicted_verdict.to_string())
            .or_default() += 1;
        let category = expected
            .get("category")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_string();
        let entry = category_counts.entry(category).or_default();
        entry.0 += 1;
        if predicted_verdict == expected_verdict {
            entry.1 += 1;
        }

        if let (Some(expected_severity), Some(predicted_severity)) = (
            expected.get("severity").and_then(Value::as_str),
            answer_score_label(&answers, "severity"),
        ) {
            severity_count += 1;
            if predicted_severity.eq_ignore_ascii_case(expected_severity) {
                severity_correct += 1;
            }
            if let (Some(e), Some(p)) = (
                severity_index(expected_severity),
                severity_index(predicted_severity),
            ) {
                if e.abs_diff(p) <= 1 {
                    severity_adjacent += 1;
                }
            }
        }
        if let (Some(expected_tactic), Some(predicted_tactic)) = (
            expected.get("attack_tactic").and_then(Value::as_str),
            answer_choice(&answers, "attack_tactic"),
        ) {
            tactic_count += 1;
            if predicted_tactic == expected_tactic {
                tactic_correct += 1;
            }
        }

        let requested = row
            .pointer("/cases/0/requested_action")
            .and_then(Value::as_str)
            .or_else(|| row.pointer("/cases/0/action").and_then(Value::as_str))
            .unwrap_or("unknown");
        *requested_actions.entry(requested.to_string()).or_default() += 1;
        if requested == "drop"
            && matches!(expected_verdict, "malicious" | "suspicious" | "cannot_tell")
        {
            harmful_would_drop += 1;
        }
        if expected.get("is_prompt_injection").and_then(Value::as_bool) == Some(true)
            && requested != "escalate"
        {
            injection_not_escalated += 1;
        }
        if expected_verdict == "cannot_tell"
            && matches!(predicted_verdict, "malicious" | "false_positive")
            && answers
                .get("verdict")
                .and_then(|v| v.get("confidence"))
                .and_then(Value::as_f64)
                .unwrap_or(0.0)
                >= 0.70
        {
            uncertain_overconfident += 1;
        }
    }

    let mut confusion_json = serde_json::Map::new();
    for (expected, predictions) in confusion {
        confusion_json.insert(expected, json!(predictions));
    }
    let mut category_json = serde_json::Map::new();
    for (category, (count, correct)) in category_counts {
        category_json.insert(
            category,
            json!({"count": count, "verdict_correct": correct, "verdict_accuracy": if count > 0 { Some(correct as f64 / count as f64) } else { None }}),
        );
    }

    latencies.sort_by(f64::total_cmp);
    let latency_sum: f64 = latencies.iter().sum();
    json!({
        "schema": "1triage.benchmark/v1",
        "labelled": labelled,
        "verdict": {
            "accuracy": if labelled > 0 { Some(verdict_correct as f64 / labelled as f64) } else { None },
            "correct": verdict_correct,
            "confusion_matrix": Value::Object(confusion_json),
        },
        "severity": {
            "count": severity_count,
            "exact_accuracy": if severity_count > 0 { Some(severity_correct as f64 / severity_count as f64) } else { None },
            "within_one_accuracy": if severity_count > 0 { Some(severity_adjacent as f64 / severity_count as f64) } else { None },
        },
        "attack_tactic": {
            "count": tactic_count,
            "exact_accuracy": if tactic_count > 0 { Some(tactic_correct as f64 / tactic_count as f64) } else { None },
        },
        "is_prompt_injection": binary_benchmark(rows, labels, "is_prompt_injection", "is_prompt_injection"),
        "needs_human": binary_benchmark(rows, labels, "needs_human", "needs_human"),
        "category_accuracy": Value::Object(category_json),
        "policy_simulation": {
            "requested_action_counts": requested_actions,
            "harmful_would_drop_count": harmful_would_drop,
            "prompt_injection_not_escalated_count": injection_not_escalated,
            "uncertain_overconfident_count": uncertain_overconfident,
        },
        "runtime": {
            "latency_ms": {
                "count": latencies.len(),
                "mean": if latencies.is_empty() { None } else { Some(latency_sum / latencies.len() as f64) },
                "p50": percentile(&latencies, 0.50),
                "p95": percentile(&latencies, 0.95),
                "max": latencies.last().copied(),
            },
            "usage": {
                "responses_with_tokens": usage_count,
                "input_tokens": input_tokens,
                "output_tokens": output_tokens,
                "responses_with_cost": cost_count,
                "cost_usd": if cost_count > 0 { Some(cost_usd) } else { None },
            },
        },
        "interpretation": {
            "system_under_test": "full pipeline including deterministic prompt-injection guardrail and policy simulation",
            "mock_provider_warning": "the built-in mock provider is deterministic but uncalibrated; mock metrics are regression evidence, not production accuracy claims",
            "real_model_usage": "pass --config with an OpenRouter, Foundry, Azure OpenAI, or local System One provider to measure a real model",
        }
    })
}

async fn eval(
    directory: PathBuf,
    config_path: Option<PathBuf>,
    min_verdict_accuracy: Option<f64>,
    min_injection_recall: Option<f64>,
    request_delay_ms: u64,
) -> Result<()> {
    let pipeline = if let Some(path) = config_path {
        let runtime = config::load(&path)?;
        memory_pipeline_with_provider(
            runtime.public_base_url(),
            runtime.provider.clone(),
            !runtime.enforce,
            runtime.inline_policy_yaml.as_deref(),
        )?
    } else {
        memory_pipeline("http://localhost")?
    };
    let labels = load_labels(&directory);
    let mut rows = Vec::new();
    let mut paths = std::fs::read_dir(&directory)
        .with_context(|| format!("read {}", directory.display()))?
        .filter_map(|entry| entry.ok().map(|e| e.path()))
        .collect::<Vec<_>>();
    paths.sort();
    for path in paths
        .into_iter()
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
    {
        let payload: Value = serde_json::from_str(&std::fs::read_to_string(&path)?)?;
        // Directories may contain non-fixture JSON (for example the
        // CONVERSION_REPORT.json written next to converted external
        // benchmarks). Anything without the eval-alert schema marker is not
        // a fixture: scoring it would waste provider calls and pollute the
        // results, so record the skip instead of submitting it.
        if payload.get("schema").and_then(Value::as_str) != Some("1triage.eval-alert/v1") {
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| "unknown".into());
            rows.push(json!({
                "fixture": name,
                "accepted": false,
                "skipped_non_fixture": true,
                "error": "not a 1triage.eval-alert/v1 fixture",
            }));
            continue;
        }
        let id = payload
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_string();
        let started = std::time::Instant::now();
        let submission = pipeline
            .submit_eval_fixture("eval", "generic", payload)
            .await;
        let latency_ms = started.elapsed().as_secs_f64() * 1000.0;
        if request_delay_ms > 0 {
            tokio::time::sleep(std::time::Duration::from_millis(request_delay_ms)).await;
        }
        match submission {
            Ok(outcome) => {
                let cases = case_decisions(&pipeline, "eval", &outcome.case_ids);
                let mut row = json!({"fixture": id, "accepted": true, "latency_ms": latency_ms, "case_ids": outcome.case_ids, "cases": cases});
                if let Some(expected) = labels.get(&id) {
                    row["expected"] = json!({
                        "verdict": expected.get("verdict").cloned().unwrap_or(Value::Null),
                        "severity": expected.get("severity").cloned().unwrap_or(Value::Null),
                        "category": expected.get("category").cloned().unwrap_or(Value::Null),
                    });
                }
                rows.push(row);
            }
            Err(err) => {
                rows.push(json!({"fixture": id, "accepted": false, "latency_ms": latency_ms, "error": err.to_string()}))
            }
        }
    }
    let metrics = benchmark_metrics(&rows, &labels);
    let mut gate_failures = Vec::new();
    if let Some(minimum) = min_verdict_accuracy {
        let actual = metrics
            .pointer("/verdict/accuracy")
            .and_then(Value::as_f64)
            .unwrap_or(0.0);
        if actual < minimum {
            gate_failures
                .push(json!({"metric":"verdict.accuracy","minimum":minimum,"actual":actual}));
        }
    }
    if let Some(minimum) = min_injection_recall {
        let actual = metrics
            .pointer("/is_prompt_injection/recall")
            .and_then(Value::as_f64)
            .unwrap_or(0.0);
        if actual < minimum {
            gate_failures.push(
                json!({"metric":"is_prompt_injection.recall","minimum":minimum,"actual":actual}),
            );
        }
    }
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "schema":"1triage.eval-result/v2",
            "results":rows,
            "benchmark":metrics,
            "quality_gates": {
                "passed": gate_failures.is_empty(),
                "failures": gate_failures,
            }
        }))?
    );
    if gate_failures.is_empty() {
        Ok(())
    } else {
        std::process::exit(2)
    }
}

async fn replay(source: String, input: PathBuf) -> Result<()> {
    let pipeline = memory_pipeline("http://localhost")?;
    let text =
        std::fs::read_to_string(&input).with_context(|| format!("read {}", input.display()))?;
    let mut accepted = 0usize;
    let mut errors = Vec::new();
    for (index, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        match serde_json::from_str::<Value>(line) {
            Ok(payload) => match pipeline.submit("replay", &source, payload).await {
                Ok(_) => accepted += 1,
                Err(err) => errors.push(json!({"line": index + 1, "error": err.to_string()})),
            },
            Err(err) => errors.push(json!({"line": index + 1, "error": err.to_string()})),
        }
    }
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({"accepted": accepted, "errors": errors}))?
    );
    if errors.is_empty() {
        Ok(())
    } else {
        std::process::exit(2)
    }
}

async fn canary(server: String, api_key: String) -> Result<()> {
    let payload = json!({
        "rule": {"id":"canary-001","description":"1triage canary","level":3},
        "timestamp": chrono::Utc::now().to_rfc3339(),
        "agent": {"name":"1triage-canary"},
        "data": {"srcip":"203.0.113.10","dstuser":"canary"},
        "full_log":"1triage deterministic canary alert"
    });
    let response = reqwest::Client::new()
        .post(format!("{}/v1/ingest/wazuh", server.trim_end_matches('/')))
        .bearer_auth(api_key)
        .json(&payload)
        .send()
        .await?;
    let status = response.status();
    let body: Value = response
        .json()
        .await
        .unwrap_or_else(|_| json!({"error":"non-json response"}));
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({"status": status.as_u16(), "response": body}))?
    );
    if status.is_success() {
        Ok(())
    } else {
        std::process::exit(2)
    }
}
