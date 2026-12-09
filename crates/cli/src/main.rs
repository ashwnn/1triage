//! 1triage command line interface.

mod config;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::path::PathBuf;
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
        Command::Eval { directory } => eval(directory).await,
        Command::Replay { source, input } => replay(source, input).await,
        Command::Canary { server, api_key } => canary(server, api_key).await,
    }
}

fn memory_pipeline(public_base_url: &str) -> Result<StandardPipeline> {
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
    StandardPipeline::new(store, Arc::new(MockProvider::default()), public_base_url)
        .map_err(|e| anyhow::anyhow!(e.to_string()))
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
            })
        })
        .collect()
}

fn load_labels(directory: &PathBuf) -> std::collections::BTreeMap<String, Value> {
    let candidates = [
        directory.join("labels.jsonl"),
        directory
            .parent()
            .unwrap_or(directory.as_path())
            .join("labels.jsonl"),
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

async fn eval(directory: PathBuf) -> Result<()> {
    let pipeline = memory_pipeline("http://localhost")?;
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
        let id = payload
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_string();
        match pipeline.submit("eval", "generic", payload).await {
            Ok(outcome) => {
                let cases = case_decisions(&pipeline, "eval", &outcome.case_ids);
                let mut row = json!({"fixture": id, "accepted": true, "case_ids": outcome.case_ids, "cases": cases});
                if let Some(expected) = labels.get(&id) {
                    let actual_verdict = row["cases"][0]["action"].clone();
                    row["expected"] = json!({
                        "verdict": expected.get("verdict").cloned().unwrap_or(Value::Null),
                        "severity": expected.get("severity").cloned().unwrap_or(Value::Null),
                        "category": expected.get("category").cloned().unwrap_or(Value::Null),
                    });
                    row["note"] = json!("mock provider output is deterministic but uncalibrated; use eval results for pipeline regression, not production accuracy");
                    row["mock_action"] = actual_verdict;
                }
                rows.push(row);
            }
            Err(err) => {
                rows.push(json!({"fixture": id, "accepted": false, "error": err.to_string()}))
            }
        }
    }
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({"schema":"1triage.eval-result/v1","results":rows}))?
    );
    Ok(())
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
