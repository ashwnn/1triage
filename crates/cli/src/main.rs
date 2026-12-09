//! 1triage command line interface.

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
            insecure_dev,
        } => serve(listen, database, public_base_url, insecure_dev).await,
        Command::Score { source, input } => score(source, input).await,
        Command::Eval { directory } => eval(directory).await,
        Command::Replay { source, input } => replay(source, input).await,
        Command::Canary { server, api_key } => canary(server, api_key).await,
    }
}

fn memory_pipeline(public_base_url: &str) -> Result<StandardPipeline> {
    let store = Store::open_memory().context("open in-memory store")?;
    StandardPipeline::new(store, Arc::new(MockProvider::default()), public_base_url)
        .map_err(|e| anyhow::anyhow!(e.to_string()))
}

async fn serve(
    listen: SocketAddr,
    database: PathBuf,
    public_base_url: String,
    insecure_dev: bool,
) -> Result<()> {
    let store =
        Store::open(&database).with_context(|| format!("open database {}", database.display()))?;
    let pipeline = StandardPipeline::new(
        store.clone(),
        Arc::new(MockProvider::default()),
        public_base_url.clone(),
    )
    .map_err(|e| anyhow::anyhow!(e.to_string()))?;
    let state = AppState {
        store,
        pipeline: Arc::new(pipeline),
        security: SecurityConfig {
            public_base_url,
            require_auth: !insecure_dev,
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
        }))?
    );
    Ok(())
}

async fn eval(directory: PathBuf) -> Result<()> {
    let pipeline = memory_pipeline("http://localhost")?;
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
                rows.push(json!({"fixture": id, "accepted": true, "case_ids": outcome.case_ids}))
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
