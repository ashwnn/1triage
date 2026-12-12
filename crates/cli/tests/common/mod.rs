//! Shared helpers for CLI integration tests (mock provider, temp dirs).
#![allow(dead_code)]

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

pub const BIN: &str = env!("CARGO_BIN_EXE_1triage");
pub const FIXTURE_IDS: [&str; 4] = ["eval-001", "eval-002", "eval-013", "eval-015"];

pub fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

pub fn temp_dir(name: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir =
        std::env::temp_dir().join(format!("1triage-cli-{name}-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Copy a few fixtures plus their labels into `<root>/corpus`.
pub fn corpus(root: &Path) -> PathBuf {
    let corpus = root.join("corpus");
    std::fs::create_dir_all(&corpus).unwrap();
    let source = repo_root().join("eval");
    for id in FIXTURE_IDS {
        std::fs::copy(
            source.join("alerts").join(format!("{id}.json")),
            corpus.join(format!("{id}.json")),
        )
        .unwrap();
    }
    // A non-fixture JSON file must be skipped and counted, never scored.
    std::fs::write(corpus.join("CONVERSION_REPORT.json"), "{\"note\":1}").unwrap();
    let labels: String = std::fs::read_to_string(source.join("labels.jsonl"))
        .unwrap()
        .lines()
        .filter(|line| {
            FIXTURE_IDS
                .iter()
                .any(|id| line.contains(&format!("\"alert_id\": \"{id}\"")))
        })
        .map(|line| format!("{line}\n"))
        .collect();
    assert_eq!(labels.lines().count(), FIXTURE_IDS.len());
    std::fs::write(corpus.join("labels.jsonl"), labels).unwrap();
    corpus
}

pub fn run(cwd: &Path, args: &[&str]) -> Output {
    Command::new(BIN)
        .args(args)
        .current_dir(cwd)
        .env_remove("RUST_LOG")
        .output()
        .expect("run 1triage")
}

pub fn stdout_json(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
        panic!(
            "stdout is not JSON ({e}): {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

pub fn read_json(path: &Path) -> Value {
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

pub fn scored_lines(path: &Path) -> Vec<Value> {
    std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("every scored line is valid JSON"))
        .collect()
}

pub fn eval(root: &Path, corpus: &Path, out: &Path, extra: &[&str]) -> Output {
    let corpus = corpus.to_str().unwrap();
    let out = out.to_str().unwrap();
    let mut args = vec!["eval", "--directory", corpus, "--out", out];
    args.extend_from_slice(extra);
    run(root, &args)
}

pub fn assert_success(output: &Output) {
    assert!(
        output.status.success(),
        "exit {:?}\nstdout: {}\nstderr: {}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}
