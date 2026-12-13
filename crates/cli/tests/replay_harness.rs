//! Historical `replay` of SIEM JSONL with analyst dispositions.

mod common;

use common::*;
use serde_json::Value;
use std::path::Path;

#[test]
fn replay_counts_malformed_lines_and_analyzes_dispositions() {
    let root = temp_dir("replay");
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let out = root.join("out");
    let output = run(
        &root,
        &[
            "replay",
            "--source",
            "wazuh",
            "--input",
            fixtures.join("wazuh-replay.jsonl").to_str().unwrap(),
            "--labels",
            fixtures.join("wazuh-dispositions.jsonl").to_str().unwrap(),
            "--compare-baselines",
            "--out",
            out.to_str().unwrap(),
        ],
    );
    assert_success(&output);
    let result = stdout_json(&output);
    assert_eq!(result["schema"], "1triage.eval-result/v3");
    assert_eq!(result["input"]["malformed_line_count"], 1);
    assert_eq!(result["input"]["malformed_lines"][0]["line"], 3);
    assert_eq!(result["input"]["alerts"], 5);
    assert_eq!(result["input"]["labels"], 5);
    assert!(out.join("analysis.json").is_file());
    assert!(out.join("report.html").is_file());
    assert_eq!(scored_lines(&out.join("scored.jsonl")).len(), 10);
    let manifest = read_json(&out.join("manifest.json"));
    assert_eq!(manifest["command"], "replay");
    assert_eq!(manifest["evidence_class"], "replay");
    assert_eq!(manifest["input"]["malformed_line_count"], 1);
}

#[test]
fn replay_without_labels_reports_action_distribution() {
    let root = temp_dir("replay-nolabels");
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    // Positional input is kept as an alias for --input.
    let output = run(
        &root,
        &[
            "replay",
            "--source",
            "wazuh",
            "--arms",
            "unenriched",
            fixtures.join("wazuh-replay.jsonl").to_str().unwrap(),
        ],
    );
    assert_success(&output);
    let result = stdout_json(&output);
    assert_eq!(result["schema"], "1triage.replay-result/v1");
    assert_eq!(result["arms"]["unenriched"]["records"], 5);
    assert!(result["arms"].get("enriched").is_none());
    assert_eq!(result["out"], Value::Null);
    // Nothing is written without --out.
    assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0);
}

#[test]
fn replay_gate_without_labels_exits_unmeasurable() {
    let root = temp_dir("replay-unmeasurable");
    let input = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/wazuh-replay.jsonl");
    let output = run(
        &root,
        &[
            "replay",
            "--source",
            "wazuh",
            "--input",
            input.to_str().unwrap(),
            "--min-recall",
            "0.9",
        ],
    );
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("gate unmeasurable: no labels"));
}

#[test]
fn integration_evidence_is_recorded_and_labeled_in_report() {
    let root = temp_dir("integration-evidence");
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let input = fixtures.join("wazuh-replay.jsonl");
    let labels = fixtures.join("wazuh-dispositions.jsonl");
    let out = root.join("out");
    let output = run(
        &root,
        &[
            "replay",
            "--source",
            "wazuh",
            "--input",
            input.to_str().unwrap(),
            "--labels",
            labels.to_str().unwrap(),
            "--out",
            out.to_str().unwrap(),
            "--evidence-class",
            "integration",
        ],
    );
    assert_success(&output);
    assert_eq!(
        read_json(&out.join("manifest.json"))["evidence_class"],
        "integration"
    );
    assert!(std::fs::read_to_string(out.join("report.html"))
        .unwrap()
        .contains("integration test: real SIEM components, scripted events"));
}

#[test]
fn wazuh_lab_replay_reports_dedupe_sensitivity_in_verdict() {
    let root = temp_dir("replay-dedupe-note");
    let fixture_dir = repo_root().join("eval/operational/wazuh-lab");
    let input = fixture_dir.join("alerts.jsonl");
    let labels = fixture_dir.join("dispositions.jsonl");
    let out = root.join("out");
    let output = run(
        &root,
        &[
            "replay",
            "--source",
            "wazuh",
            "--input",
            input.to_str().unwrap(),
            "--labels",
            labels.to_str().unwrap(),
            "--out",
            out.to_str().unwrap(),
            "--bootstrap",
            "10",
            "--evidence-class",
            "integration",
        ],
    );
    assert_success(&output);
    let analysis = read_json(&out.join("analysis.json"));
    let merged = analysis["data_quality"]["dedupe_merged_alerts_test"]
        .as_u64()
        .unwrap();
    let total = analysis["split"]["test_alerts"].as_u64().unwrap();
    assert!(merged as f64 / total as f64 > 0.2);
    let expected = format!(
        "Deduplication merged {:.1}% of test alerts; see dedupe sensitivity.",
        100.0 * merged as f64 / total as f64
    );
    assert!(std::fs::read_to_string(out.join("report.html"))
        .unwrap()
        .contains(&expected));
}

#[test]
fn replay_without_labels_fails_automatic_coverage_when_budget_skips() {
    let root = temp_dir("replay-coverage");
    let input = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/wazuh-replay.jsonl");
    let output = run(
        &root,
        &[
            "replay",
            "--source",
            "wazuh",
            "--input",
            input.to_str().unwrap(),
            "--max-cost-usd",
            "0",
        ],
    );
    assert_eq!(output.status.code(), Some(2));
    let result = stdout_json(&output);
    assert_eq!(result["quality_gates"]["passed"], false);
    assert!(result["quality_gates"]["failures"]
        .to_string()
        .contains("coverage: 5 alerts unscored"));
}

#[test]
fn replay_with_only_malformed_input_fails() {
    let root = temp_dir("replay-bad");
    let input = root.join("bad.jsonl");
    std::fs::write(&input, "nope\n{broken\n").unwrap();
    let output = run(
        &root,
        &[
            "replay",
            "--source",
            "wazuh",
            "--input",
            input.to_str().unwrap(),
        ],
    );
    assert!(!output.status.success());
}
