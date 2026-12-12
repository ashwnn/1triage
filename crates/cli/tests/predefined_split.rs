//! Predefined label assignments across scoring, offline analysis, and replay.

mod common;

use common::*;
use serde_json::{json, Value};
use std::path::Path;

fn assign_splits(path: &Path) {
    let text = std::fs::read_to_string(path).unwrap();
    let rows: Vec<String> = text
        .lines()
        .enumerate()
        .map(|(index, line)| {
            let mut label: Value = serde_json::from_str(line).unwrap();
            label["split"] = json!(if index < 2 { "calibration" } else { "test" });
            serde_json::to_string(&label).unwrap()
        })
        .collect();
    std::fs::write(path, format!("{}\n", rows.join("\n"))).unwrap();
}

#[test]
fn eval_analyze_and_replay_honor_predefined_label_splits() {
    let root = temp_dir("predefined");
    let corpus = corpus(&root);
    let labels = corpus.join("labels.jsonl");
    assign_splits(&labels);
    let out = root.join("eval");
    let result = eval(
        &root,
        &corpus,
        &out,
        &["--split", "predefined", "--bootstrap", "10"],
    );
    assert_success(&result);
    let stdout = stdout_json(&result);
    assert_eq!(stdout["summary"]["split"]["calibration_alerts"], 2);
    assert_eq!(stdout["summary"]["split"]["test_alerts"], 2);
    assert!(stdout["summary"]["classification"]["unenriched"]
        .get("verdict_accuracy")
        .is_some());
    assert!(stdout["summary"]["classification"]["unenriched"]
        .get("verdict")
        .is_none());
    let offline_out = root.join("analyze");
    let result = run(
        &root,
        &[
            "analyze",
            "--scored",
            out.join("scored.jsonl").to_str().unwrap(),
            "--labels",
            labels.to_str().unwrap(),
            "--split",
            "predefined",
            "--bootstrap",
            "10",
            "--out",
            offline_out.to_str().unwrap(),
        ],
    );
    assert_success(&result);
    assert_eq!(
        read_json(&out.join("analysis.json")),
        read_json(&offline_out.join("analysis.json"))
    );

    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let replay_labels = root.join("wazuh-labels.jsonl");
    std::fs::copy(fixtures.join("wazuh-dispositions.jsonl"), &replay_labels).unwrap();
    assign_splits(&replay_labels);
    let replay_out = root.join("replay");
    let result = run(
        &root,
        &[
            "replay",
            "--source",
            "wazuh",
            "--input",
            fixtures.join("wazuh-replay.jsonl").to_str().unwrap(),
            "--labels",
            replay_labels.to_str().unwrap(),
            "--split",
            "predefined",
            "--bootstrap",
            "10",
            "--out",
            replay_out.to_str().unwrap(),
        ],
    );
    assert_success(&result);
    let analysis = read_json(&replay_out.join("analysis.json"));
    assert_eq!(analysis["split"]["calibration_alerts"], 2);
    assert_eq!(analysis["split"]["test_alerts"], 3);
}
