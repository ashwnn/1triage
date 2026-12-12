//! End-to-end tests of resumable `eval` scoring with the mock provider.

mod common;

use common::*;
use serde_json::Value;

#[test]
fn eval_writes_records_for_both_arms_and_a_clean_manifest() {
    let root = temp_dir("eval");
    let corpus = corpus(&root);
    let out = root.join("out");
    let output = eval(&root, &corpus, &out, &[]);
    assert_success(&output);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("mock provider: pipeline regression evidence only"));

    let result = stdout_json(&output);
    assert_eq!(result["schema"], "1triage.eval-result/v3");
    assert_eq!(result["quality_gates"]["passed"], true);
    assert_eq!(result["input"]["skipped_non_fixture"], 1);
    assert!(result.get("summary").is_some());

    let records = scored_lines(&out.join("scored.jsonl"));
    assert_eq!(records.len(), FIXTURE_IDS.len() * 2);
    for arm in ["unenriched", "enriched"] {
        let ids: Vec<&str> = records
            .iter()
            .filter(|r| r["arm"] == arm)
            .map(|r| r["features"]["alert_id"].as_str().unwrap())
            .collect();
        assert_eq!(ids.len(), FIXTURE_IDS.len(), "arm {arm}");
        for id in FIXTURE_IDS {
            assert!(ids.contains(&id));
        }
    }
    // The alert-only content hash is arm-independent.
    for id in FIXTURE_IDS {
        let hashes: Vec<&Value> = records
            .iter()
            .filter(|r| r["features"]["alert_id"] == id)
            .map(|r| &r["features"]["content_hash"])
            .collect();
        assert_eq!(hashes[0], hashes[1]);
    }

    let manifest_text = std::fs::read_to_string(out.join("manifest.json")).unwrap();
    let lower = manifest_text.to_lowercase();
    assert!(!lower.contains("api_key"));
    assert!(!lower.contains("token"));
    let manifest: Value = serde_json::from_str(&manifest_text).unwrap();
    assert_eq!(manifest["schema"], "1triage.run-manifest/v1");
    assert_eq!(manifest["status"], "completed");
    assert_eq!(manifest["command"], "eval");
    assert_eq!(manifest["provider"], "mock");
    assert_eq!(manifest["records"]["by_status"]["scored"], 8);
    assert_eq!(manifest["run_records"]["total"], 8);
    assert_eq!(manifest["budget_exhausted"], false);
    assert_eq!(manifest["corpus"]["file_count"], 5);
    assert!(manifest["corpus"]["labels_sha256"].is_string());
    assert!(manifest["pack_sha256"].is_string());
    assert!(manifest["policy_sha256"].is_string());
    assert!(!manifest["models_observed"].as_array().unwrap().is_empty());

    assert!(out.join("analysis.json").is_file());
    assert!(read_json(&out.join("analysis.json"))["schema"].is_string());
    assert!(out.join("report.html").is_file());
    assert!(out.join("charts").is_dir());
}

#[test]
fn resume_scores_nothing_new_when_complete() {
    let root = temp_dir("resume");
    let corpus = corpus(&root);
    let out = root.join("out");
    assert_success(&eval(&root, &corpus, &out, &[]));
    let before = std::fs::read(out.join("scored.jsonl")).unwrap();

    // Re-running without --resume refuses to mix runs.
    let refused = eval(&root, &corpus, &out, &[]);
    assert!(!refused.status.success());

    let output = eval(&root, &corpus, &out, &["--resume"]);
    assert_success(&output);
    let manifest = read_json(&out.join("manifest.json"));
    assert_eq!(manifest["run_records"]["total"], 0);
    assert_eq!(manifest["prior_records"], 8);
    assert_eq!(manifest["records"]["by_status"]["scored"], 8);
    assert_eq!(std::fs::read(out.join("scored.jsonl")).unwrap(), before);
}

#[test]
fn resume_tolerates_truncated_final_line() {
    let root = temp_dir("truncated");
    let corpus = corpus(&root);
    let out = root.join("out");
    assert_success(&eval(&root, &corpus, &out, &[]));
    let path = out.join("scored.jsonl");
    let text = std::fs::read_to_string(&path).unwrap();
    let mut lines: Vec<&str> = text.lines().collect();
    let last = lines.pop().unwrap();
    let mut damaged: String = lines.iter().map(|l| format!("{l}\n")).collect();
    damaged.push_str(&last[..last.len() / 2]);
    std::fs::write(&path, damaged).unwrap();

    let output = eval(&root, &corpus, &out, &["--resume"]);
    assert_success(&output);
    let manifest = read_json(&out.join("manifest.json"));
    assert_eq!(manifest["truncated_lines_discarded"], 1);
    assert_eq!(manifest["run_records"]["total"], 1);
    assert_eq!(manifest["records"]["total"], 8);
    assert_eq!(manifest["records"]["by_status"]["scored"], 8);
    assert_eq!(scored_lines(&path).len(), 8);
}
