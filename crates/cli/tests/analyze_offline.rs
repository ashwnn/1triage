//! `analyze` reproduces an `eval` run's analysis offline.

mod common;

use common::*;

#[test]
fn offline_analyze_reproduces_eval_analysis() {
    let root = temp_dir("analyze");
    let corpus = corpus(&root);
    let out = root.join("out");
    assert_success(&eval(&root, &corpus, &out, &[]));

    let analyzed = root.join("analyzed");
    let output = run(
        &root,
        &[
            "analyze",
            "--scored",
            out.join("scored.jsonl").to_str().unwrap(),
            "--labels",
            corpus.join("labels.jsonl").to_str().unwrap(),
            "--manifest",
            out.join("manifest.json").to_str().unwrap(),
            "--out",
            analyzed.to_str().unwrap(),
        ],
    );
    assert_success(&output);
    assert_eq!(stdout_json(&output)["schema"], "1triage.eval-result/v3");
    assert_eq!(
        std::fs::read(out.join("analysis.json")).unwrap(),
        std::fs::read(analyzed.join("analysis.json")).unwrap()
    );
    assert!(analyzed.join("report.html").is_file());
}

#[test]
fn manifest_restores_nondefault_settings_and_detects_fact_rule_changes() {
    let root = temp_dir("analyze-provenance");
    let corpus = corpus(&root);
    let out = root.join("out");
    let rules = root.join("rules.yaml");
    std::fs::copy(
        repo_root().join("eval/baselines/deterministic-fact-rules.yaml"),
        &rules,
    )
    .unwrap();
    assert_success(&eval(
        &root,
        &corpus,
        &out,
        &[
            "--split",
            "temporal",
            "--calibration-fraction",
            "0.25",
            "--split-seed",
            "99",
            "--bootstrap",
            "23",
            "--bootstrap-seed",
            "42",
            "--target-recall",
            "0.9",
            "--dedupe",
            "off",
            "--dedupe-window",
            "4m",
            "--uncertainty-confidence",
            "0.3",
            "--fact-rules",
            rules.to_str().unwrap(),
            "--evidence-class",
            "operational",
        ],
    ));
    let manifest = read_json(&out.join("manifest.json"));
    assert!(std::path::Path::new(manifest["fact_rules_path"].as_str().unwrap()).is_absolute());
    assert!(manifest["fact_rules_sha256"].is_string());
    let analyzed = root.join("analyzed");
    let scored = out.join("scored.jsonl");
    let labels = corpus.join("labels.jsonl");
    let manifest_path = out.join("manifest.json");
    let command = [
        "analyze",
        "--scored",
        scored.to_str().unwrap(),
        "--labels",
        labels.to_str().unwrap(),
        "--manifest",
        manifest_path.to_str().unwrap(),
        "--out",
        analyzed.to_str().unwrap(),
    ];
    assert_success(&run(&root, &command));
    assert_eq!(
        std::fs::read(out.join("analysis.json")).unwrap(),
        std::fs::read(analyzed.join("analysis.json")).unwrap()
    );
    let output = run(
        &root,
        &[&command[..], &["--split", "stratified", "--dedupe", "on"]].concat(),
    );
    assert_success(&output);
    let analysis = read_json(&analyzed.join("analysis.json"));
    assert_eq!(analysis["config"]["dedupe"], true);
    assert!(analysis["config"]["overrides"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v == "split"));
    use std::io::Write;
    writeln!(
        std::fs::OpenOptions::new()
            .append(true)
            .open(&rules)
            .unwrap(),
        "\n# changed"
    )
    .unwrap();
    let failed = run(&root, &command);
    assert!(!failed.status.success());
    assert!(String::from_utf8_lossy(&failed.stderr).contains("fact-rules"));
    assert_success(&run(
        &root,
        &[&command[..], &["--allow-fact-rules-change"]].concat(),
    ));
    let changed = read_json(&analyzed.join("analysis.json"));
    assert!(changed["config"]["overrides"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v == "allow_fact_rules_change"));
    assert_ne!(
        changed["config"]["fact_rules_sha256"],
        manifest["fact_rules_sha256"]
    );
}

#[test]
fn reanalysis_restores_latest_resumed_invocation_settings() {
    let root = temp_dir("analyze-resumed-settings");
    let corpus = corpus(&root);
    let out = root.join("out");
    assert_success(&eval(&root, &corpus, &out, &[]));
    assert_success(&eval(
        &root,
        &corpus,
        &out,
        &[
            "--resume",
            "--dedupe",
            "off",
            "--bootstrap",
            "19",
            "--evidence-class",
            "operational",
        ],
    ));
    let manifest = read_json(&out.join("manifest.json"));
    assert_eq!(manifest["evidence_class"], "benchmark");
    assert_eq!(
        manifest["invocations"][1]["provenance"]["evidence_class"],
        "operational"
    );
    let analyzed = root.join("analyzed");
    assert_success(&run(
        &root,
        &[
            "analyze",
            "--scored",
            out.join("scored.jsonl").to_str().unwrap(),
            "--labels",
            corpus.join("labels.jsonl").to_str().unwrap(),
            "--manifest",
            out.join("manifest.json").to_str().unwrap(),
            "--out",
            analyzed.to_str().unwrap(),
        ],
    ));
    assert_eq!(
        std::fs::read(out.join("analysis.json")).unwrap(),
        std::fs::read(analyzed.join("analysis.json")).unwrap()
    );
}
