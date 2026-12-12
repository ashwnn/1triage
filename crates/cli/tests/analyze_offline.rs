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
