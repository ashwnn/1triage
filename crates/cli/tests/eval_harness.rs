//! End-to-end tests of resumable `eval` scoring with the mock provider.

mod common;

use common::*;
use serde_json::Value;

#[allow(dead_code)]
#[path = "../build.rs"]
mod build_script;

#[test]
fn invalid_analysis_and_gate_ranges_fail_before_scoring() {
    let root = temp_dir("invalid-analysis-ranges");
    let corpus = corpus(&root);
    for (flag, value) in [
        ("--calibration-fraction", "0"),
        ("--calibration-fraction", "1"),
        ("--calibration-fraction", "NaN"),
        ("--uncertainty-confidence", "1.1"),
        ("--uncertainty-confidence", "NaN"),
        ("--target-recall", "1.01"),
        ("--min-recall", "-0.1"),
        ("--min-delta-lower", "-1.1"),
        ("--min-delta-lower", "1.1"),
        ("--max-error-rate", "1.1"),
        ("--min-verdict-accuracy", "-0.1"),
        ("--min-injection-recall", "1.1"),
        ("--min-coverage", "NaN"),
    ] {
        let out = root.join("out");
        let output = eval(&root, &corpus, &out, &[flag, value]);
        assert!(
            !output.status.success(),
            "{flag}={value} unexpectedly passed"
        );
        assert!(
            String::from_utf8_lossy(&output.stderr).contains(flag),
            "{flag}={value}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(!out.exists(), "invalid flag created output");
    }
    let out = root.join("valid");
    let valid = eval(
        &root,
        &corpus,
        &out,
        &[
            "--limit",
            "1",
            "--uncertainty-confidence",
            "0",
            "--min-delta-lower",
            "-1",
        ],
    );
    assert!(matches!(valid.status.code(), Some(0 | 2)));
    assert!(out.join("analysis.json").exists());
}

#[test]
fn reservations_charge_errors_and_write_run_ids() {
    let root = temp_dir("reservation");
    let corpus = corpus(&root);
    let out = root.join("out");
    let config = root.join("local.yaml");
    std::fs::write(&config, "providers:\n  adapters:\n    local:\n      type: local\n      endpoint: http://127.0.0.1:1/decide\n      model: local\n      timeout: 100ms\n").unwrap();
    let output = eval(
        &root,
        &corpus,
        &out,
        &[
            "--config",
            config.to_str().unwrap(),
            "--limit",
            "1",
            "--arms",
            "unenriched,enriched",
            "--max-cost-usd",
            "1",
            "--assumed-usd-per-mtok",
            "1",
        ],
    );
    assert_success(&output);
    let manifest = read_json(&out.join("manifest.json"));
    let records = scored_lines(&out.join("scored.jsonl"));
    assert_eq!(records.len(), 2);
    let mut total = 0.0;
    for record in &records {
        assert_eq!(record["status"], "provider_error");
        assert_eq!(record["run_id"], manifest["run_id"]);
        let expected = (record["state_bytes"].as_u64().unwrap() as f64 / 3.5 + 64.0) / 1_000_000.0;
        let charged = record["charged_usd"].as_f64().unwrap();
        assert!((charged - expected).abs() < 1e-12);
        total += charged;
    }
    assert!((manifest["run_cost_usd"].as_f64().unwrap() - total).abs() < 1e-12);
}

#[test]
fn remote_provider_requires_positive_assumed_price_for_limit() {
    let root = temp_dir("remote-zero-price");
    let corpus = corpus(&root);
    let out = root.join("out");
    let config = root.join("remote.yaml");
    std::fs::write(&config, "providers:\n  adapters:\n    remote:\n      type: logprob\n      base_url: https://example.invalid/v1\n      model: remote\n").unwrap();
    let output = eval(
        &root,
        &corpus,
        &out,
        &[
            "--config",
            config.to_str().unwrap(),
            "--max-cost-usd",
            "1",
            "--assumed-usd-per-mtok",
            "0",
        ],
    );
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("--assumed-usd-per-mtok must be positive")
    );
}

#[test]
fn budget_exhaustion_enables_coverage_gate_automatically() {
    let root = temp_dir("budget-coverage");
    let corpus = corpus(&root);
    let out = root.join("out");
    let output = eval(&root, &corpus, &out, &["--max-cost-usd", "0"]);
    assert_eq!(output.status.code(), Some(2));
    let result = stdout_json(&output);
    assert_eq!(result["quality_gates"]["passed"], false);
    assert!(result["quality_gates"]["failures"]
        .to_string()
        .contains("coverage: 4 alerts unscored"));
}

#[test]
fn explicit_coverage_gate_fails_on_provider_errors() {
    let root = temp_dir("error-coverage");
    let corpus = corpus(&root);
    let out = root.join("out");
    let config = root.join("local.yaml");
    std::fs::write(&config, "providers:\n  adapters:\n    local:\n      type: local\n      endpoint: http://127.0.0.1:1/decide\n      model: local\n      timeout: 100ms\n").unwrap();
    let output = eval(
        &root,
        &corpus,
        &out,
        &[
            "--config",
            config.to_str().unwrap(),
            "--limit",
            "2",
            "--min-coverage",
            "1",
        ],
    );
    assert_eq!(output.status.code(), Some(2));
    assert!(stdout_json(&output)["quality_gates"]["failures"]
        .to_string()
        .contains("coverage: 2 alerts unscored"));
}

#[test]
fn rejected_label_counts_reach_analysis_and_report() {
    let root = temp_dir("label-quality");
    let corpus = corpus(&root);
    let labels = corpus.join("labels.jsonl");
    let mut file = std::fs::OpenOptions::new()
        .append(true)
        .open(&labels)
        .unwrap();
    use std::io::Write;
    writeln!(
        file,
        "{{\"alert_id\":\"eval-001\",\"review_required\":true}}"
    )
    .unwrap();
    writeln!(file, "{{\"schema\":\"1triage.disposition/v1\",\"alert_id\":\"conflict\",\"disposition\":\"incident\",\"review_required\":false}}").unwrap();
    writeln!(file, "not json").unwrap();
    drop(file);
    let out = root.join("out");
    assert_success(&eval(&root, &corpus, &out, &[]));
    let quality = &read_json(&out.join("analysis.json"))["data_quality"];
    assert_eq!(quality["labels_rejected"], 4);
    assert_eq!(quality["duplicate_label_ids"], 1);
    assert_eq!(quality["contradictory_labels"], 1);
    let html = std::fs::read_to_string(out.join("report.html")).unwrap();
    assert!(html.contains("Rejected label rows</td><td>4</td>"));
    assert!(html.contains("Duplicate label IDs</td><td>1</td>"));
    assert!(html.contains("Contradictory label rows</td><td>1</td>"));
}

#[test]
fn configured_mock_is_reported_and_unknown_sections_warn() {
    let root = temp_dir("configured-mock");
    let corpus = corpus(&root);
    let out = root.join("out");
    let config = root.join("config.yaml");
    std::fs::write(
        &config,
        "providers:\n  adapters:\n    named:\n      type: mock\nunknown_section: {}\n",
    )
    .unwrap();
    let output = eval(
        &root,
        &corpus,
        &out,
        &["--config", config.to_str().unwrap()],
    );
    assert_success(&output);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("mock provider: pipeline regression evidence only"));
    assert!(stderr.contains("unknown_section"));
    assert_eq!(read_json(&out.join("manifest.json"))["provider"], "mock");
    let html = std::fs::read_to_string(out.join("report.html")).unwrap();
    assert!(html.contains("Mock provider: pipeline regression evidence only"));
}

#[test]
fn fallback_to_mock_is_reported_even_when_default_is_real() {
    let root = temp_dir("fallback-mock");
    let corpus = corpus(&root);
    let out = root.join("out");
    let config = root.join("config.yaml");
    std::fs::write(&config, "providers:\n  adapters:\n    local:\n      type: local\n      endpoint: http://127.0.0.1:1/decide\n      model: real\n      timeout: 100ms\n    fallback:\n      type: mock\n  routing:\n    default: local\n    fallback_chain: [fallback]\n").unwrap();
    let output = eval(
        &root,
        &corpus,
        &out,
        &["--config", config.to_str().unwrap()],
    );
    assert_success(&output);
    assert!(String::from_utf8_lossy(&output.stderr)
        .contains("mock provider: pipeline regression evidence only"));
    assert_eq!(read_json(&out.join("manifest.json"))["provider"], "mock");
    assert!(std::fs::read_to_string(out.join("report.html"))
        .unwrap()
        .contains("Mock provider: pipeline regression evidence only"));
}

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
    let expected = std::process::Command::new("git")
        .arg("-C")
        .arg(repo_root())
        .args(["rev-parse", "HEAD"])
        .output();
    if let Some(output) = expected.ok().filter(|output| output.status.success()) {
        assert_eq!(
            manifest["binary_commit"],
            String::from_utf8(output.stdout).unwrap().trim()
        );
    }
    assert!(!manifest["binary_commit"].as_str().unwrap().is_empty());
    assert_eq!(manifest["workdir_git_commit"], Value::Null);
    assert!(manifest["binary_dirty"].is_boolean() || manifest["binary_dirty"].is_null());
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
fn resume_rejects_changed_pinned_inputs_and_scoring_uses_configured_tenant() {
    let root = temp_dir("resume-pinned-enrichment");
    let corpus = corpus(&root);
    let out = root.join("out");
    std::fs::write(
        root.join("context.json"),
        r#"{"captured_at":"2026-01-01T00:00:00Z","records":[
          {"kind":"egress","entity_type":"ip","entity":"10.20.4.123","tenant":"custom-tenant","corporate_egress":true}
        ]}"#,
    ).unwrap();
    std::fs::write(root.join("kev.json"), r#"{"vulnerabilities":[]}"#).unwrap();
    std::fs::write(
        root.join("config.yaml"),
        r#"
tenancy:
  default_tenant: custom-tenant
providers:
  adapters:
    mock:
      type: mock
enrichment:
  mode: frozen
  context_snapshot: context.json
  kev:
    path: kev.json
    captured_at: "2026-01-01T00:00:00Z"
"#,
    )
    .unwrap();
    let config = ["--config", "config.yaml"];
    assert_success(&eval(&root, &corpus, &out, &config));
    assert!(scored_lines(&out.join("scored.jsonl")).iter().any(|row| {
        row["arm"] == "enriched"
            && row["features"]["facts"]
                .as_array()
                .unwrap()
                .iter()
                .any(|fact| {
                    fact["source"] == "custom_csv"
                        && fact["key"] == "corporate_egress"
                        && fact["value"] == true
                })
    }));
    let manifest = read_json(&out.join("manifest.json"));
    for (file, key) in [("context.json", "context_snapshot"), ("kev.json", "kev")] {
        let path = root.join(file);
        let original = std::fs::read_to_string(&path).unwrap();
        assert_eq!(
            manifest["enrichment_sha256"][key],
            triage_core::sha256_hex(original.as_bytes())
        );
        std::fs::write(&path, format!("{original}\n")).unwrap();
        let result = eval(
            &root,
            &corpus,
            &out,
            &["--config", "config.yaml", "--resume"],
        );
        assert!(!result.status.success());
        assert!(String::from_utf8_lossy(&result.stderr)
            .contains("resume provenance mismatch: enrichment_sha256"));
        std::fs::write(path, original).unwrap();
    }
    assert_success(&eval(
        &root,
        &corpus,
        &out,
        &["--config", "config.yaml", "--resume"],
    ));
}

#[test]
fn legacy_enrichment_configuration_loads_with_migration_warning() {
    let root = temp_dir("legacy-enrichment");
    let corpus = corpus(&root);
    let out = root.join("out");
    std::fs::write(
        root.join("config.yaml"),
        r#"
providers:
  adapters:
    mock:
      type: mock
enrichment:
  enabled: true
  concurrency: 2
  fail_open: true
  tiers: {tier0_always: true}
  cache: {backend: storage}
  egress: {block_private_ips: true}
  providers:
    own-history:
      type: internal_history
      enabled: true
"#,
    )
    .unwrap();
    let result = eval(&root, &corpus, &out, &["--config", "config.yaml"]);
    assert_success(&result);
    assert!(String::from_utf8_lossy(&result.stderr)
        .contains("legacy enrichment configuration is ignored; using local mode"));
}

#[test]
fn resume_filters_selection_and_preserves_provenance_and_recorded_costs() {
    let root = temp_dir("resume-selection");
    let corpus = corpus(&root);
    let out = root.join("out");
    assert_success(&eval(&root, &corpus, &out, &[]));
    let first = read_json(&out.join("manifest.json"));
    let path = out.join("scored.jsonl");
    let mut records = scored_lines(&path);
    for record in &mut records {
        record["charged_usd"] = serde_json::json!(0.125);
    }
    let data = records
        .iter()
        .map(|r| format!("{}\n", r))
        .collect::<String>();
    std::fs::write(&path, data).unwrap();
    let resumed = eval(
        &root,
        &corpus,
        &out,
        &[
            "--resume",
            "--resume-force",
            "--limit",
            "2",
            "--arms",
            "enriched",
            "--assumed-usd-per-mtok",
            "999",
        ],
    );
    assert_success(&resumed);
    assert_eq!(
        stdout_json(&resumed)["run"]["arms"],
        serde_json::json!(["enriched"])
    );
    let manifest = read_json(&out.join("manifest.json"));
    assert_eq!(manifest["records"]["total"], 2);
    assert_eq!(manifest["prior_records"], 2);
    assert_eq!(manifest["prior_cost_usd"], 1.0);
    assert_eq!(manifest["arms"], first["arms"]);
    assert_eq!(manifest["arguments"], first["arguments"]);
    assert_eq!(manifest["git"], first["git"]);
    assert_eq!(manifest["started_at"], first["started_at"]);
    assert_eq!(manifest["invocations"].as_array().unwrap().len(), 2);
    assert_eq!(manifest["invocations"][0]["run_id"], first["run_id"]);
    assert_eq!(manifest["invocations"][1]["run_id"], manifest["run_id"]);
    assert_eq!(manifest["invocations"][1]["arguments"]["arms"], "enriched");
    assert_eq!(manifest["invocations"][1]["records"]["total"], 0);
    assert!(manifest["invocations"][1]["finished_at"].is_string());
    let analysis = read_json(&out.join("analysis.json"));
    assert_eq!(analysis["data_quality"]["records"], 2);
    let offline = root.join("offline");
    let scored_path = out.join("scored.jsonl");
    let labels_path = corpus.join("labels.jsonl");
    let manifest_path = out.join("manifest.json");
    let analyzed = run(
        &root,
        &[
            "analyze",
            "--scored",
            scored_path.to_str().unwrap(),
            "--labels",
            labels_path.to_str().unwrap(),
            "--manifest",
            manifest_path.to_str().unwrap(),
            "--out",
            offline.to_str().unwrap(),
        ],
    );
    assert_success(&analyzed);
    assert_eq!(
        std::fs::read(out.join("analysis.json")).unwrap(),
        std::fs::read(offline.join("analysis.json")).unwrap()
    );
}

#[test]
fn resume_preserves_legacy_manifest_as_first_invocation() {
    let root = temp_dir("resume-legacy-invocation");
    let corpus = corpus(&root);
    let out = root.join("out");
    assert_success(&eval(&root, &corpus, &out, &["--limit", "2"]));
    let path = out.join("manifest.json");
    let mut old = read_json(&path);
    let old_run_id = old["run_id"].clone();
    old.as_object_mut().unwrap().remove("invocations");
    std::fs::write(&path, serde_json::to_vec(&old).unwrap()).unwrap();
    assert_success(&eval(&root, &corpus, &out, &["--resume", "--limit", "2"]));
    let manifest = read_json(&path);
    assert_eq!(manifest["invocations"].as_array().unwrap().len(), 2);
    assert_eq!(manifest["invocations"][0]["run_id"], old_run_id);
    assert_eq!(manifest["invocations"][0]["records"]["total"], 4);
}

#[test]
fn forced_resume_preserves_original_provider_provenance_but_reports_current_mock() {
    let root = temp_dir("resume-provider-provenance");
    let corpus = corpus(&root);
    let out = root.join("out");
    let config = root.join("local.yaml");
    std::fs::write(&config, "providers:\n  adapters:\n    local:\n      type: local\n      endpoint: http://127.0.0.1:1/decide\n      model: local\n      timeout: 100ms\n").unwrap();
    assert_success(&eval(
        &root,
        &corpus,
        &out,
        &["--config", config.to_str().unwrap(), "--limit", "1"],
    ));
    assert_eq!(
        read_json(&out.join("manifest.json"))["provider"],
        "configured"
    );
    let output = eval(
        &root,
        &corpus,
        &out,
        &["--resume", "--resume-force", "--limit", "1"],
    );
    assert_success(&output);
    assert_eq!(stdout_json(&output)["run"]["provider"], "mock");
    let manifest = read_json(&out.join("manifest.json"));
    assert_eq!(manifest["provider"], "configured");
    assert_eq!(manifest["invocations"][1]["provenance"]["provider"], "mock");
    let scored = out.join("scored.jsonl");
    let labels = corpus.join("labels.jsonl");
    let path = out.join("manifest.json");
    let offline = root.join("offline");
    let analyzed = run(
        &root,
        &[
            "analyze",
            "--scored",
            scored.to_str().unwrap(),
            "--labels",
            labels.to_str().unwrap(),
            "--manifest",
            path.to_str().unwrap(),
            "--out",
            offline.to_str().unwrap(),
        ],
    );
    assert_success(&analyzed);
    assert!(std::fs::read_to_string(offline.join("report.html"))
        .unwrap()
        .contains("Mock provider: pipeline regression evidence only"));
}

#[test]
fn resume_recovers_interrupted_invocation_counts_and_charges() {
    let root = temp_dir("resume-interrupted-invocation");
    let corpus = corpus(&root);
    let out = root.join("out");
    assert_success(&eval(&root, &corpus, &out, &["--limit", "1"]));
    let manifest_path = out.join("manifest.json");
    let mut manifest = read_json(&manifest_path);
    manifest["status"] = serde_json::json!("running");
    manifest["invocations"][0]["finished_at"] = Value::Null;
    manifest["invocations"][0]["records"]["total"] = serde_json::json!(0);
    manifest["invocations"][0]["run_cost_usd"] = serde_json::json!(0.0);
    std::fs::write(&manifest_path, serde_json::to_vec(&manifest).unwrap()).unwrap();
    let records_path = out.join("scored.jsonl");
    let mut records = scored_lines(&records_path);
    for record in &mut records {
        record["charged_usd"] = serde_json::json!(0.25);
    }
    std::fs::write(
        &records_path,
        records
            .iter()
            .map(|r| format!("{}\n", r))
            .collect::<String>(),
    )
    .unwrap();
    assert_success(&eval(&root, &corpus, &out, &["--resume", "--limit", "1"]));
    let resumed = read_json(&manifest_path);
    assert_eq!(resumed["invocations"][0]["records"]["total"], 2);
    assert_eq!(resumed["invocations"][0]["run_cost_usd"], 0.5);
    assert_eq!(resumed["invocations"][0]["finished_at"], Value::Null);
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

#[test]
fn resume_checks_provenance_and_force_records_old_and_new() {
    let root = temp_dir("resume-provenance");
    let corpus = corpus(&root);
    let out = root.join("out");
    assert_success(&eval(&root, &corpus, &out, &["--sample", "2"]));
    let manifest_path = out.join("manifest.json");
    let original = read_json(&manifest_path);
    for (field, pointer, replacement) in [
        (
            "config_sha256",
            "/config_sha256",
            serde_json::json!("different"),
        ),
        (
            "corpus_sha256",
            "/corpus/sha256",
            serde_json::json!("different"),
        ),
        (
            "pack_sha256",
            "/pack_sha256",
            serde_json::json!("different"),
        ),
        (
            "policy_sha256",
            "/policy_sha256",
            serde_json::json!("different"),
        ),
        ("arms", "/arms", serde_json::json!(["enriched"])),
        ("source", "/source", serde_json::json!("wazuh")),
    ] {
        let mut tampered = original.clone();
        *tampered.pointer_mut(pointer).unwrap() = replacement;
        std::fs::write(&manifest_path, serde_json::to_vec(&tampered).unwrap()).unwrap();
        let output = eval(&root, &corpus, &out, &["--resume", "--limit", "4"]);
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains(field));
        assert_eq!(read_json(&manifest_path), tampered);
    }
    let mut tampered = original.clone();
    tampered["config_sha256"] = serde_json::json!("different");
    std::fs::write(&manifest_path, serde_json::to_vec(&tampered).unwrap()).unwrap();
    let output = eval(
        &root,
        &corpus,
        &out,
        &["--resume", "--resume-force", "--limit", "4"],
    );
    assert_success(&output);
    let manifest = read_json(&manifest_path);
    assert_eq!(manifest["resume_forced"], true);
    assert_eq!(
        manifest["resume_provenance"]["old"]["config_sha256"],
        "different"
    );
    assert_eq!(
        manifest["resume_provenance"]["new"]["config_sha256"],
        Value::Null
    );
    assert_eq!(manifest["run_records"]["total"], 4);
}

#[test]
fn dedupe_and_split_repeat_flags_are_applied() {
    let root = temp_dir("split-sensitivity");
    let corpus = corpus(&root);
    let out = root.join("out");
    let output = eval(
        &root,
        &corpus,
        &out,
        &[
            "--dedupe",
            "off",
            "--split-repeats",
            "2",
            "--bootstrap",
            "10",
        ],
    );
    assert_success(&output);
    let analysis = read_json(&out.join("analysis.json"));
    assert_eq!(analysis["config"]["dedupe"], false);
    assert_eq!(analysis["split_robustness"]["repeats"], 2);
    assert!(analysis["exploratory"].get("pipeline[no_dedupe]").is_none());
    let html = std::fs::read_to_string(out.join("report.html")).unwrap();
    assert!(html.contains("Deduplication: off"));
    assert!(html.contains("Split robustness"));
    assert!(html.contains("unclustered Wilson"));
    assert!(html.contains("conditional on comparator selection"));
}
