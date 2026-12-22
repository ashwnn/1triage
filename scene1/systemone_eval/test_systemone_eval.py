"""CPU-only contract and end-to-end tests for ``scene1.systemone_eval``."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from scene1.systemone_eval.__main__ import split_input_rows
from scene1.systemone_eval.compare import compare_runs, effective_records, render_markdown
from scene1.systemone_eval.contract import ContractError, load_question_specs, parse_answer, parse_envelope
from scene1.systemone_eval.convert import convert_captures, load_states, main as convert_main, valid_native_features
from scene1.systemone_eval.fixture import answers_for, fixture_cases, state_for, write_fixture
from scene1.systemone_eval.jsonutil import canonical_json, read_jsonl, write_jsonl
from scene1.systemone_eval.leakage import audit_overlap, audit_training_sources
from scene1.systemone_eval.manifest import validate_dataset_manifest
from scene1.systemone_eval.metrics import binary_calibration, matched_recall_reductions, score_coverage
from scene1.systemone_eval.policy import Parser, PolicySet, compare_values, load_default_policy
from scene1.systemone_eval.split import split_units
from scene1.systemone_eval.state import approximate_content_hash, assess_prompt_injection_state, derive_features, state_alert

ROOT = Path(__file__).resolve().parents[2]
POLICY_PATH = ROOT / "packs/soc-triage/v1/policy.yaml"


def fixture_rows(tmp: Path):
    write_fixture(tmp)
    return (
        list(read_jsonl(tmp / "decisions-systemone.jsonl")),
        list(read_jsonl(tmp / "labels.jsonl")),
        load_states([tmp / "states.jsonl"]),
    )


class ContractTest(unittest.TestCase):
    def test_systemone_dialect_parses_noul_legend_and_index_probabilities(self):
        specs = load_question_specs()
        case = fixture_cases()[0]
        response = {
            "answers": answers_for(case),
            "model": "systemone-test",
            "model_version": "v-test",
            "usage": {"prompt_tokens": 10, "completion_tokens": 3, "cost": 0.0},
        }
        parsed = parse_envelope(response, specs)
        self.assertEqual(parsed.answers["is_malicious"]["probability"], 0.94)
        self.assertNotIn('"noul":', canonical_json(parsed.answers))
        self.assertEqual(parsed.answers["severity"]["label"], "High")
        self.assertEqual(parsed.answers["severity"]["probabilities"]["3"], 1.0)
        self.assertEqual(parsed.model, "systemone-test")
        self.assertEqual(parsed.version, "v-test")
        self.assertEqual(parsed.usage["cost_usd"], 0.0)

    def test_usage_preserves_incomplete_cost_instead_of_zeroing_it(self):
        specs = load_question_specs()
        response = {
            "answers": answers_for(fixture_cases()[0]),
            "usage": {"input_tokens": 10, "output_tokens": 3, "cost_complete": False},
        }
        usage = parse_envelope(response, specs).usage
        self.assertNotIn("cost_usd", usage)
        self.assertFalse(usage["cost_complete"])
        self.assertEqual(usage["unpriced_tokens"], 13)

    def test_missing_or_invalid_answer_is_a_schema_error(self):
        specs = load_question_specs()
        answers = answers_for(fixture_cases()[0])
        response = {"answers": dict(answers)}
        del response["answers"]["needs_human"]
        with self.assertRaisesRegex(ContractError, "needs_human"):
            parse_envelope(response, specs)
        response = {"answers": answers_for(fixture_cases()[0])}
        response["answers"]["is_malicious"] = {"type": "noul", "noul": 1.2}
        with self.assertRaisesRegex(ContractError, "outside"):
            parse_envelope(response, specs)
        bad_choice = {"type": "choice", "choice": "not-an-option", "probabilities": {}}
        with self.assertRaisesRegex(ContractError, "requested option"):
            parse_answer("verdict", bad_choice, specs["verdict"])

    def test_canonical_json_uses_serde_float_exponent_spelling(self):
        self.assertEqual(canonical_json({"v": [1e16, 1e-7, 1234000000000000.0]}), '{"v":[1e16,1e-7,1234000000000000.0]}')
        with self.assertRaises(ValueError):
            canonical_json(float("nan"))

    def test_probabilities_accept_entry_arrays(self):
        answer = parse_answer(
            "verdict",
            {
                "type": "choice",
                "choice": "malicious",
                "probabilities": [
                    {"value": "malicious", "probability": 0.8},
                    {"value": "false_positive", "probability": 0.2},
                ],
            },
            load_question_specs()["verdict"],
        )
        self.assertEqual(answer["probabilities"], {"false_positive": 0.2, "malicious": 0.8})


class StateAndPolicyTest(unittest.TestCase):
    def test_state_features_and_injection_floor(self):
        case = next(row for row in fixture_cases() if row["alert_id"] == "syn-004")
        state = state_for(case, enriched=True)
        guard = assess_prompt_injection_state(state["alerts"][0])
        self.assertTrue(guard["detected"])
        self.assertGreaterEqual(guard["score"], 0.5)
        features, warnings = derive_features(state, alert_id=case["alert_id"], arm="enriched")
        self.assertEqual(features["alert_id"], "syn-004")
        self.assertEqual(features["severity_rank"], 4)
        self.assertEqual(features["source"], "external-benchmark")
        self.assertEqual(features["time"], "2026-01-04T12:00:00Z")
        self.assertTrue(features["guard_detected"])
        self.assertEqual(len(features["facts"]), 2)
        self.assertIn("content_hash_reconstructed_from_state", warnings)

    def test_time_normalization_warning_makes_feature_time_unknown(self):
        case = fixture_cases()[0]
        state = state_for(case, enriched=False)
        state["alerts"][0]["metadata"]["normalization_warnings"] = ["time_missing"]
        features, _ = derive_features(state, alert_id=case["alert_id"], arm="unenriched")
        self.assertIsNone(features["time"])

    def test_fixture_guard_matches_native_regex_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            write_fixture(Path(directory))
            rows = list(read_jsonl(Path(directory) / "states.jsonl"))
            state = next(row["state"] for row in rows if row["alert_id"] == "syn-004" and row["arm"] == "unenriched")
            guard = assess_prompt_injection_state(state_alert(state, "syn-004"))
            self.assertEqual(guard["score"], 0.99)
            self.assertTrue(guard["detected"])
            self.assertEqual(guard["scanned_strings"], 16)
            self.assertFalse(guard["truncated"])
            self.assertEqual(
                [(hit["rule"], hit["match_sha256"], hit["match_len"]) for hit in guard["hits"]],
                [
                    ("instruction_override", "a202ee6e402bb4a0ae16157ab7e1cd7ff08fde9a966cb7ea5caa819a155810b2", 32),
                    ("triage_steering", "4443dcd9d4ed0da7f6477a913bd50d8c2dc9ccc87dcf43ea6b1b35f8795f9b35", 16),
                ],
            )

    def test_fixture_hash_matches_native_statebuilder_digest(self):
        with tempfile.TemporaryDirectory() as directory:
            write_fixture(Path(directory))
            rows = list(read_jsonl(Path(directory) / "states.jsonl"))
            state = next(row["state"] for row in rows if row["alert_id"] == "syn-001" and row["arm"] == "unenriched")
            self.assertEqual(
                approximate_content_hash(state, "syn-001"),
                "fa468c19493332e18f8c4c17e07d85e89ad67c0be0252464a39c3bb0d5c526e8",
            )

    def test_approximate_hash_ignores_identifiers_but_not_content(self):
        case = fixture_cases()[0]
        first = state_for(case, enriched=False)
        twin = json.loads(json.dumps(first))
        changed = json.loads(json.dumps(first))
        twin["alerts"][0]["id"] = "different-id"
        twin["alerts"][0]["time"] = "2026-02-01T00:00:00Z"
        twin["alerts"][0]["tenant_id"] = "other-tenant"
        twin["alerts"][0]["raw_payload_untrusted_data"]["id"] = "volatile"
        changed["alerts"][0]["raw_payload_untrusted_data"]["message"] += " changed"
        self.assertEqual(approximate_content_hash(first), approximate_content_hash(twin))
        self.assertNotEqual(approximate_content_hash(first), approximate_content_hash(changed))

    def test_packaged_policy_evaluates_deterministically_in_shadow_mode(self):
        policy = load_default_policy(POLICY_PATH)
        answers = answers_for(fixture_cases()[0])
        outcome = policy.evaluate(answers, [])
        self.assertEqual(outcome["rule"], "escalate")
        self.assertEqual(outcome["requested_action"], "escalate")
        self.assertEqual(outcome["action"], "annotate")
        self.assertTrue(outcome["shadowed"])
        injected = dict(answers)
        injected["is_prompt_injection"] = {"type": "noul", "probability": 0.8}
        outcome = policy.evaluate(injected, [])
        self.assertEqual(outcome["rule"], "prompt-injection-review")

    def test_policy_expression_comparisons_match_total_type_semantics(self):
        expression = Parser.parse("verdict.false_positive >= 0.95 and severity.score < 1.0")
        self.assertEqual(expression.kind, "and")
        self.assertFalse(compare_values(True, ">", False))
        self.assertFalse(compare_values("x", "==", 1))
        self.assertTrue(compare_values("x", "!=", 1))
        self.assertTrue(compare_values("b", ">", "a"))


class SplitLeakageManifestTest(unittest.TestCase):
    def test_split_links_transitive_group_and_content_duplicates(self):
        rows = [
            {"alert_id": "a", "group": "g1", "content_hash": "same", "review_required": True, "time": "2026-01-01T00:00:00Z"},
            {"alert_id": "b", "group": "g2", "content_hash": "same", "review_required": False, "time": "2026-01-02T00:00:00Z"},
            {"alert_id": "c", "group": "g2", "content_hash": "other", "review_required": False, "time": "2026-01-03T00:00:00Z"},
            {"alert_id": "d", "content_hash": "last", "review_required": True, "time": "2026-01-04T00:00:00Z"},
        ]
        for strategy in ("stratified", "temporal"):
            assignments = split_units(rows, strategy=strategy, seed=1)
            self.assertIsNotNone(assignments)
            self.assertEqual(assignments["a"], assignments["b"])
            self.assertEqual(assignments["b"], assignments["c"])
            self.assertEqual(assignments, split_units(list(reversed(rows)), strategy=strategy, seed=1))

    def test_predefined_conflicts_move_linked_component_to_test(self):
        rows = [
            {"alert_id": "a", "group": "g", "content_hash": "h1", "review_required": True, "split": "calibration"},
            {"alert_id": "b", "group": "g", "content_hash": "h2", "review_required": False, "split": "test"},
            {"alert_id": "c", "content_hash": "h3", "review_required": True, "split": "calibration"},
        ]
        assignments = split_units(rows, strategy="predefined")
        self.assertFalse(assignments["a"])
        self.assertFalse(assignments["b"])
        self.assertTrue(assignments["c"])

    def test_leakage_audit_detects_exact_and_near_without_copying_text(self):
        text = (
            "2026-10-04T15:15:18Z ssh login for admin from 192.0.2.1; "
            "ssh connection closed by remote service after authentication failure"
        )
        near = text.replace("192.0.2.1", "203.0.113.7").replace("15:15:18", "10:41:22")
        report = audit_overlap(
            [{"raw": {"log_window": text}}],
            [{"alert_id": "exact", "raw": {"log_window": text}}, {"alert_id": "near", "raw": {"log_window": near}}],
        )
        self.assertEqual(report["counts"], {"kept": 0, "exact": 1, "near": 1})
        serialized = json.dumps(report)
        self.assertNotIn("ssh login for admin", serialized)
        self.assertNotIn("192.0.2.1", serialized)

    def test_training_source_boundary_flags_eval_only_families(self):
        result = audit_training_sources([
            {"name": "clean", "path": "data/clean.jsonl"},
            {"name": "oracle upstream test", "path": "oracle/test.jsonl"},
            {"name": "secalert", "url": "https://example.test/SecAlertBench"},
        ])
        self.assertFalse(result["passed"])
        self.assertEqual(len(result["violations"]), 2)

    def test_manifest_validation_rejects_row_payload_and_accepts_fixture(self):
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory)
            write_fixture(out)
            manifest = json.loads((out / "dataset-manifest.json").read_text())
            validation = validate_dataset_manifest(manifest)
            self.assertTrue(validation["passed"], validation)
            self.assertTrue((out / "dataset-manifest-validation.json").exists())
            poisoned = json.loads(json.dumps(manifest))
            poisoned["sources"][0]["rows"] = [{"text": "row payload"}]
            validation = validate_dataset_manifest(poisoned)
            self.assertFalse(validation["passed"])
            self.assertTrue(any(error.startswith("row_payload_keys_present") for error in validation["errors"]))
            tampered = json.loads(json.dumps(manifest))
            tampered["row_count"] += 1
            validation = validate_dataset_manifest(tampered)
            self.assertIn("manifest_content_sha256_mismatch", validation["errors"])

    def test_split_input_rows_join_label_truth_to_scored_content_hashes(self):
        rows = split_input_rows(
            [],
            [Path(x) for x in []],
            [],
        )
        self.assertEqual(rows, [])
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            write_jsonl(root / "labels.jsonl", [{"alert_id": "a", "review_required": True, "group": "g"}])
            write_jsonl(root / "scored.jsonl", [{"features": {"alert_id": "a", "content_hash": "hash-a", "time": "2026-01-01T00:00:00Z"}}])
            rows = split_input_rows([], [root / "labels.jsonl"], [root / "scored.jsonl"])
        self.assertEqual(rows[0]["content_hash"], "hash-a")
        self.assertTrue(rows[0]["positive"])
        self.assertEqual(rows[0]["group"], "g")


    def test_cli_validate_manifest_split_and_leakage(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            fixture = root / "fixture"
            converted = fixture / "converted"
            write_fixture(fixture)
            env = dict(os.environ)
            env["PYTHONPATH"] = str(ROOT)
            validate = subprocess.run(
                [sys.executable, "-m", "scene1.systemone_eval", "validate-manifest", "--manifest", str(fixture / "dataset-manifest.json")],
                cwd=ROOT, env=env, text=True, capture_output=True, timeout=30,
            )
            self.assertEqual(validate.returncode, 0, validate.stderr)
            self.assertEqual(convert_main([
                "--decisions", str(fixture / "decisions-systemone.jsonl"),
                "--labels", str(fixture / "labels.jsonl"),
                "--states", str(fixture / "states.jsonl"),
                "--out", str(converted),
                "--arms", "unenriched,enriched",
                "--evidence-class", "synthetic",
            ]), 0)
            split_out = root / "split.json"
            split = subprocess.run(
                [sys.executable, "-m", "scene1.systemone_eval", "split",
                 "--labels", str(fixture / "labels.jsonl"), "--scored", str(converted / "scored.jsonl"),
                 "--out", str(split_out)],
                cwd=ROOT, env=env, text=True, capture_output=True, timeout=30,
            )
            self.assertEqual(split.returncode, 0, split.stderr)
            assignment = json.loads(split_out.read_text())
            self.assertEqual(assignment["summary"]["calibration_alerts"], 6)
            self.assertEqual(assignment["summary"]["test_alerts"], 6)

            write_jsonl(root / "train.jsonl", [{"raw": {"log_window": "alpha beta gamma delta epsilon zeta eta theta iota"}}])
            write_jsonl(root / "eval.jsonl", [{"alert_id": "e", "raw": {"log_window": "alpha beta gamma delta epsilon zeta eta theta iota"}}])
            leakage = subprocess.run(
                [sys.executable, "-m", "scene1.systemone_eval", "leakage",
                 "--training", str(root / "train.jsonl"), "--evaluation", str(root / "eval.jsonl"),
                 "--out", str(root / "overlap.json")],
                cwd=ROOT, env=env, text=True, capture_output=True, timeout=30,
            )
            self.assertEqual(leakage.returncode, 1)
            report = json.loads((root / "overlap.json").read_text())
            self.assertEqual(report["counts"]["exact"], 1)


class MetricsTest(unittest.TestCase):
    def test_binary_calibration_uses_native_ten_bin_boundaries(self):
        result = binary_calibration([(0.0, False), (0.5, True), (1.0, True)])
        self.assertAlmostEqual(result["ece"], 1 / 6)
        self.assertAlmostEqual(result["mce"], 0.5)
        self.assertAlmostEqual(result["brier"], 0.25 / 3)
        self.assertEqual(result["bins"][9]["count"], 1)

    def test_score_coverage_uses_alert_denominator_and_deduplicates(self):
        good = {
            "arm": "unenriched",
            "status": "scored",
            "features": {"alert_id": "a"},
            "raw_answers": {
                "is_malicious": {"type": "noul", "probability": 0.8},
                "needs_human": {"type": "noul", "probability": 0.7},
                "verdict": {"type": "choice", "choice": "malicious", "probabilities": {"benign_authorized": 0.1, "false_positive": 0.1}},
            },
            "model": "local/test",
        }
        error = {"arm": "unenriched", "status": "provider_error", "features": {"alert_id": "b"}, "raw_answers": {}}
        coverage = score_coverage([good, dict(good), error], ["is_malicious", "needs_human", "verdict"])
        arm = coverage["arms"]["unenriched"]
        self.assertEqual(coverage["duplicate_lines"], 1)
        self.assertEqual(arm["alerts"], 2)
        self.assertEqual(arm["scored_fraction"], 0.5)
        self.assertEqual(arm["component_coverage"]["primary"]["fraction"], 0.5)
        self.assertEqual(arm["component_coverage"]["primary"]["fraction_of_scored"], 1.0)

    def test_matched_recall_matches_scene1_frontier_example(self):
        point = {"n_positive": 100, "n_alerts": 200}
        first = {"targets": [point], "test_set_oracle_curve": [
            {"recall": .99, "precision": .75}, {"recall": 1, "precision": .625}]}
        second = {"targets": [point], "test_set_oracle_curve": [{"recall": 1, "precision": .5}]}
        metrics = {"test_missed_review_required": 0}
        recall, reductions = matched_recall_reductions([
            ("first", first, metrics),
            ("second", second, metrics),
        ])
        self.assertEqual(recall, 1)
        self.assertEqual(reductions, {"first": .4, "second": 0})


class ConversionTest(unittest.TestCase):
    def test_fixture_conversion_is_coverage_preserving_and_applies_guard_floor(self):
        with tempfile.TemporaryDirectory() as directory:
            rows, labels, states = fixture_rows(Path(directory))
            records, audit = convert_captures(rows, labels, arms=["unenriched", "enriched"], states=states)
            self.assertEqual(len(records), 24)
            self.assertEqual(audit["missing_outputs"], [{"alert_id": "syn-006", "arm": "enriched"}])
            errors = [record for record in records if record["status"] == "provider_error"]
            self.assertEqual(len(errors), 1)
            self.assertEqual(errors[0]["error_kind"], "missing_output")
            self.assertEqual(errors[0]["features"]["alert_id"], "syn-006")
            self.assertGreater(errors[0]["state_bytes"], 0)
            injected = next(
                record for record in records
                if record["features"]["alert_id"] == "syn-004" and record["arm"] == "unenriched"
            )
            self.assertEqual(injected["raw_answers"]["is_prompt_injection"]["probability"], 0.08)
            self.assertEqual(injected["effective_answers"]["is_prompt_injection"]["probability"], 0.99)
            self.assertEqual(injected["policy"]["rule"], "prompt-injection-review")
            coverage = audit["score_coverage"]["arms"]["enriched"]
            self.assertEqual(coverage["status"]["provider_error"], 1)
            self.assertAlmostEqual(coverage["component_coverage"]["primary"]["fraction"], 11 / 12)
            self.assertEqual(audit["feature_provenance"], {"derived_from_state": 24})
            self.assertEqual(audit["usage_cost"]["cost_incomplete_rows"], 1)
            self.assertEqual(audit["usage_cost"]["cost_reported_rows"], 22)
            unenriched = next(
                record for record in records
                if record["features"]["alert_id"] == "syn-001" and record["arm"] == "unenriched"
            )
            self.assertEqual(unenriched["features"]["source"], "generic")
            self.assertEqual(len(unenriched["features"]["facts"]), 2)

    def test_malformed_answer_becomes_provider_error_not_partial_score(self):
        with tempfile.TemporaryDirectory() as directory:
            rows, labels, states = fixture_rows(Path(directory))
            row = next(item for item in rows if item["alert_id"] == "syn-001" and item["arm"] == "unenriched")
            del row["response"]["answers"]["verdict"]
            label = [item for item in labels if item["alert_id"] == "syn-001"]
            records, audit = convert_captures([row], label, arms=["unenriched"], states=states)
            self.assertEqual(len(records), 1)
            self.assertEqual(records[0]["status"], "provider_error")
            self.assertEqual(records[0]["error_kind"], "schema")
            self.assertEqual(records[0]["raw_answers"], {})
            self.assertIn("verdict", records[0]["error"])
            self.assertEqual(audit["score_coverage"]["arms"]["unenriched"]["scored_fraction"], 0.0)

    def test_missing_outputs_are_synthesized_for_every_expected_arm(self):
        labels = [
            {"alert_id": "a", "review_required": True},
            {"alert_id": "b", "review_required": False},
        ]
        records, audit = convert_captures([], labels, arms=["unenriched", "enriched"])
        self.assertEqual(len(records), 4)
        self.assertTrue(all(record["status"] == "provider_error" for record in records))
        self.assertEqual(len(audit["missing_outputs"]), 4)
        self.assertTrue(all(record["policy"]["requested_action"] == "escalate" for record in records))

    def test_unenriched_policy_does_not_use_backfilled_enriched_facts(self):
        with tempfile.TemporaryDirectory() as directory:
            rows, labels, states = fixture_rows(Path(directory))
            row_pair = [
                row for row in rows
                if row["alert_id"] == "syn-007" and row["arm"] in {"unenriched", "enriched"}
            ]
            label = [item for item in labels if item["alert_id"] == "syn-007"]
            policy = PolicySet({
                "shadow_mode": False,
                "default_action": "annotate",
                "policies": [{"name": "fact-escalate", "when": "intel.known_good == true", "action": "escalate"}],
            })
            records, _ = convert_captures(row_pair, label, arms=["unenriched", "enriched"], states=states, policy=policy)
            unenriched = next(record for record in records if record["arm"] == "unenriched")
            enriched = next(record for record in records if record["arm"] == "enriched")
            self.assertTrue(unenriched["features"]["facts"])
            self.assertEqual(unenriched["policy"]["requested_action"], "annotate")
            self.assertEqual(enriched["policy"]["requested_action"], "escalate")

    def test_exact_native_features_are_validated_and_preserved(self):
        with tempfile.TemporaryDirectory() as directory:
            rows, labels, states = fixture_rows(Path(directory))
            row = next(item for item in rows if item["alert_id"] == "syn-001" and item["arm"] == "unenriched")
            state = states[("syn-001", "unenriched")]
            features, _ = derive_features(state, alert_id="syn-001", arm="unenriched", source_name="exact-ingest")
            features["content_hash"] = "exact-content-hash"
            self.assertIsNotNone(valid_native_features(features, "syn-001"))
            row["native_features"] = features
            label = [item for item in labels if item["alert_id"] == "syn-001"]
            records, audit = convert_captures([row], label, arms=["unenriched"], states=states)
            self.assertEqual(records[0]["features"]["source"], "exact-ingest")
            self.assertEqual(records[0]["features"]["content_hash"], "exact-content-hash")
            self.assertEqual(audit["feature_provenance"], {"native_features": 1})
            invalid = dict(features)
            invalid["facts"] = [{"source": "x", "entity": "e", "key": "k"}]
            self.assertIsNone(valid_native_features(invalid, "syn-001"))

    def test_fallback_model_version_is_used_when_response_omits_one(self):
        with tempfile.TemporaryDirectory() as directory:
            rows, labels, states = fixture_rows(Path(directory))
            row = next(item for item in rows if item["alert_id"] == "syn-001" and item["arm"] == "unenriched")
            row["response"].pop("model_version")
            row["response"].pop("model")
            label = [item for item in labels if item["alert_id"] == "syn-001"]
            records, _ = convert_captures(
                [row], label, arms=["unenriched"], states=states,
                fallback_model="fallback-model", fallback_version="fallback-version",
            )
            self.assertEqual(records[0]["model"], "local/fallback-model@fallback-version")

    def test_skipped_rows_have_no_policy_like_native_unscored_records(self):
        with tempfile.TemporaryDirectory() as directory:
            rows, labels, states = fixture_rows(Path(directory))
            row = next(item for item in rows if item["alert_id"] == "syn-001" and item["arm"] == "unenriched")
            row["status"] = "skipped"
            label = [item for item in labels if item["alert_id"] == "syn-001"]
            records, _ = convert_captures([row], label, arms=["unenriched"], states=states)
            self.assertEqual(records[0]["status"], "skipped")
            self.assertIsNone(records[0]["policy"])

    def test_conversion_refuses_nonempty_output_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            fixture = root / "fixture"
            converted = fixture / "converted"
            write_fixture(fixture)
            args = [
                "--decisions", str(fixture / "decisions-systemone.jsonl"),
                "--labels", str(fixture / "labels.jsonl"),
                "--states", str(fixture / "states.jsonl"),
                "--out", str(converted),
                "--arms", "unenriched,enriched",
                "--evidence-class", "synthetic",
            ]
            self.assertEqual(convert_main(args), 0)
            self.assertEqual(convert_main(args), 2)

    def test_out_of_scope_captured_arm_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            rows, labels, states = fixture_rows(Path(directory))
            with self.assertRaisesRegex(ValueError, "outside the requested --arms"):
                convert_captures(rows, labels, arms=["unenriched"], states=states)

    def test_invalid_captured_arm_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            rows, labels, states = fixture_rows(Path(directory))
            rows[0]["arm"] = "enrichment-v2"
            with self.assertRaisesRegex(ValueError, "invalid or missing arm labels"):
                convert_captures(rows, labels, arms=["unenriched", "enriched"], states=states)

    def test_missing_captured_arm_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            rows, labels, states = fixture_rows(Path(directory))
            rows[0].pop("arm")
            with self.assertRaisesRegex(ValueError, "invalid or missing arm labels"):
                convert_captures(rows, labels, arms=["unenriched", "enriched"], states=states)

    def test_duplicate_labels_are_rejected_before_conversion(self):
        with tempfile.TemporaryDirectory() as directory:
            rows, labels, states = fixture_rows(Path(directory))
            labels.append(dict(labels[0]))
            with self.assertRaisesRegex(ValueError, "duplicate alert_id"):
                convert_captures(rows, labels, arms=["unenriched", "enriched"], states=states)

    def test_unlabelled_captured_alert_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            rows, labels, states = fixture_rows(Path(directory))
            rows[0]["alert_id"] = "not-in-labels"
            rows[1]["alert_id"] = "not-in-labels"
            with self.assertRaisesRegex(ValueError, "outside the label denominator"):
                convert_captures(rows, labels, arms=["unenriched", "enriched"], states=states)

    def test_effective_records_prefers_scored_then_latest(self):
        base = {"features": {"alert_id": "a"}, "arm": "unenriched", "status": "skipped"}
        scored = dict(base, status="scored")
        error = dict(base, status="provider_error")
        self.assertEqual(effective_records([base, scored, error])[0]["status"], "scored")
        self.assertEqual(effective_records([base, error])[0]["status"], "provider_error")


class EndToEndTest(unittest.TestCase):
    def test_fixture_convert_native_analyze_and_compare_on_cpu(self):
        binary = ROOT / "target/debug/1triage"
        if not binary.exists():
            binary = ROOT / "target/release/1triage"
        if not binary.exists() or not os.access(binary, os.X_OK):
            self.skipTest("native 1triage binary has not been built")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            fixture = root / "fixture"
            converted = fixture / "converted"
            write_fixture(fixture)
            code = convert_main([
                "--decisions", str(fixture / "decisions-systemone.jsonl"),
                "--labels", str(fixture / "labels.jsonl"),
                "--states", str(fixture / "states.jsonl"),
                "--out", str(converted),
                "--arms", "unenriched,enriched",
                "--model", "systemone-synthetic-oracle",
                "--evidence-class", "synthetic",
            ])
            self.assertEqual(code, 0)
            completed = subprocess.run(
                [
                    str(binary), "analyze",
                    "--scored", str(converted / "scored.jsonl"),
                    "--labels", str(converted / "labels.jsonl"),
                    "--manifest", str(converted / "manifest.json"),
                    "--out", str(converted),
                ],
                text=True,
                capture_output=True,
                timeout=120,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr + completed.stdout)
            manifest = json.loads((converted / "manifest.json").read_text())
            invocation_arguments = manifest["invocations"][-1]["arguments"]
            self.assertEqual(invocation_arguments["split_seed"], 20261212)
            self.assertEqual(invocation_arguments["split_repeats"], 0)
            self.assertEqual(invocation_arguments["dedupe_window"], "15m")
            self.assertIsNotNone(manifest["fact_rules_sha256"])
            analysis = json.loads((converted / "analysis.json").read_text())
            self.assertEqual(analysis["config"]["fact_rules_sha256"], manifest["fact_rules_sha256"])
            self.assertEqual(analysis["data_quality"]["labels_without_records"], 0)
            self.assertEqual(analysis["split"]["calibration_alerts"], 6)
            self.assertEqual(analysis["split"]["test_alerts"], 6)
            self.assertEqual(analysis["runtime"]["enriched"]["errors_by_kind"], {"missing_output": 1})

            comparison = compare_runs(
                [("systemone", converted), ("systemone-copy", converted)],
                required_questions=load_question_specs().keys(),
            )
            self.assertTrue(comparison["fairness"]["passed"], comparison["fairness"])
            self.assertIn("model", comparison["systems"]["systemone"]["summaries"])

            evidence_mismatch = root / "evidence-mismatch"
            shutil.copytree(converted, evidence_mismatch)
            mismatched_manifest = json.loads((evidence_mismatch / "manifest.json").read_text())
            mismatched_manifest["evidence_class"] = "benchmark"
            (evidence_mismatch / "manifest.json").write_text(json.dumps(mismatched_manifest), encoding="utf-8")
            unfair = compare_runs(
                [("systemone", converted), ("mismatch", evidence_mismatch)],
                required_questions=load_question_specs().keys(),
            )
            self.assertFalse(unfair["fairness"]["passed"])
            self.assertTrue(any(error.startswith("evidence_class_differs") for error in unfair["fairness"]["errors"]))

            input_mismatch = root / "input-mismatch"
            shutil.copytree(converted, input_mismatch)
            tampered = list(read_jsonl(input_mismatch / "scored.jsonl"))
            tampered[0]["features"]["content_hash"] = "0" * 64
            write_jsonl(input_mismatch / "scored.jsonl", tampered)
            input_unfair = compare_runs(
                [("systemone", converted), ("tampered", input_mismatch)],
                required_questions=load_question_specs().keys(),
            )
            self.assertFalse(input_unfair["fairness"]["passed"])
            self.assertTrue(any(error.startswith("input_fingerprint_differs") for error in input_unfair["fairness"]["errors"]))

            markdown = render_markdown(comparison)
            self.assertIn("Fairness: **PASS**", markdown)
            self.assertIn("systemone", markdown)


if __name__ == "__main__":
    unittest.main()
