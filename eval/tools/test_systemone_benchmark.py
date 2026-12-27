#!/usr/bin/env python3
"""Unit tests for the SystemOne native benchmark harness scripts."""
import hashlib
import importlib.util
import json
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TOOLS = ROOT / "eval/tools"
PACK_SHA256 = hashlib.sha256((ROOT / "packs/soc-triage/v1/pack.yaml").read_bytes()).hexdigest()


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


compare_tool = load_module("compare_systemone_runs", TOOLS / "compare_systemone_runs.py")
mock_server = load_module("mock_systemone_server", TOOLS / "mock_systemone_server.py")
artifact_digest = load_module(
    "artifact_digest", ROOT / "scene1/systemone/artifact_digest.py"
)


def run_script(script: str, *args: str, cwd: Path = ROOT) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(TOOLS / script), *args],
        cwd=cwd,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )


def pack_question_names() -> list[str]:
    return compare_tool.load_pack_questions(ROOT / "packs/soc-triage/v1/pack.yaml")


def answer_for(name: str) -> dict:
    if name in {"is_malicious", "needs_human", "is_prompt_injection", "needs_more_context"}:
        return {"type": "noul", "noul": 0.5}
    if name in {"verdict", "attack_tactic"}:
        options = ["malicious", "cannot_tell"] if name == "verdict" else ["none", "cannot_tell"]
        return {"type": "choice", "choice": options[0], "probabilities": {options[0]: 0.6, options[1]: 0.4}}
    return {
        "type": "score",
        "score": 2.0,
        "label": "Medium",
        "legend": {"0": "Informational", "1": "Low", "2": "Medium", "3": "High", "4": "Critical"},
        "probabilities": {"0": 0.0, "1": 0.0, "2": 1.0, "3": 0.0, "4": 0.0},
    }


def write_json(path: Path, value: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def write_run(root: Path, *, pack_sha=PACK_SHA256, dirty=False, status="scored", rows=True) -> None:
    arguments = {
        "sample": None,
        "seed": 20261212,
        "limit": None,
        "split": "stratified",
        "split_repeats": 20,
        "split_seed": 20261212,
        "bootstrap": 2000,
        "bootstrap_seed": None,
    }
    by_status = {"scored": 1 if status == "scored" else 0, "provider_error": 1 if status == "provider_error" else 0, "skipped": 0}
    write_json(root / "manifest.json", {
        "schema": "1triage.run-manifest/v1",
        "status": "completed",
        "command": "eval",
        "source": "generic",
        "provider": "configured",
        "config_sha256": "config",
        "corpus": {"sha256": "corpus", "file_count": 1, "labels_sha256": "labels"},
        "pack_sha256": pack_sha,
        "policy_sha256": "policy",
        "fact_rules_sha256": "rules",
        "arms": ["unenriched"],
        "arguments": arguments,
        "evidence_class": "synthetic",
        "records": {"total": 1, "by_status": by_status},
        "binary_commit": "abc123",
        "binary_dirty": dirty,
        "cli_version": "0.1.0",
        "resume_forced": False,
        "truncated_lines_discarded": 0,
        "models_observed": ["local/systemone-test@0123456789abcdef"],
    })
    write_json(root / "systemone-provenance.json", {
        "schema": "1triage.systemone-provenance/v1",
        "endpoint": "http://127.0.0.1:8091/v1/systemone",
        "checkpoint_sha256": "0123456789abcdef",
        "health": {"model": "systemone-test", "device": "cpu", "max_length": 2048},
        "warmup": {"model": "systemone-test", "model_version": "0123456789abcdef"},
    })
    write_json(root / "analysis.json", {
        "schema": "1triage.analysis/v1",
        "primary_target": 0.99,
        "config": {
            "split": {"type": "stratified", "seed": 20261212, "calibration_fraction": 0.5},
            "split_repeats": 20,
            "bootstrap_resamples": 2000,
            "bootstrap_seed": 20261212,
            "target_recalls": [0.99],
            "dedupe": True,
            "dedupe_window_secs": 900,
            "uncertainty_confidence": 0.5,
            "evidence_class": "synthetic",
            "fact_rules_sha256": "rules",
        },
        "split": {"calibration_alerts": 1, "test_alerts": 1},
        "arms": {
            "model": {"available": True, "targets": [{
                "target_recall": 0.99, "threshold": 0.5, "threshold_infinite": False,
                "calibration_recall": 1.0, "calibration_workload_reduction": 0.0,
                "recall": 1.0, "recall_ci": {"lower": 1.0, "upper": 1.0},
                "recall_wilson_ci": {"lower": 0.5, "upper": 1.0},
                "workload_reduction": 0.5, "workload_reduction_ci": {"lower": 0.0, "upper": 1.0},
                "precision": 1.0, "precision_ci": {"lower": 0.5, "upper": 1.0},
                "investigations": 1, "missed_count": 0,
                "delta_workload_reduction": 0.5,
                "delta_bootstrap": {"ci": {"lower": 0.0, "upper": 1.0}, "probability_nonpositive": 0.1},
                "n_alerts": 2, "n_positive": 1, "escalated_alerts": 1,
            }]}
        },
        "classification": {"unenriched": {
            "verdict": {"accuracy": 1.0}, "severity": {"exact_accuracy": 1.0},
            "attack_tactic": {"exact_accuracy": 1.0},
            "is_prompt_injection": {"recall": 1.0},
            "is_prompt_injection_raw_model": {"recall": 0.5},
            "prompt_injection_guard_floor": {"applied_count": 1},
            "needs_human": {"recall": 1.0},
        }},
        "runtime": {"unenriched": {
            "count": 1, "errors_by_kind": {}, "input_tokens": 10, "output_tokens": 0,
            "reported_cost_usd": 0.0, "cost_per_1k_alerts": 0.0, "missing_cost_count": 1,
            "latency_ms": {"mean": 1.0, "p50": 1.0, "p95": 1.0, "p99": 1.0, "unknown_count": 0},
        }},
    })
    if rows:
        answers = {name: answer_for(name) for name in pack_question_names()}
        row = {
            "schema": "1triage.scored/v1",
            "arm": "unenriched",
            "status": status,
            "features": {
                "alert_id": "secret-alert-row-id",
                "content_hash": "content",
                "correlation_key": "correlation",
                "facts": [],
            },
            "raw_answers": answers if status == "scored" else {},
            "effective_answers": answers if status == "scored" else {},
            "latency_ms": 1.0,
            "usage": {},
            "model": "local/systemone-test@0123456789abcdef",
        }
        (root / "scored.jsonl").write_text(json.dumps(row) + "\n", encoding="utf-8")


class ArtifactDigestTests(unittest.TestCase):
    def test_digest_is_deterministic_and_excludes_training_state(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "config.json").write_text('{"a":1}', encoding="utf-8")
            (root / "model.safetensors").write_bytes(b"weights")
            (root / "optimizer.pt").write_bytes(b"mutable-training-state")
            first, info = artifact_digest.bundle_digest(root)
            (root / "optimizer.pt").write_bytes(b"changed-training-state")
            second, _ = artifact_digest.bundle_digest(root)
            self.assertEqual(first, second)
            self.assertEqual(info["status"], "ok")
            self.assertEqual(info["file_count"], 2)
            (root / "config.json").write_text('{"a":2}', encoding="utf-8")
            third, _ = artifact_digest.bundle_digest(root)
            self.assertNotEqual(first, third)


class RenderConfigTests(unittest.TestCase):
    def test_render_resolves_endpoint_and_overlay(self):
        with tempfile.TemporaryDirectory() as temporary:
            out = Path(temporary) / "config.yaml"
            result = run_script(
                "render_systemone_config.py",
                "--endpoint", "http://127.0.0.1:8091/v1/systemone",
                "--overlay", "eval/operational/historical-replay/config-pit-day1.yaml",
                "--context-window", "4096",
                "--out", str(out),
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            text = out.read_text(encoding="utf-8")
            self.assertIn("endpoint: http://127.0.0.1:8091/v1/systemone", text)
            self.assertIn("mode: frozen", text)
            self.assertIn("fallback_chain: []", text)
            self.assertIn("context_window: 4096", text)
            digest = hashlib.sha256(out.read_bytes()).hexdigest()
            self.assertIn(digest, result.stdout)


class PreflightTests(unittest.TestCase):
    def start_server(self, handler) -> tuple[ThreadingHTTPServer, str]:
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        return server, f"http://127.0.0.1:{server.server_port}/v1/systemone"

    def tearDown(self):
        server = getattr(self, "server", None)
        if server is not None:
            server.shutdown()
            server.server_close()

    def test_preflight_accepts_mock_and_writes_provenance(self):
        self.server, endpoint = self.start_server(mock_server.MockSystemOneHandler)
        with tempfile.TemporaryDirectory() as temporary:
            out = Path(temporary) / "provenance.json"
            result = run_script(
                "systemone_preflight.py",
                "--endpoint", endpoint,
                "--model", "mock",
                "--out", str(out),
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            provenance = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(provenance["warmup"]["answer_count"], len(pack_question_names()))
            self.assertEqual(provenance["warmup"]["model_version"], "mock-systemone-v1")
            self.assertFalse(provenance["quality_evidence"])

    def test_preflight_fails_checkpoint_mismatch(self):
        self.server, endpoint = self.start_server(mock_server.MockSystemOneHandler)
        with tempfile.TemporaryDirectory() as temporary:
            result = run_script(
                "systemone_preflight.py",
                "--endpoint", endpoint,
                "--model", "not-the-served-checkpoint",
                "--out", str(Path(temporary) / "provenance.json"),
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("checkpoint mismatch", result.stderr)

    def test_preflight_fails_loudly_on_missing_answer(self):
        class MissingAnswerHandler(mock_server.MockSystemOneHandler):
            def do_POST(self):  # noqa: N802
                length = int(self.headers.get("content-length", "0"))
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                questions = dict(sorted(body["questions"].items()))
                state_hash = hashlib.sha256(mock_server.canonical(body.get("state")).encode()).hexdigest()
                answers = {
                    name: mock_server.answer_question(name, spec, state_hash)
                    for name, spec in list(questions.items())[1:]
                }
                self.send_json(200, {"model": "mock-systemone", "model_version": "mock-systemone-v1", "answers": answers})

        self.server, endpoint = self.start_server(MissingAnswerHandler)
        with tempfile.TemporaryDirectory() as temporary:
            result = run_script(
                "systemone_preflight.py",
                "--endpoint", endpoint,
                "--model", "mock",
                "--out", str(Path(temporary) / "provenance.json"),
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("missing answers", result.stderr)


class CompareTests(unittest.TestCase):
    def compare(self, left: Path, right: Path, out: Path, *extra: str) -> subprocess.CompletedProcess:
        return run_script(
            "compare_systemone_runs.py",
            f"--run=left={left}",
            f"--run=right={right}",
            "--out", str(out),
            *extra,
        )

    def test_identical_clean_runs_strictly_pass(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            left, right, out = base / "left", base / "right", base / "out"
            write_run(left)
            write_run(right)
            result = self.compare(left, right, out)
            self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
            report = json.loads((out / "comparison.json").read_text(encoding="utf-8"))
            self.assertEqual(report["status"], "strict_pass")
            self.assertTrue(report["quality_evidence"])

    def test_pack_mismatch_is_historical_only_with_explicit_override(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            left, right, strict_out, historical_out = base / "left", base / "right", base / "strict", base / "historical"
            write_run(left, pack_sha="pack-a")
            write_run(right, pack_sha="pack-b")
            strict = self.compare(left, right, strict_out)
            self.assertEqual(strict.returncode, 1)
            historical = self.compare(left, right, historical_out, "--allow-historical")
            self.assertEqual(historical.returncode, 0, historical.stderr + historical.stdout)
            report = json.loads((historical_out / "comparison.json").read_text(encoding="utf-8"))
            self.assertEqual(report["status"], "historical")
            self.assertFalse(report["quality_evidence"])
            leaked = (historical_out / "comparison.md").read_text(encoding="utf-8") + json.dumps(report)
            self.assertNotIn("secret-alert-row-id", leaked)

    def test_mock_systemone_identity_is_never_quality_evidence(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            left, right, out = base / "left", base / "right", base / "out"
            write_run(left)
            write_run(right)
            for root in (left, right):
                manifest_path = root / "manifest.json"
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                manifest["models_observed"] = ["local/mock-systemone@mock-systemone-v1"]
                write_json(manifest_path, manifest)
            result = self.compare(left, right, out, "--allow-historical")
            self.assertEqual(result.returncode, 1)
            report = json.loads((out / "comparison.json").read_text(encoding="utf-8"))
            mock_checks = [item for item in report["fairness"] if item["id"].startswith("mock_provider")]
            self.assertTrue(mock_checks)
            self.assertTrue(all(item["status"] == "fail" for item in mock_checks))

    def test_limit_smoke_rows_are_never_quality_evidence(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            left, right, out = base / "left", base / "right", base / "out"
            write_run(left)
            write_run(right)
            for root in (left, right):
                manifest_path = root / "manifest.json"
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                manifest["arguments"]["limit"] = 2
                write_json(manifest_path, manifest)
            result = self.compare(left, right, out, "--allow-historical", "--allow-incomplete")
            self.assertEqual(result.returncode, 1)
            report = json.loads((out / "comparison.json").read_text(encoding="utf-8"))
            limit_checks = [item for item in report["fairness"] if item["id"].startswith("limit_absent")]
            self.assertTrue(limit_checks)
            self.assertTrue(all(item["status"] == "fail" for item in limit_checks))
            self.assertFalse(report["quality_evidence"])

    def test_provider_errors_fail_unless_explicitly_allowed(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            left, right, strict_out, allowed_out = base / "left", base / "right", base / "strict", base / "allowed"
            write_run(left, status="provider_error")
            write_run(right, status="provider_error")
            strict = self.compare(left, right, strict_out)
            self.assertEqual(strict.returncode, 1)
            allowed = self.compare(left, right, allowed_out, "--allow-incomplete")
            self.assertEqual(allowed.returncode, 0, allowed.stderr + allowed.stdout)
            report = json.loads((allowed_out / "comparison.json").read_text(encoding="utf-8"))
            self.assertEqual(report["status"], "incomplete")
            self.assertFalse(report["quality_evidence"])


if __name__ == "__main__":
    unittest.main()
