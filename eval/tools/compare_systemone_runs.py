#!/usr/bin/env python3
"""Compare native 1triage analysis artifacts without row-level leakage.

The comparator consumes manifest.json/analysis.json plus optional local
scored.jsonl files. It never copies alert rows into its output: row evidence is
reduced to counts, statuses, missing-answer counts, refusals, and SHA-256 input
fingerprints. Native analysis.json remains the source of clustered/bootstrap
metrics; this tool extracts those values side by side rather than re-fitting or
selecting thresholds.
"""
import argparse
import hashlib
import json
import sys
import tempfile
from pathlib import Path

try:
    import yaml
except ImportError:  # pragma: no cover - exercised by operators without PyYAML
    yaml = None

SCHEMA = "1triage.systemone-comparison/v1"
MODEL_ARMS = ("model", "model_enriched", "pipeline")
ANALYSIS_CONFIG_KEYS = (
    "split",
    "split_repeats",
    "bootstrap_resamples",
    "bootstrap_seed",
    "target_recalls",
    "dedupe",
    "dedupe_window_secs",
    "uncertainty_confidence",
    "evidence_class",
    "fact_rules_sha256",
)
ARGUMENT_KEYS = ("sample", "seed", "limit", "split", "split_repeats", "split_seed", "bootstrap", "bootstrap_seed")


def canonical_json(value) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def sha256_json(value) -> str:
    return sha256_text(canonical_json(value))


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_json(path: Path, required: bool = True):
    if not path.is_file():
        if required:
            raise RuntimeError(f"missing required file {path}")
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as error:
        raise RuntimeError(f"{path}: invalid JSON: {error}") from error


def load_pack_questions(path: Path | None) -> list[str]:
    if path is None:
        return []
    if yaml is None:
        raise RuntimeError("PyYAML is required for row contract checks; use the Scene1 Python environment or install pyyaml")
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    questions = data.get("questions") if isinstance(data, dict) else None
    if not isinstance(questions, list):
        raise RuntimeError(f"{path}: invalid question pack")
    return [str(question["name"]) for question in questions]


def atomic_write_json(path: Path, value: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=path.parent, delete=False) as handle:
        json.dump(value, handle, indent=2, sort_keys=True)
        handle.write("\n")
        temporary = Path(handle.name)
    temporary.replace(path)


def add_effective_row(effective: dict[tuple[str, str], dict], row: dict) -> None:
    features = row.get("features") if isinstance(row, dict) else None
    if not isinstance(features, dict) or not features.get("alert_id") or not row.get("arm"):
        return
    key = (str(features["alert_id"]), str(row["arm"]))
    existing = effective.get(key)
    if existing and existing.get("status") == "scored" and row.get("status") != "scored":
        return
    effective[key] = row


def input_fingerprints(effective: dict[tuple[str, str], dict]) -> dict[str, dict]:
    by_arm = {}
    for (alert_id, arm), row in effective.items():
        features = row.get("features", {})
        material = [
            alert_id,
            features.get("content_hash"),
            features.get("correlation_key"),
            sha256_json(features.get("facts", [])),
        ]
        by_arm.setdefault(arm, []).append(material)
    out = {}
    for arm, rows in sorted(by_arm.items()):
        rows.sort()
        out[arm] = {
            "sha256": sha256_json(rows),
            "count": len(rows),
        }
    return out


def summarize_scored(path: Path, expected_questions: list[str]) -> dict:
    if not path.is_file():
        return {"available": False}
    valid_lines = 0
    invalid_lines = 0
    effective = {}
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                invalid_lines += 1
                continue
            valid_lines += 1
            add_effective_row(effective, row)
    arms = {}
    for (alert_id, arm), row in effective.items():
        entry = arms.setdefault(arm, {
            "total": 0,
            "by_status": {},
            "missing_answer_records": 0,
            "missing_answer_names": {},
            "refusal_records": 0,
        })
        entry["total"] += 1
        status = str(row.get("status", "missing"))
        entry["by_status"][status] = entry["by_status"].get(status, 0) + 1
        if status == "scored" and expected_questions:
            missing = []
            refusal = False
            for field in ("raw_answers", "effective_answers"):
                answers = row.get(field)
                if not isinstance(answers, dict):
                    missing.extend(f"{field}.{name}" for name in expected_questions)
                    continue
                for name in expected_questions:
                    answer = answers.get(name)
                    if answer is None:
                        missing.append(f"{field}.{name}")
                    elif isinstance(answer, dict) and answer.get("type") == "refusal":
                        refusal = True
            if missing:
                entry["missing_answer_records"] += 1
                for name in missing:
                    entry["missing_answer_names"][name] = entry["missing_answer_names"].get(name, 0) + 1
            if refusal:
                entry["refusal_records"] += 1
    return {
        "available": True,
        "line_count": valid_lines,
        "invalid_lines": invalid_lines,
        "effective_count": len(effective),
        "arms": arms,
        "input_fingerprints": input_fingerprints(effective),
    }


def load_run(spec: str, expected_questions: list[str], comparator_pack_sha256: str | None) -> dict:
    if "=" not in spec:
        raise RuntimeError(f"--run must be label=path, got {spec!r}")
    label, raw_path = spec.split("=", 1)
    if not label or any(character in label for character in "/\\"):
        raise RuntimeError(f"invalid run label {label!r}")
    path = Path(raw_path)
    analysis = load_json(path / "analysis.json")
    manifest = load_json(path / "manifest.json")
    provenance = load_json(path / "systemone-provenance.json", required=False)
    scored = summarize_scored(path / "scored.jsonl", expected_questions)
    return {
        "label": label,
        "path": str(path),
        "analysis": analysis,
        "manifest": manifest,
        "provenance": provenance,
        "scored": scored,
        "comparator_pack_sha256": comparator_pack_sha256,
    }


def values_match(values: list) -> bool:
    return all(canonical_json(value) == canonical_json(values[0]) for value in values[1:])


def check(checks: list[dict], check_id: str, ok: bool, detail: str, *, severity="error", downgradable=True) -> None:
    checks.append({
        "id": check_id,
        "status": "pass" if ok else "fail",
        "severity": "info" if ok else severity,
        "downgradable": downgradable,
        "detail": detail,
    })


def warning(checks: list[dict], check_id: str, detail: str) -> None:
    checks.append({"id": check_id, "status": "warning", "severity": "warning", "downgradable": False, "detail": detail})


def compare_all(checks: list[dict], check_id: str, runs: list[dict], extractor, detail_fmt: str, *, severity="error", downgradable=True) -> None:
    values = [extractor(run) for run in runs]
    ok = values_match(values)
    rendered = {run["label"]: value for run, value in zip(runs, values)}
    detail = detail_fmt + (" matched" if ok else f" differ: {canonical_json(rendered)}")
    check(checks, check_id, ok, detail, severity=severity, downgradable=downgradable)


def status_count(manifest: dict, status: str) -> int:
    return int((manifest.get("records", {}).get("by_status", {}) or {}).get(status, 0) or 0)


def total_incomplete(manifest: dict) -> int:
    return status_count(manifest, "provider_error") + status_count(manifest, "skipped")


def binary_identity(manifest: dict) -> dict:
    return {
        "binary_commit": manifest.get("binary_commit"),
        "binary_dirty": manifest.get("binary_dirty"),
        "cli_version": manifest.get("cli_version"),
    }


def compare_fairness(runs: list[dict], allow_incomplete: bool) -> list[dict]:
    checks = []
    compare_all(checks, "command", runs, lambda r: r["manifest"].get("command"), "subcommands")
    compare_all(checks, "source", runs, lambda r: r["manifest"].get("source"), "source normalizers")
    compare_all(checks, "evidence_class", runs, lambda r: r["manifest"].get("evidence_class"), "evidence classes")
    compare_all(checks, "corpus_sha256", runs, lambda r: r["manifest"].get("corpus", {}).get("sha256"), "corpus/input digests")
    compare_all(checks, "corpus_file_count", runs, lambda r: r["manifest"].get("corpus", {}).get("file_count"), "corpus file counts")
    compare_all(checks, "labels_sha256", runs, lambda r: r["manifest"].get("corpus", {}).get("labels_sha256"), "label digests")
    compare_all(checks, "pack_sha256", runs, lambda r: r["manifest"].get("pack_sha256"), "question-pack digests")
    compare_all(checks, "policy_sha256", runs, lambda r: r["manifest"].get("policy_sha256"), "policy digests")
    compare_all(checks, "fact_rules_sha256", runs, lambda r: r["manifest"].get("fact_rules_sha256"), "fact-rule digests")
    compare_all(checks, "arms", runs, lambda r: sorted(r["manifest"].get("arms") or []), "scored arms")
    compare_all(checks, "analysis_schema", runs, lambda r: r["analysis"].get("schema"), "analysis schemas")
    compare_all(checks, "binary_identity", runs, lambda r: binary_identity(r["manifest"]), "binary/cli identities")

    for key in ARGUMENT_KEYS:
        compare_all(
            checks,
            f"argument_{key}",
            runs,
            lambda r, key=key: (r["manifest"].get("arguments") or {}).get(key),
            f"CLI argument {key}",
        )
    for key in ANALYSIS_CONFIG_KEYS:
        compare_all(
            checks,
            f"analysis_config_{key}",
            runs,
            lambda r, key=key: (r["analysis"].get("config") or {}).get(key),
            f"analysis config {key}",
        )
    compare_all(checks, "split_outcome", runs, lambda r: r["analysis"].get("split"), "split outcomes")

    for run in runs:
        label = run["label"]
        manifest = run["manifest"]
        provider = str(manifest.get("provider", ""))
        models = [str(model) for model in manifest.get("models_observed") or []]
        provenance = run.get("provenance") or {}
        health = provenance.get("health") or {}
        mock_identity = " ".join([
            *(model.lower() for model in models),
            str(health.get("model") or "").lower(),
            str(health.get("base_model") or "").lower(),
        ])
        mock = provider == "mock" or "mock" in mock_identity
        check(checks, f"mock_provider_{label}", not mock, f"{label} mock-provider evidence is forbidden" if mock else f"{label} is not mock-provider evidence", downgradable=False)
        check(
            checks,
            f"comparator_pack_matches_manifest_{label}",
            run.get("comparator_pack_sha256") is not None and run.get("comparator_pack_sha256") == manifest.get("pack_sha256"),
            f"{label} comparator pack sha256={run.get('comparator_pack_sha256')!r}, manifest pack sha256={manifest.get('pack_sha256')!r}",
        )
        check(checks, f"single_model_identity_{label}", len(models) == 1, f"{label} models_observed={models!r}")
        check(
            checks,
            f"row_model_version_captured_{label}",
            bool(models) and all("@" in model and model.rsplit("@", 1)[1] for model in models),
            f"{label} row model identities: {models!r}",
        )
        check(checks, f"completed_{label}", manifest.get("status") == "completed", f"{label} manifest status is {manifest.get('status')!r}")
        limit = (manifest.get("arguments") or {}).get("limit")
        check(checks, f"limit_absent_{label}", limit is None, f"{label} LIMIT/deviation value: {limit!r}", downgradable=False)
        check(checks, f"resume_forced_{label}", not manifest.get("resume_forced"), f"{label} resume_forced={manifest.get('resume_forced')}")
        check(checks, f"truncated_lines_{label}", not manifest.get("truncated_lines_discarded"), f"{label} truncated lines discarded: {manifest.get('truncated_lines_discarded')}")
        incomplete = total_incomplete(manifest)
        check(
            checks,
            f"coverage_{label}",
            incomplete == 0,
            f"{label} provider_error+skipped records: {incomplete}",
            severity="warning" if allow_incomplete else "error",
            downgradable=False,
        )
        dirty = manifest.get("binary_dirty")
        check(checks, f"binary_dirty_{label}", dirty is False, f"{label} binary_dirty={dirty!r}")
        scored = run["scored"]
        if scored.get("available"):
            check(checks, f"invalid_scored_lines_{label}", scored.get("invalid_lines") == 0, f"{label} invalid scored.jsonl lines: {scored.get('invalid_lines')}")
            row_total = sum(int(row.get("total") or 0) for row in (scored.get("arms") or {}).values())
            manifest_total = int((manifest.get("records") or {}).get("total") or 0)
            check(
                checks,
                f"manifest_row_count_{label}",
                row_total == manifest_total,
                f"{label} effective scored rows {row_total}, manifest records {manifest_total}",
            )
            for arm, row in sorted((scored.get("arms") or {}).items()):
                missing = row.get("missing_answer_records", 0)
                refusals = row.get("refusal_records", 0)
                check(checks, f"missing_answers_{label}_{arm}", missing == 0, f"{label}/{arm} scored records with missing raw/effective answers: {missing}", downgradable=False)
                check(checks, f"refusals_{label}_{arm}", refusals == 0, f"{label}/{arm} scored records containing refusals: {refusals}", downgradable=False)
        else:
            warning(checks, f"row_contract_unverified_{label}", f"{label} has no scored.jsonl; missing answers/refusals cannot be verified")
        provenance = run.get("provenance") or {}
        immutable = provenance.get("checkpoint_sha256") or (provenance.get("warmup") or {}).get("model_version")
        if not immutable:
            warning(checks, f"model_identity_unverified_{label}", f"{label} has no immutable checkpoint digest/version in adjacent provenance")

    availability = [run["scored"].get("available") for run in runs]
    if all(availability):
        arms = sorted({arm for run in runs for arm in (run["scored"].get("input_fingerprints") or {})})
        for arm in arms:
            compare_all(
                checks,
                f"input_fingerprint_{arm}",
                runs,
                lambda r, arm=arm: (r["scored"].get("input_fingerprints") or {}).get(arm),
                f"{arm} input fingerprint/count",
            )
    else:
        check(
            checks,
            "input_fingerprints_available",
            False,
            "at least one run lacks scored.jsonl, so exact per-arm input rows cannot be verified",
        )
    return checks


def primary_target(analysis: dict) -> float | None:
    value = analysis.get("primary_target")
    return float(value) if isinstance(value, (int, float)) else None


def selective_target_metrics(arm: dict, target: float | None) -> dict:
    targets = arm.get("targets") or []
    row = None
    if target is not None:
        row = next((item for item in targets if item.get("target_recall") == target), None)
    if row is None and targets:
        row = targets[0]
    if row is None:
        return {"available": False}
    metrics = {
        key: row.get(key)
        for key in (
            "target_recall",
            "threshold",
            "threshold_infinite",
            "calibration_recall",
            "calibration_workload_reduction",
            "recall",
            "recall_ci",
            "recall_wilson_ci",
            "workload_reduction",
            "workload_reduction_ci",
            "precision",
            "precision_ci",
            "investigations",
            "missed_count",
            "delta_workload_reduction",
            "delta_bootstrap",
        )
    }
    positives = row.get("n_positive")
    total = row.get("n_alerts")
    escalated = row.get("escalated_alerts")
    missed = row.get("missed_count")
    benign_reduction = None
    if all(isinstance(value, int) for value in (positives, total, escalated, missed)) and total != positives:
        benign = total - positives
        benign_escalated = escalated - (positives - missed)
        benign_reduction = (benign - benign_escalated) / benign if benign else None
    metrics["benign_workload_reduction"] = benign_reduction
    metrics["available"] = bool(arm.get("available", True))
    return metrics


def extract_metrics(run: dict) -> dict:
    analysis = run["analysis"]
    target = primary_target(analysis)
    arms = {}
    for name in MODEL_ARMS:
        arm = analysis.get("arms", {}).get(name)
        if isinstance(arm, dict):
            arms[name] = selective_target_metrics(arm, target)
    classification = {}
    for name, value in (analysis.get("classification") or {}).items():
        if not isinstance(value, dict):
            continue
        classification[name] = {
            "verdict_accuracy": (value.get("verdict") or {}).get("accuracy"),
            "severity_exact_accuracy": (value.get("severity") or {}).get("exact_accuracy"),
            "attack_tactic_exact_accuracy": (value.get("attack_tactic") or {}).get("exact_accuracy"),
            "injection_recall_effective": (value.get("is_prompt_injection") or {}).get("recall"),
            "injection_recall_raw_model": (value.get("is_prompt_injection_raw_model") or {}).get("recall"),
            "injection_guard_floor_applied": (value.get("prompt_injection_guard_floor") or {}).get("applied_count"),
            "needs_human_recall": (value.get("needs_human") or {}).get("recall"),
        }
    runtime = {}
    for name, value in (analysis.get("runtime") or {}).items():
        if isinstance(value, dict):
            runtime[name] = {
                key: value.get(key)
                for key in ("count", "errors_by_kind", "input_tokens", "output_tokens", "reported_cost_usd", "cost_per_1k_alerts", "missing_cost_count")
            }
            latency = value.get("latency_ms")
            if isinstance(latency, dict):
                runtime[name]["latency_ms"] = {key: latency.get(key) for key in ("mean", "p50", "p95", "p99", "unknown_count")}
    coverage = {}
    if run["scored"].get("available"):
        for arm, row in (run["scored"].get("arms") or {}).items():
            coverage[arm] = {"total": row.get("total"), "by_status": row.get("by_status")}
    return {
        "label": run["label"],
        "arms": arms,
        "classification": classification,
        "runtime": runtime,
        "coverage": coverage,
    }


def metadata_for(run: dict) -> dict:
    manifest = run["manifest"]
    provenance = run.get("provenance") or {}
    warmup = provenance.get("warmup") or {}
    health = provenance.get("health") or {}
    return {
        "label": run["label"],
        "provider": manifest.get("provider"),
        "models_observed": manifest.get("models_observed"),
        "config_sha256": manifest.get("config_sha256"),
        "cli_version": manifest.get("cli_version"),
        "binary_commit": manifest.get("binary_commit"),
        "binary_dirty": manifest.get("binary_dirty"),
        "endpoint": provenance.get("endpoint"),
        "checkpoint_sha256": provenance.get("checkpoint_sha256"),
        "served_model": warmup.get("model") or health.get("model"),
        "served_model_version": warmup.get("model_version"),
        "serving_device": health.get("device"),
        "serving_max_length": health.get("max_length"),
        "base_model": health.get("base_model"),
        "question_temperature": health.get("question_temperature"),
        "type_temperature": health.get("type_temperature"),
        "question_bias": health.get("question_bias"),
        "type_bias": health.get("type_bias"),
    }


def format_percent(value) -> str:
    return "—" if value is None else f"{100.0 * float(value):.1f}%"


def format_number(value) -> str:
    return "—" if value is None else f"{float(value):.3f}"


def format_ci(value) -> str:
    if not isinstance(value, dict):
        return "—"
    return f"[{format_percent(value.get('lower'))}, {format_percent(value.get('upper'))}]"


def render_markdown(report: dict) -> str:
    lines = [
        "# SystemOne native benchmark comparison",
        "",
        "Aggregate-only comparison; no row-level alert content or row IDs are included. "
        "`analysis.json` remains authoritative; values below are extracted, not re-fitted.",
        "",
        f"**Status:** `{report['status']}`",
        "",
    ]
    if report["status"] == "historical":
        lines += [
            "**Not a publication-grade apples-to-apples comparison.** Provenance or input-row "
            "verification failed and was downgraded only because `--allow-historical` was explicit.",
            "",
        ]
    if report["status"] == "incomplete":
        lines += [
            "**Incomplete diagnostic comparison.** Coverage/provider failures were explicitly allowed; "
            "these metrics are not quality evidence.",
            "",
        ]
    lines += ["## Fairness checks", "", "| Check | Result | Detail |", "| --- | --- | --- |"]
    for item in report["fairness"]:
        if item["status"] == "pass":
            continue
        detail = str(item["detail"]).replace("|", "\\|")
        lines.append(f"| `{item['id']}` | {item['effective_severity']} | {detail} |")
    if all(item["status"] == "pass" for item in report["fairness"]):
        lines.append("| all | pass | all strict provenance, coverage, and input checks passed |")
    lines += ["", "## Primary native metrics", "", "| System | Arm | Recall | Workload reduction | Benign workload reduction | Delta vs deterministic | Delta CI | P(delta<=0) | Missed |", "| --- | --- | ---: | ---: | ---: | ---: | --- | ---: | ---: |"]
    for system in report["systems"]:
        for arm, metrics in system["metrics"]["arms"].items():
            delta_boot = metrics.get("delta_bootstrap") or {}
            lines.append("| " + " | ".join((
                system["label"],
                arm,
                format_percent(metrics.get("recall")),
                format_percent(metrics.get("workload_reduction")),
                format_percent(metrics.get("benign_workload_reduction")),
                format_percent(metrics.get("delta_workload_reduction")),
                format_ci(delta_boot.get("ci")),
                format_number(delta_boot.get("probability_nonpositive")),
                str(metrics.get("missed_count", "—")),
            )) + " |")
    lines += ["", "## Classification and injection metrics", "", "| System | Arm | Verdict acc. | Injection recall (effective) | Injection recall (raw model) | Guard floor applications |", "| --- | --- | ---: | ---: | ---: | ---: |"]
    for system in report["systems"]:
        for arm, metrics in system["metrics"]["classification"].items():
            lines.append("| " + " | ".join((
                system["label"],
                arm,
                format_percent(metrics.get("verdict_accuracy")),
                format_percent(metrics.get("injection_recall_effective")),
                format_percent(metrics.get("injection_recall_raw_model")),
                str(metrics.get("injection_guard_floor_applied") if metrics.get("injection_guard_floor_applied") is not None else "—"),
            )) + " |")
    lines += ["", "## Run metadata", "", "| System | Models observed | Checkpoint digest | Device | Binary |", "| --- | --- | --- | --- | --- |"]
    for system in report["systems"]:
        metadata = system["metadata"]
        digest = metadata.get("checkpoint_sha256")
        digest = digest[:16] + "…" if digest else "—"
        binary = metadata.get("binary_commit") or "—"
        binary = binary[:12] + (" (dirty)" if metadata.get("binary_dirty") else "")
        lines.append("| " + " | ".join((
            system["label"],
            ", ".join(metadata.get("models_observed") or ["—"]),
            digest,
            str(metadata.get("serving_device") or "—"),
            binary,
        )) + " |")
    lines += [
        "",
        "## Interpretation limits",
        "",
        "- Workload-reduction and delta confidence intervals are the clustered/bootstrap values produced by native `1triage analyze`; no thresholds or checkpoints are selected here.",
        "- Raw injection recall is absent from older analysis artifacts generated before raw/effective separation was added.",
        "- `HISTORICAL` output may orient follow-up work but must not be cited as a strict like-for-like benchmark result.",
        "- Eval rows must not be used for training, calibration fitting, threshold selection, or checkpoint selection.",
        "",
    ]
    return "\n".join(lines)


def finalize_checks(checks: list[dict], allow_historical: bool) -> tuple[list[dict], int]:
    final = []
    downgraded = 0
    for item in checks:
        row = dict(item)
        effective = row["severity"]
        row["original_severity"] = row["severity"]
        if row["status"] == "fail" and row["severity"] == "error" and row.get("downgradable") and allow_historical:
            effective = "warning"
            row["downgraded_by"] = "allow_historical"
            downgraded += 1
        row["effective_severity"] = effective
        final.append(row)
    return final, downgraded


def compare(runs: list[dict], allow_historical: bool, allow_incomplete: bool) -> tuple[dict, int]:
    raw_checks = compare_fairness(runs, allow_incomplete)
    checks, downgraded = finalize_checks(raw_checks, allow_historical)
    blocking = [item for item in checks if item["status"] == "fail" and item["effective_severity"] == "error"]
    if blocking:
        status = "strict_fail"
        exit_code = 1
    elif downgraded:
        status = "historical"
        exit_code = 0
    elif any(item["status"] == "fail" for item in checks):
        status = "incomplete"
        exit_code = 0
    else:
        status = "strict_pass"
        exit_code = 0
    systems = []
    for run in runs:
        systems.append({
            "label": run["label"],
            "path": run["path"],
            "metadata": metadata_for(run),
            "metrics": extract_metrics(run),
        })
    return {
        "schema": SCHEMA,
        "status": status,
        "allow_historical": allow_historical,
        "allow_incomplete": allow_incomplete,
        "quality_evidence": status == "strict_pass",
        "row_level_data_included": False,
        "fairness": checks,
        "systems": systems,
    }, exit_code


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", action="append", required=True, metavar="LABEL=DIR", help="native eval/replay output directory; repeat for each compared system")
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--pack", type=Path, default=Path("packs/soc-triage/v1/pack.yaml"))
    parser.add_argument("--allow-historical", action="store_true", help="downgrade provenance/input mismatches and label output HISTORICAL")
    parser.add_argument("--allow-incomplete", action="store_true", help="warn rather than fail on provider errors/skipped rows")
    args = parser.parse_args()
    if len(args.run) < 2:
        parser.error("provide at least two --run LABEL=DIR entries")
    try:
        questions = load_pack_questions(args.pack) if args.pack else []
        pack_sha256 = sha256_file(args.pack) if args.pack else None
        runs = [load_run(spec, questions, pack_sha256) for spec in args.run]
        report, exit_code = compare(runs, args.allow_historical, args.allow_incomplete)
        args.out.mkdir(parents=True, exist_ok=True)
        atomic_write_json(args.out / "comparison.json", report)
        (args.out / "comparison.md").write_text(render_markdown(report), encoding="utf-8", newline="\n")
    except (OSError, RuntimeError) as error:
        print(f"compare_systemone_runs: error: {error}", file=sys.stderr)
        return 2
    print(json.dumps({"status": report["status"], "out": str(args.out)}, sort_keys=True))
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
