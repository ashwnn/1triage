"""Fair comparison of native 1triage benchmark runs.

The comparator treats native ``analysis.json`` as the confirmatory metric
source.  Python-side coverage, contract, and provenance checks are fairness
controls: they detect silent row drops, split/provenance drift, incomplete
cost accounting, and non-comparable calibration configurations before quality
numbers are placed next to one another.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path
from typing import Any, Iterable

from .contract import load_question_specs
from .jsonutil import file_sha256, read_jsonl, sha256_json, write_json
from .manifest import COMPARISON_SCHEMA
from .metrics import macro_f1, matched_recall_reductions, score_coverage

ARM_TO_ANALYSIS = {
    "model": "unenriched",
    "model_enriched": "enriched",
}
ARM_LABELS = {
    "model": "unenriched",
    "model_enriched": "enriched",
    "pipeline": "pipeline",
    "hybrid": "hybrid",
    "deterministic": "deterministic/unenriched",
    "deterministic_enriched": "deterministic/enriched",
}
DEFAULT_ARMS = ("model", "model_enriched")
FAIRNESS_CONFIG_KEYS = (
    "split",
    "target_recall",
    "bootstrap",
    "bootstrap_seed",
    "split_seed",
    "split_repeats",
    "calibration_fraction",
    "dedupe",
    "dedupe_window",
    "uncertainty_confidence",
)


def load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def effective_records(records: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """Mirror ``scoring::effective_records``: prefer scored, otherwise latest."""

    latest: dict[tuple[str, str], dict[str, Any]] = {}
    for record in records:
        features = record.get("features") if isinstance(record.get("features"), dict) else {}
        key = (str(features.get("alert_id", "")), str(record.get("arm", "")))
        existing = latest.get(key)
        if existing and existing.get("status") == "scored" and record.get("status") != "scored":
            continue
        latest[key] = record
    return [latest[key] for key in sorted(latest)]


def operating_row(analysis: dict[str, Any], arm: str) -> dict[str, Any] | None:
    targets = analysis.get("arms", {}).get(arm, {}).get("targets") or []
    primary = analysis.get("primary_target")
    return next((row for row in targets if row.get("target_recall") == primary), None)


def calibration_pair(analysis: dict[str, Any], answer_arm: str | None, question: str) -> dict[str, Any]:
    if not answer_arm:
        return {"ece": None, "mce": None, "brier": None}
    row = analysis.get("calibration", {}).get(answer_arm, {}).get(question)
    if not isinstance(row, dict):
        return {"ece": None, "mce": None, "brier": None}
    return {key: row.get(key) for key in ("ece", "mce", "brier")}


def summarize_arm(analysis: dict[str, Any], arm: str) -> dict[str, Any] | None:
    """Extract the pre-registered quality/cost surface for one analysis arm."""

    row = operating_row(analysis, arm)
    if row is None:
        return None
    positives = row.get("n_positive", 0) or 0
    total = row.get("n_alerts", 0) or 0
    negatives = total - positives
    benign_escalated = row.get("escalated_alerts", 0) - (positives - row.get("missed_count", 0))
    answer_arm = ARM_TO_ANALYSIS.get(arm)
    verdict = analysis.get("classification", {}).get(answer_arm, {}).get("verdict") or {}
    matrix = verdict.get("confusion_matrix", {}) if isinstance(verdict, dict) else {}
    malicious_row = matrix.get("malicious", {}) if isinstance(matrix, dict) else {}
    malicious_n = sum(malicious_row.values()) if isinstance(malicious_row, dict) else 0
    runtime = analysis.get("runtime", {}).get(answer_arm, {}) if answer_arm else {}
    contrast = analysis.get("contrast_pairs") or {}
    contrast_row = contrast.get(arm, {}) if isinstance(contrast, dict) else {}
    return {
        "arm": arm,
        "input_arm": ARM_LABELS.get(arm, arm),
        "target_calibration_recall": row.get("target_recall"),
        "observed_calibration_recall": row.get("calibration_recall"),
        "test_review_required_recall": row.get("recall"),
        "test_workload_reduction": row.get("workload_reduction"),
        "test_benign_workload_reduction": (negatives - benign_escalated) / negatives if negatives else None,
        "test_missed_review_required": row.get("missed_count"),
        "threshold": row.get("threshold"),
        "threshold_infinite": row.get("threshold_infinite"),
        "pooled_malicious_verdict_fn_rate": 1 - malicious_row.get("malicious", 0) / malicious_n if malicious_n else None,
        "pooled_verdict_labeled_scored": verdict.get("count") if isinstance(verdict, dict) else None,
        "pooled_verdict_macro_f1": macro_f1(matrix) if isinstance(matrix, dict) else None,
        "test_calibration": {
            question: calibration_pair(analysis, answer_arm, question)
            for question in ("primary", "is_malicious", "needs_human")
        },
        "pooled_contrast_pair_ordering_accuracy": contrast_row.get("accuracy"),
        "runtime": {
            "count": runtime.get("count"),
            "input_tokens": runtime.get("input_tokens"),
            "output_tokens": runtime.get("output_tokens"),
            "reported_cost_usd": runtime.get("reported_cost_usd"),
            "missing_cost_count": runtime.get("missing_cost_count"),
            "cost_per_1k_alerts": runtime.get("cost_per_1k_alerts"),
            "latency_ms": runtime.get("latency_ms"),
            "errors_by_kind": runtime.get("errors_by_kind"),
        },
    }


def summarize_analysis(analysis: dict[str, Any], arms: Iterable[str] = DEFAULT_ARMS) -> dict[str, Any]:
    return {
        arm: summary
        for arm in arms
        if (summary := summarize_arm(analysis, arm)) is not None
    }


def manifest_facts(manifest: dict[str, Any]) -> dict[str, Any]:
    latest = (manifest.get("invocations") or [{}])[-1] if isinstance(manifest.get("invocations"), list) else {}
    provenance = latest.get("provenance") if isinstance(latest.get("provenance"), dict) else {}
    return {
        "status": manifest.get("status"),
        "pack_sha256": manifest.get("pack_sha256"),
        "policy_sha256": manifest.get("policy_sha256"),
        "evidence_class": manifest.get("evidence_class") or provenance.get("evidence_class"),
        "arms": manifest.get("arms") or provenance.get("arms"),
        "models_observed": manifest.get("models_observed"),
        "selected_alert_ids": latest.get("selected_alert_ids"),
        "selected_alert_count": len(latest.get("selected_alert_ids") or []),
        "provider": manifest.get("provider") or provenance.get("provider"),
        "corpus_sha256": (manifest.get("corpus") or {}).get("sha256") if isinstance(manifest.get("corpus"), dict) else None,
    }



def input_fingerprints(records: Iterable[dict[str, Any]]) -> dict[str, str]:
    """Digest per-arm model-visible feature identity without exposing row text.

    The tuple deliberately includes fact metadata order because order can affect
    the prompt/state presented to a model. Content hashes cover alert content;
    fact digests cover the enrichment snapshot carried in native run records.
    """

    grouped: dict[str, list[list[str]]] = {}
    for record in records:
        features = record.get("features") if isinstance(record.get("features"), dict) else {}
        arm = str(record.get("arm", ""))
        facts = features.get("facts") if isinstance(features.get("facts"), list) else []
        grouped.setdefault(arm, []).append([
            str(features.get("alert_id", "")),
            str(features.get("content_hash", "")),
            str(features.get("correlation_key", "")),
            sha256_json(facts),
        ])
    return {arm: sha256_json(sorted(rows)) for arm, rows in sorted(grouped.items())}

def inspect_run(name: str, path: Path, required_questions: Iterable[str]) -> dict[str, Any]:
    analysis_path = path / "analysis.json"
    manifest_path = path / "manifest.json"
    scored_path = path / "scored.jsonl"
    if not analysis_path.exists():
        raise ValueError(f"{name}: missing {analysis_path}")
    if not scored_path.exists():
        raise ValueError(f"{name}: missing {scored_path}")
    analysis = load_json(analysis_path)
    manifest = load_json(manifest_path) if manifest_path.exists() else {}
    raw_records = list(read_jsonl(scored_path))
    records = effective_records(raw_records)
    labels_path = path / "labels.jsonl"
    labels_sha256 = file_sha256(labels_path) if labels_path.exists() else None
    if labels_sha256 is None and isinstance(manifest.get("corpus"), dict):
        corpus_labels = manifest["corpus"].get("labels_sha256")
        labels_sha256 = corpus_labels if isinstance(corpus_labels, str) else None
    selected_ids = None
    if isinstance(manifest.get("invocations"), list) and manifest["invocations"]:
        selected_ids = manifest["invocations"][-1].get("selected_alert_ids")
    ids = selected_ids if isinstance(selected_ids, list) else sorted({record["features"]["alert_id"] for record in records})
    return {
        "name": name,
        "path": str(path),
        "analysis": analysis,
        "manifest": manifest,
        "manifest_facts": manifest_facts(manifest),
        "records": records,
        "raw_record_lines": len(raw_records),
        "coverage": score_coverage(raw_records, required_questions),
        "scored_sha256": file_sha256(scored_path),
        "labels_sha256": labels_sha256,
        "labels_present": labels_path.exists(),
        "evaluated_alert_ids_sha256": sha256_json(sorted(ids)),
        "evaluated_alert_count": len(ids),
        "input_fingerprints": input_fingerprints(records),
        "summaries": summarize_analysis(analysis),
    }


def nested_get(value: Any, path: tuple[str, ...]) -> Any:
    for key in path:
        if not isinstance(value, dict):
            return None
        value = value.get(key)
    return value


def comparable_config(analysis: dict[str, Any]) -> dict[str, Any]:
    config = analysis.get("config") if isinstance(analysis.get("config"), dict) else {}
    result = {
        "primary_target": analysis.get("primary_target"),
        "target_recalls": analysis.get("target_recalls"),
        "split": config.get("split"),
    }
    for key in FAIRNESS_CONFIG_KEYS:
        if key in config:
            result[key] = config[key]
    # Native serialized names differ slightly from CLI spelling; retain all
    # deterministic analysis controls rather than only a hand-picked subset.
    for key in ("bootstrap_resamples", "bootstrap_seed", "seed", "dedupe_window_secs", "dedupe", "split_repeats", "uncertainty_confidence", "fact_rules_sha256", "evidence_class"):
        if key in config and config[key] is not None:
            result[key] = config[key]
    return result


def fairness_report(runs: list[dict[str, Any]]) -> dict[str, Any]:
    errors: list[str] = []
    warnings: list[str] = []
    baseline = runs[0]

    def compare_field(key: str, getter, *, warning: bool = False) -> None:
        base = getter(baseline)
        for run in runs[1:]:
            value = getter(run)
            if value != base:
                message = f"{key}_differs:{baseline['name']}≠{run['name']}"
                (warnings if warning else errors).append(message)

    compare_field("evaluated_alert_ids", lambda r: r["evaluated_alert_ids_sha256"])
    compare_field("evaluated_alert_count", lambda r: r["evaluated_alert_count"])
    compare_field("analysis_config", lambda r: comparable_config(r["analysis"]))
    compare_field("pack_sha256", lambda r: r["manifest_facts"].get("pack_sha256"))
    compare_field("policy_sha256", lambda r: r["manifest_facts"].get("policy_sha256"))
    compare_field("evidence_class", lambda r: r["manifest_facts"].get("evidence_class"))
    compare_field("analysis_schema", lambda r: r["analysis"].get("schema"))
    compare_field("manifest_arms", lambda r: r["manifest_facts"].get("arms"), warning=True)
    compare_field("analysis_arm_summaries", lambda r: sorted(r.get("summaries", {})), warning=True)
    available_label_runs = [run for run in runs if run["labels_sha256"]]
    if available_label_runs:
        label_reference = available_label_runs[0]
        for run in available_label_runs[1:]:
            if run["labels_sha256"] != label_reference["labels_sha256"]:
                errors.append(f"labels_sha256_differs:{label_reference['name']}≠{run['name']}")
    for run in runs:
        if not run["labels_sha256"]:
            warnings.append(f"{run['name']}:labels_hash_unavailable")
    compare_field("split_counts", lambda r: (
        nested_get(r["analysis"], ("split", "calibration_alerts")),
        nested_get(r["analysis"], ("split", "test_alerts")),
        nested_get(r["analysis"], ("split", "calibration_positive")),
        nested_get(r["analysis"], ("split", "test_positive")),
    ))
    all_input_arms = sorted({arm for run in runs for arm in run["input_fingerprints"]})
    for arm in all_input_arms:
        present = [run for run in runs if arm in run["input_fingerprints"]]
        if len(present) < 2:
            continue
        reference = present[0]
        for run in present[1:]:
            if run["input_fingerprints"][arm] != reference["input_fingerprints"][arm]:
                errors.append(f"input_fingerprint_differs:{arm}:{reference['name']}≠{run['name']}")

    for key in ("pack_sha256", "policy_sha256", "evidence_class"):
        for run in runs:
            if not run["manifest_facts"].get(key):
                warnings.append(f"{run['name']}:{key}_unavailable")
    for run in runs:
        models_observed = run["manifest_facts"].get("models_observed") or []
        mock_model = any(str(model).startswith("mock/") for model in models_observed)
        if run["manifest_facts"].get("provider") == "mock" or mock_model:
            errors.append(f"{run['name']}:mock_provider_is_not_model_quality_evidence")
        quality = run["analysis"].get("data_quality", {})
        for key in ("duplicate_arm_lines", "content_hash_duplicates", "conflicting_label_groups_counterfactual", "conflicting_label_groups_other"):
            if quality.get(key):
                warnings.append(f"{run['name']}:{key}={quality.get(key)}")
        for key in (
            "contradictory_labels",
            "cross_split_duplicates",
            "duplicate_label_ids",
            "labels_rejected",
            "labels_without_records",
            "predefined_invalid_labels",
            "predefined_split_conflicts",
            "predefined_split_excluded",
            "skipped_only_alerts",
            "unlabelled_records",
        ):
            if quality.get(key):
                errors.append(f"{run['name']}:{key}={quality.get(key)}")
        if nested_get(run["analysis"], ("split", "invalid_split")):
            errors.append(f"{run['name']}:invalid_split")
        if run["manifest_facts"].get("status") not in {"completed", None}:
            errors.append(f"{run['name']}:manifest_status_{run['manifest_facts'].get('status')}")
        if not run["labels_present"]:
            warnings.append(f"{run['name']}:labels_not_copied_in_run_directory")
        for arm, coverage in run["coverage"].get("arms", {}).items():
            if coverage.get("alerts") != run["evaluated_alert_count"]:
                warnings.append(f"{run['name']}:{arm}:coverage_alert_count_differs_from_evaluated_set")
            primary = coverage.get("component_coverage", {}).get("primary", {})
            if primary.get("fraction") != 1.0:
                warnings.append(
                    f"{run['name']}:{arm}:primary_score_coverage={primary.get('fraction')}"
                )
        for arm, summary in run.get("summaries", {}).items():
            missing_cost = nested_get(summary, ("runtime", "missing_cost_count"))
            if missing_cost:
                warnings.append(f"{run['name']}:{arm}:missing_cost_rows={missing_cost}")
    return {
        "passed": not errors,
        "errors": sorted(set(errors)),
        "warnings": sorted(set(warnings)),
        "compared_fields": [
            "evaluated_alert_ids",
            "evaluated_alert_count",
            "analysis_config",
            "pack_sha256",
            "policy_sha256",
            "evidence_class",
            "analysis_schema",
            "labels_sha256",
            "manifest_arms",
            "analysis_arm_summaries",
            "split_counts",
            "input_fingerprints",
        ],
    }


def compare_runs(
    run_specs: list[tuple[str, Path]],
    *,
    required_questions: Iterable[str],
    target: float = 0.99,
) -> dict[str, Any]:
    if len(run_specs) < 2:
        raise ValueError("at least two runs are required for a comparison")
    names = [name for name, _ in run_specs]
    if len(names) != len(set(names)):
        raise ValueError("run names must be unique")
    runs = [inspect_run(name, path, required_questions) for name, path in run_specs]
    comparisons: dict[str, dict[str, Any]] = {}
    matched: dict[str, Any] = {}
    for arm in sorted({arm for run in runs for arm in run["summaries"]}):
        entries = []
        present = []
        for run in runs:
            summary = run["summaries"].get(arm)
            arm_json = run["analysis"].get("arms", {}).get(arm, {})
            if summary is not None and arm_json:
                entries.append((run["name"], arm_json, summary))
                present.append(run["name"])
        if len(entries) == len(runs):
            matched_recall, reductions = matched_recall_reductions(entries, target=target)
        else:
            matched_recall, reductions = None, {run["name"]: None for run in runs}
        matched[arm] = {"matched_recall": matched_recall, "benign_workload_reduction": reductions, "systems": present}
        for run in runs:
            summary = run["summaries"].get(arm)
            if summary is None:
                continue
            row = dict(summary)
            row["matched_recall"] = matched_recall
            row["matched_benign_workload_reduction"] = reductions.get(run["name"])
            comparisons.setdefault(run["name"], {})[arm] = row
    fairness = fairness_report(runs)
    return {
        "schema": COMPARISON_SCHEMA,
        "target_recall_for_matched_frontier": target,
        "systems": {
            run["name"]: {
                "path": run["path"],
                "scored_sha256": run["scored_sha256"],
                "labels_sha256": run["labels_sha256"],
                "manifest": run["manifest_facts"],
                "coverage": run["coverage"],
                "summaries": comparisons.get(run["name"], {}),
            }
            for run in runs
        },
        "matched_recall": matched,
        "fairness": fairness,
        "notes": [
            "Native analysis.json is the confirmatory metric source; Python metrics are audit helpers.",
            "Matched-recall workload reduction is descriptive and is not a model-selection criterion by itself.",
            "Provider errors and missing outputs are fail-open workload, not rows excluded from the denominator.",
        ],
    }


def percent(value: Any) -> str:
    return "—" if value is None else f"{value:.1%}"


def number(value: Any) -> str:
    return "—" if value is None else f"{value:.3f}"


def render_markdown(comparison: dict[str, Any]) -> str:
    lines = [
        "# SystemOne fair benchmark comparison",
        "",
        "All quality numbers come from native `1triage analyze` output. Coverage and fairness rows are audit controls; matched-recall workload reduction is descriptive and must not select a model or threshold by itself.",
        "",
        f"Fairness: **{'PASS' if comparison['fairness']['passed'] else 'FAIL'}**",
        "",
        "| System | Arm | Scored | Primary coverage | Review recall | Benign workload reduction | Benign reduction @ matched recall | Verdict macro-F1 | Malicious ECE / Brier | Human-review ECE / Brier | Cost / 1k alerts | Latency p50 / p95 ms | Errors |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |",
    ]
    for system, data in comparison["systems"].items():
        for arm, row in data["summaries"].items():
            input_arm = row.get("input_arm", "unenriched")
            coverage = data["coverage"].get("arms", {}).get(input_arm, {})
            status = coverage.get("status", {})
            scored = status.get("scored", 0)
            total = coverage.get("alerts", 0)
            primary = (coverage.get("component_coverage", {}).get("primary") or {}).get("fraction")
            malicious = row["test_calibration"]["is_malicious"]
            human = row["test_calibration"]["needs_human"]
            matched = row.get("matched_benign_workload_reduction")
            matched_recall = row.get("matched_recall")
            matched_text = "—" if matched is None else f"{matched:.1%} @ {matched_recall:.1%}"
            latency = (row.get("runtime") or {}).get("latency_ms") or {}
            latency_text = " / ".join((
                "—" if latency.get("p50") is None else f"{latency.get('p50'):.1f}",
                "—" if latency.get("p95") is None else f"{latency.get('p95'):.1f}",
            ))
            errors = (row.get("runtime") or {}).get("errors_by_kind") or {}
            errors_text = "—" if not errors else ", ".join(f"{kind}:{count}" for kind, count in sorted(errors.items()))
            lines.append("| " + " | ".join((
                system,
                arm,
                f"{scored}/{total}",
                percent(primary),
                percent(row.get("test_review_required_recall")),
                percent(row.get("test_benign_workload_reduction")),
                matched_text,
                number(row.get("pooled_verdict_macro_f1")),
                f"{number(malicious.get('ece'))} / {number(malicious.get('brier'))}",
                f"{number(human.get('ece'))} / {number(human.get('brier'))}",
                number((row.get("runtime") or {}).get("cost_per_1k_alerts")),
                latency_text,
                errors_text,
            )) + " |")
    lines.extend(["", "## Run provenance", "", "| System | Models observed | Evidence | Pack SHA-256 | Policy SHA-256 |", "| --- | --- | --- | --- | --- |"])
    for system, data in comparison["systems"].items():
        manifest = data.get("manifest", {})
        models = manifest.get("models_observed") or []
        models_text = "—" if not models else "<br>".join(str(model) for model in models)
        lines.append("| " + " | ".join((
            system,
            models_text,
            str(manifest.get("evidence_class") or "—"),
            str(manifest.get("pack_sha256") or "—"),
            str(manifest.get("policy_sha256") or "—"),
        )) + " |")
    if comparison["fairness"]["errors"]:
        lines += ["", "## Fairness errors", ""]
        lines += [f"- {item}" for item in comparison["fairness"]["errors"]]
    if comparison["fairness"]["warnings"]:
        lines += ["", "## Fairness warnings", ""]
        lines += [f"- {item}" for item in comparison["fairness"]["warnings"]]
    return "\n".join(lines) + "\n"


def parse_run_spec(text: str) -> tuple[str, Path]:
    if "=" not in text:
        raise ValueError("run specs must use NAME=PATH")
    name, path = text.split("=", 1)
    if not name:
        raise ValueError("run spec name must not be empty")
    return name, Path(path)


def analyze_if_needed(
    name: str,
    path: Path,
    *,
    binary: Path,
    labels: Path | None,
    out_root: Path,
    reanalyze: bool,
) -> Path:
    if (path / "analysis.json").exists() and not reanalyze:
        return path
    scored = path / "scored.jsonl"
    label_path = path / "labels.jsonl"
    if not label_path.exists() and labels is not None:
        label_path = labels
    if not scored.exists() or not label_path.exists():
        raise ValueError(f"{name}: reanalysis needs scored.jsonl and labels.jsonl or --labels")
    out = out_root / name
    out.mkdir(parents=True, exist_ok=True)
    # Preserve input artifacts in the analysis directory rather than mutating
    # original benchmark outputs. Copies are small metadata/score artifacts
    # generated by the harness, not upstream datasets.
    for file_name in ("scored.jsonl", "manifest.json", "conversion-audit.json"):
        source = path / file_name
        if source.exists() and source.resolve() != (out / file_name).resolve():
            (out / file_name).write_bytes(source.read_bytes())
    if label_path.resolve() != (out / "labels.jsonl").resolve():
        (out / "labels.jsonl").write_bytes(label_path.read_bytes())
    cmd = [
        str(binary),
        "analyze",
        "--scored",
        str(out / "scored.jsonl"),
        "--labels",
        str(out / "labels.jsonl"),
        "--out",
        str(out),
    ]
    if (out / "manifest.json").exists():
        cmd += ["--manifest", str(out / "manifest.json")]
    try:
        completed = subprocess.run(cmd, text=True, capture_output=True, timeout=600)
    except subprocess.TimeoutExpired as error:
        raise ValueError(f"{name}: 1triage analyze timed out after 600 seconds") from error
    (out / "analyze.log").write_text(completed.stdout + completed.stderr, encoding="utf-8")
    if completed.returncode != 0:
        raise ValueError(f"{name}: 1triage analyze exited {completed.returncode}; see {out / 'analyze.log'}")
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", action="append", required=True, help="NAME=RUN_DIR; repeat at least twice")
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--target", type=float, default=0.99)
    parser.add_argument("--bin", type=Path, default=None, help="1triage binary for missing analysis or --reanalyze")
    parser.add_argument("--labels", type=Path, default=None, help="fallback labels JSONL for reanalysis")
    parser.add_argument("--reanalyze", action="store_true", help="rerun native analysis into OUT/reanalyzed/NAME")
    args = parser.parse_args(argv)

    try:
        specs = [parse_run_spec(text) for text in args.run]
        if args.reanalyze or any(not (path / "analysis.json").exists() for _, path in specs):
            if args.bin is None:
                raise ValueError("--bin is required when analysis.json is missing or --reanalyze is used")
            binary = args.bin.resolve()
            reanalyzed_root = args.out / "reanalyzed"
            specs = [
                (name, analyze_if_needed(name, path, binary=binary, labels=args.labels, out_root=reanalyzed_root, reanalyze=args.reanalyze))
                for name, path in specs
            ]
        comparison = compare_runs(specs, required_questions=load_question_specs().keys(), target=args.target)
        args.out.mkdir(parents=True, exist_ok=True)
        write_json(args.out / "comparison.json", comparison)
        (args.out / "comparison.md").write_text(render_markdown(comparison), encoding="utf-8")
    except (OSError, ValueError, json.JSONDecodeError) as error:
        print(f"systemone-eval compare: {error}", file=sys.stderr)
        return 2
    print(f"wrote {args.out / 'comparison.json'} and {args.out / 'comparison.md'}")
    print(f"fairness: {'PASS' if comparison['fairness']['passed'] else 'FAIL'}")
    return 0 if comparison["fairness"]["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
