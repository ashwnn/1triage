"""Run the native 1triage holdouts and summarize their offline analyses."""
import argparse
import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HIST = "eval/operational/historical-replay"
LAB = "eval/operational/wazuh-lab"
SUITES = {
    "corpus": ["eval", "--directory", "eval/alerts"],
    "wazuh-lab": ["replay", "--source", "wazuh", "--input", f"{LAB}/alerts.jsonl",
                  "--labels", f"{LAB}/dispositions.jsonl", "--evidence-class", "integration"],
    "historical-replay": ["replay", "--source", "generic", "--input", f"{HIST}/alerts.jsonl",
                          "--labels", f"{HIST}/dispositions.jsonl", "--fact-rules",
                          f"{HIST}/fact-rules.yaml"],
}


def macro_f1(matrix):
    classes = (set(matrix) | {p for row in matrix.values() for p in row}) - {"missing"}
    scores = []
    for c in classes:
        tp = matrix.get(c, {}).get(c, 0)
        total = sum(matrix.get(c, {}).values()) + sum(row.get(c, 0) for row in matrix.values())
        if total:
            scores.append(2 * tp / total)
    return sum(scores) / len(scores) if scores else None


def summarize(analysis):
    summary = {}
    for arm in ("deterministic", "deterministic_enriched", "model", "model_enriched"):
        targets = analysis["arms"].get(arm, {}).get("targets") or []
        row = next((r for r in targets if r["target_recall"] == analysis["primary_target"]), None)
        if row is None:
            continue
        benign = row["n_alerts"] - row["n_positive"]
        benign_escalated = row["escalated_alerts"] - (row["n_positive"] - row["missed_count"])
        answer_arm = {"model": "unenriched", "model_enriched": "enriched"}.get(arm)
        verdict = analysis["classification"].get(answer_arm, {}).get("verdict") or {}
        matrix = verdict.get("confusion_matrix", {})
        malicious = matrix.get("malicious", {})
        malicious_n = sum(malicious.values())
        cal = analysis["calibration"].get(answer_arm) or {}
        summary[arm] = {
            "target_calibration_recall": row["target_recall"],
            "observed_calibration_recall": row["calibration_recall"],
            "test_review_required_recall": row["recall"],
            "test_benign_workload_reduction": (benign - benign_escalated) / benign if benign else None,
            "test_missed_review_required": row["missed_count"],
            "pooled_malicious_verdict_fn_rate": 1 - malicious.get("malicious", 0) / malicious_n
            if malicious_n else None,
            "pooled_verdict_labeled_scored": verdict.get("count"),
            "pooled_verdict_macro_f1": macro_f1(matrix),
            "test_calibration": {
                k: {m: v.get(m) for m in ("ece", "brier")} for k, v in cal.items()
                if k in ("is_malicious", "needs_human") and isinstance(v, dict)
            },
            "pooled_contrast_pair_ordering_accuracy": (analysis.get("contrast_pairs") or {}).get(arm, {}).get("accuracy"),
        }
    return summary


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--config", type=Path, default=ROOT / "scene1/baseline.yaml")
    p.add_argument("--bin", type=Path, default=ROOT / "target/release/1triage")
    p.add_argument("--suite", choices=SUITES, action="append")
    p.add_argument("--limit", type=int, help="Smoke only; not a quality result")
    p.add_argument("--summarize-only", action="store_true")
    p.add_argument("--compare-baselines", action="store_true", help="Show deterministic policies in replay reports")
    args = p.parse_args()
    config = args.config.resolve()
    for suite in args.suite or SUITES:
        out = args.out.resolve() / suite
        if not args.summarize_only:
            out.mkdir(parents=True, exist_ok=True)
            run_config = config
            if suite == "historical-replay":
                import yaml
                merged = yaml.safe_load(config.read_text())
                pit = yaml.safe_load((ROOT / HIST / "config-pit-day1.yaml").read_text())
                merged.update({key: pit[key] for key in ("tenancy", "enrichment")})
                run_config = out / "config.yaml"
                run_config.write_text(yaml.safe_dump(merged), encoding="utf-8")
            cmd = [str(args.bin.resolve()), *SUITES[suite], "--config", str(run_config),
                   "--out", str(out), "--arms", "unenriched,enriched", "--resume"]
            if args.limit is not None:
                cmd += ["--limit", str(args.limit)]
            if args.compare_baselines and SUITES[suite][0] == "replay":
                cmd += ["--compare-baselines"]
            with (out / "run.log").open("w") as log:
                result = subprocess.run(cmd, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT)
            if result.returncode:
                raise SystemExit(f"{suite}: 1triage exited {result.returncode}; see {out / 'run.log'}")
        summary = summarize(json.loads((out / "analysis.json").read_text()))
        (out / "scene1-metrics.json").write_text(json.dumps(summary, indent=2) + "\n")
        print(suite, json.dumps(summary))


if __name__ == "__main__":
    main()
