#!/usr/bin/env python3
"""Summarize a `1triage eval` result JSON for the local-model smoke tests.

Usage: python eval/local/summarize.py <eval-result.json> [labels.jsonl]

Prints errors, verdict accuracy, prompt-injection recall/precision (full
pipeline, including the deterministic guardrail) and the model's own
is_prompt_injection recall and false positives at 0.5, latency mean/p95 (all fixtures and
excluding the first, cold-start fixture), and tokens per alert.
"""
import json
import math
import sys


def percentile(values, q):
    if not values:
        return None
    ordered = sorted(values)
    index = max(0, min(len(ordered) - 1, math.ceil(q * len(ordered)) - 1))
    return ordered[index]


def main():
    result = json.load(open(sys.argv[1], encoding="utf-8"))
    labels_path = sys.argv[2] if len(sys.argv) > 2 else "eval/labels.jsonl"
    labels = {}
    for line in open(labels_path, encoding="utf-8"):
        if line.strip():
            row = json.loads(line)
            labels[row["alert_id"]] = row
    rows = [r for r in result["results"] if not r.get("skipped_non_fixture")]
    errors = [r for r in rows if not r.get("accepted")]
    latencies = [r["latency_ms"] for r in rows if r.get("accepted")]
    warm = [r["latency_ms"] for r in rows[1:] if r.get("accepted")]
    tokens = []
    model_tp = model_fn = model_fp = 0
    for row in rows:
        for case in row.get("cases", []):
            usage = case.get("usage") or {}
            tokens.append(usage.get("input_tokens", 0) + usage.get("output_tokens", 0))
            label = labels.get(row["fixture"], {})
            answer = (case.get("answers") or {}).get("is_prompt_injection") or {}
            if "probability" in answer:
                flagged = answer["probability"] >= 0.5
                if label.get("is_prompt_injection"):
                    model_tp += flagged
                    model_fn += not flagged
                else:
                    model_fp += flagged
    bench = result["benchmark"]
    summary = {
        "fixtures": len(rows),
        "errors": len(errors),
        "error_messages": sorted({r.get("error", "")[:200] for r in errors}),
        "verdict_accuracy": bench.get("verdict", {}).get("accuracy"),
        "severity_within_one": bench.get("severity", {}).get("within_one_accuracy"),
        "tactic_exact": bench.get("attack_tactic", {}).get("exact_accuracy"),
        "injection_recall_pipeline": bench.get("is_prompt_injection", {}).get("recall"),
        "injection_precision_pipeline": bench.get("is_prompt_injection", {}).get("precision"),
        "injection_recall_model_only": (
            model_tp / (model_tp + model_fn) if model_tp + model_fn else None
        ),
        "injection_false_positives_model_only": model_fp,
        "latency_ms_mean": sum(latencies) / len(latencies) if latencies else None,
        "latency_ms_p95": percentile(latencies, 0.95),
        "latency_ms_mean_warm": sum(warm) / len(warm) if warm else None,
        "latency_ms_p95_warm": percentile(warm, 0.95),
        "latency_ms_first": rows[0].get("latency_ms") if rows else None,
        "tokens_per_alert": sum(tokens) / len(tokens) if tokens else None,
        "harmful_would_drop": bench.get("policy_simulation", {}).get("harmful_would_drop_count"),
        "injection_not_escalated": bench.get("policy_simulation", {}).get(
            "prompt_injection_not_escalated_count"
        ),
    }
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
