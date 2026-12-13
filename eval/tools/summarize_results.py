#!/usr/bin/env python3
"""Summarise comparative-evaluation runs into tables and a forest plot.

Reads every <results>/<dataset>/<model>/analysis.json (+ manifest.json) and
writes, into <results>:
  summary.json   machine-readable digest (one entry per dataset x model)
  summary.md     Markdown tables used by docs/research/report.md
  forest.svg     ΔWR (pipeline − comparator) with 95% CIs at the primary target

All numbers are copied from analysis.json; nothing is recomputed here except
formatting, so every table cell is traceable to a run artifact.

Usage: python eval/tools/summarize_results.py [eval/results/local]
"""
import json
import sys
from pathlib import Path

MAIN_ARMS = ["escalate_all", "siem_severity", "deterministic", "deterministic_enriched",
             "model", "model_enriched", "pipeline", "hybrid", "pipeline_default_policy"]
EXPLORATORY = ["model[verdict_attention]", "model_enriched[verdict_attention]",
               "pipeline[verdict_attention]", "pipeline[no_uncertainty]",
               "pipeline[wilson_margin]", "deterministic_enriched[wilson_margin]"]


def pct(x):
    return "—" if x is None else f"{100 * x:.1f}"


def ci(c):
    if not c or c.get("lower") is None:
        return ""
    return f" [{100 * c['lower']:.1f}, {100 * c['upper']:.1f}]"


def num(x, fmt):
    return "" if x is None else format(x, fmt)


def target_row(arm_value):
    if not arm_value or not arm_value.get("available", True) or not arm_value.get("targets"):
        return None
    return arm_value["targets"][0]


def arm_digest(value, row):
    delta = row.get("delta_bootstrap") or {}
    return {
        "threshold": row.get("threshold"),
        "workload_reduction": row.get("workload_reduction"),
        "workload_reduction_ci": row.get("workload_reduction_ci"),
        "recall": row.get("recall"),
        "recall_ci": row.get("recall_ci"),
        "missed": row.get("missed_count"),
        "investigations": row.get("investigations"),
        "precision": row.get("precision"),
        "comparator": row.get("comparator"),
        "delta_workload_reduction": row.get("delta_workload_reduction"),
        "delta_ci": delta.get("ci"),
        "p_delta_nonpositive": delta.get("probability_nonpositive"),
        "auroc": (value.get("discrimination") or {}).get("auroc"),
        "forced_counts": row.get("forced_counts"),
    }


def digest(run_dir: Path):
    analysis = json.loads((run_dir / "analysis.json").read_text(encoding="utf-8"))
    manifest_path = run_dir / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8")) if manifest_path.exists() else {}
    arms = {}
    for name in MAIN_ARMS:
        value = analysis["arms"].get(name)
        row = target_row(value)
        arms[name] = {"available": False} if row is None else {"available": True, **arm_digest(value, row)}
    exploratory = {}
    for name in EXPLORATORY:
        value = (analysis.get("exploratory") or {}).get(name)
        row = target_row(value)
        if row is not None:
            exploratory[name] = arm_digest(value, row)
    contrast = {k: v.get("accuracy") for k, v in (analysis.get("contrast_pairs") or {}).items()
                if isinstance(v, dict) and "accuracy" in v}
    robustness = analysis.get("split_robustness") or {}
    split_rob = {k: {"fraction_below_target": v.get("fraction_below_target"),
                     "median_recall": (v.get("test_recall") or {}).get("median"),
                     "median_workload_reduction": (v.get("workload_reduction") or {}).get("median"),
                     "median_delta": (v.get("delta_workload_reduction") or {}).get("median"),
                     "mean_missed": v.get("mean_missed")}
                 for k, v in (robustness.get("arms") or {}).items()}
    runtime = {}
    for arm, r in (analysis.get("runtime") or {}).items():
        count = r.get("count") or 0
        runtime[arm] = {
            "count": count,
            "p50_ms": (r.get("latency_ms") or {}).get("p50"),
            "p95_ms": (r.get("latency_ms") or {}).get("p95"),
            "tokens_per_alert": (r.get("input_tokens", 0) + r.get("output_tokens", 0)) / count if count else None,
            "errors": sum((r.get("errors_by_kind") or {}).values()),
            "reported_cost_usd": r.get("reported_cost_usd"),
        }
    return {
        "dataset": run_dir.parent.name,
        "model": run_dir.name,
        "primary_target": analysis.get("primary_target"),
        "config": analysis.get("config"),
        "split": analysis.get("split"),
        "data_quality": analysis.get("data_quality"),
        "evidence_class": manifest.get("evidence_class"),
        "models_observed": manifest.get("models_observed"),
        "arms": arms,
        "exploratory": exploratory,
        "contrast_pairs": contrast,
        "split_robustness": split_rob,
        "robustness": analysis.get("robustness"),
        "runtime": runtime,
    }


def table_row(name, a, with_p=True):
    if not a.get("available", True):
        return f"| {name} | n/a | | | |" + (" |" if with_p else "") + " |"
    dl = a.get("delta_workload_reduction")
    delta = "" if dl is None else f"{100 * dl:+.1f}{ci(a.get('delta_ci'))}"
    cells = [name, f"{pct(a['workload_reduction'])}{ci(a.get('workload_reduction_ci'))}",
             pct(a["recall"]), str(a["missed"]), delta]
    if with_p:
        cells.append(num(a.get("p_delta_nonpositive"), ".2f"))
    cells.append(num(a.get("auroc"), ".3f"))
    return "| " + " | ".join(cells) + " |"


def markdown(digests):
    out = []
    for d in digests:
        s = d["split"] or {}
        out.append(f"### {d['dataset']} — {d['model']}\n")
        out.append(
            f"Evidence class: {d['evidence_class']}; test alerts {s.get('test_alerts')} "
            f"({s.get('test_positive')} review-required); calibration {s.get('calibration_alerts')} "
            f"({s.get('calibration_positive')}); dedupe {(d['config'] or {}).get('dedupe')}; "
            f"bootstrap clusters {s.get('bootstrap_clusters_test')}.\n")
        out.append("| arm | WR % [95% CI] | recall % | missed | ΔWR vs comparator, pp [95% CI] | P(Δ≤0) | AUROC |")
        out.append("| --- | ---: | ---: | ---: | ---: | ---: | ---: |")
        comparator = None
        for name in MAIN_ARMS:
            a = d["arms"][name]
            comparator = comparator or a.get("comparator")
            out.append(table_row(name, a))
        out.append(f"\nComparator (chosen on the calibration split): `{comparator}`.\n")
        if d["exploratory"]:
            out.append("Exploratory (not pre-registered):\n")
            out.append("| arm | WR % [95% CI] | recall % | missed | ΔWR pp [95% CI] | AUROC |")
            out.append("| --- | ---: | ---: | ---: | ---: | ---: |")
            for name, a in d["exploratory"].items():
                out.append(table_row(name, a, with_p=False))
            out.append("")
        if d["contrast_pairs"]:
            out.append("Contrast-pair ordering accuracy (exploratory, pooled over splits): "
                       + ", ".join(f"{k} {v:.3f}" for k, v in d["contrast_pairs"].items()) + "\n")
        rob = {k: v for k, v in d["split_robustness"].items() if v.get("fraction_below_target") is not None}
        if rob:
            out.append("Repeated random splits — fraction of repeats with test recall below target: "
                       + ", ".join(f"{k} {v['fraction_below_target']:.2f}" for k, v in rob.items()) + "\n")
        parts = []
        for arm, r in d["runtime"].items():
            if r.get("p50_ms") is None:
                continue
            parts.append(f"{arm}: p50 {r['p50_ms']:.0f} ms, p95 {r['p95_ms']:.0f} ms, "
                         f"{r['tokens_per_alert']:.0f} tokens/alert, errors {r['errors']}")
        if parts:
            out.append("Runtime: " + "; ".join(parts) + "\n")
    return "\n".join(out)


def forest(digests, path: Path):
    rows = [(f"{d['dataset']} / {d['model']}", d["arms"].get("pipeline", {})) for d in digests]
    rows = [(label, a) for label, a in rows
            if a.get("available") and a.get("delta_workload_reduction") is not None]
    width, left, right, top, row_h = 860, 260, 40, 50, 26
    height = top + row_h * len(rows) + 60
    lo, hi = -1.0, 1.0

    def x(v):
        return left + (v - lo) / (hi - lo) * (width - left - right)

    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
        'font-family="system-ui,sans-serif" font-size="12">',
        "<title>Workload-reduction difference, pipeline minus comparator, at the primary recall target</title>",
        f'<text x="{left}" y="20" font-weight="600">ΔWR (pipeline − best deterministic comparator), '
        "95% cluster-bootstrap CI</text>",
        f'<line x1="{x(0)}" y1="{top - 10}" x2="{x(0)}" y2="{height - 40}" stroke="#555" stroke-dasharray="4 3"/>',
    ]
    for tick in [-1, -0.5, 0, 0.5, 1]:
        parts.append(f'<text x="{x(tick)}" y="{height - 20}" text-anchor="middle">{int(tick * 100)} pp</text>')
    for i, (label, a) in enumerate(rows):
        y = top + i * row_h + row_h / 2
        c = a.get("delta_ci") or {}
        parts.append(f'<text x="{left - 10}" y="{y + 4}" text-anchor="end">{label}</text>')
        if c.get("lower") is not None:
            parts.append(f'<line x1="{x(c["lower"])}" y1="{y}" x2="{x(c["upper"])}" y2="{y}" '
                         'stroke="#0072B2" stroke-width="2"/>')
        parts.append(f'<circle cx="{x(a["delta_workload_reduction"])}" cy="{y}" r="4" fill="#D55E00"/>')
    parts.append("</svg>")
    path.write_text("\n".join(parts) + "\n", encoding="utf-8")


def main():
    root = Path(sys.argv[1] if len(sys.argv) > 1 else "eval/results/local")
    runs = sorted(p.parent for p in root.glob("*/*/analysis.json"))
    digests = [digest(r) for r in runs]
    (root / "summary.json").write_text(json.dumps(digests, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    (root / "summary.md").write_text(markdown(digests) + "\n", encoding="utf-8")
    forest(digests, root / "forest.svg")
    print(f"summarised {len(digests)} runs into {root}")


if __name__ == "__main__":
    main()
