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
       python eval/tools/summarize_results.py --combined ROOT [ROOT ...] --out DIRECTORY
"""
import argparse
import html
import json
import math
import sys
from pathlib import Path

MAIN_ARMS = ["escalate_all", "siem_severity", "deterministic", "deterministic_enriched",
             "model", "model_enriched", "pipeline", "hybrid", "pipeline_default_policy"]
EXPLORATORY = ["model[verdict_attention]", "model_enriched[verdict_attention]",
               "pipeline[verdict_attention]", "pipeline[no_uncertainty]",
               "pipeline[wilson_margin]", "deterministic_enriched[wilson_margin]"]
DATASETS = ["corpus", "oracle", "mfaks", "injection", "secalertbench", "wazuh-lab"]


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


def combined_cost(run_dir):
    scored = run_dir / "scored.jsonl"
    charges = []
    if scored.exists():
        try:
            with scored.open(encoding="utf-8") as stream:
                for number, line in enumerate(stream, 1):
                    try:
                        record = json.loads(line)
                    except json.JSONDecodeError:
                        if not line.endswith("\n"):
                            print(f"ignoring incomplete final record in {scored}", file=sys.stderr)
                            break
                        raise ValueError(f"invalid JSON at line {number}")
                    charge = record.get("charged_usd")
                    if charge is not None:
                        if isinstance(charge, bool) or not isinstance(charge, (int, float)) or not math.isfinite(charge):
                            raise ValueError(f"invalid charged_usd at line {number}")
                        charges.append(charge)
        except (OSError, UnicodeError, ValueError, AttributeError) as error:
            print(f"cannot read charges from {scored}: {error}; using manifest", file=sys.stderr)
            charges = []
        if charges:
            return math.fsum(charges), "scored.jsonl"
    manifest_path = run_dir / "manifest.json"
    if manifest_path.exists():
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            value = manifest.get("run_cost_usd")
            if not isinstance(value, bool) and isinstance(value, (int, float)) and math.isfinite(value):
                return value, "manifest"
        except (OSError, UnicodeError, json.JSONDecodeError, AttributeError) as error:
            print(f"cannot read cost from {manifest_path}: {error}", file=sys.stderr)
    return None, None


def combined_digests(roots):
    digests = []
    for root in roots:
        if not root.is_dir():
            print(f"skipping missing results root {root}", file=sys.stderr)
            continue
        for analysis_path in sorted(root.glob("*/*/analysis.json")):
            run_dir = analysis_path.parent
            try:
                row = digest(run_dir)
                row["suite"] = root.name
                row["run_cost_usd"], row["run_cost_source"] = combined_cost(run_dir)
                digests.append(row)
            except (OSError, UnicodeError, ValueError, KeyError, TypeError, AttributeError) as error:
                print(f"skipping incomplete run {run_dir}: {error}", file=sys.stderr)
    order = {name: index for index, name in enumerate(DATASETS)}
    return sorted(digests, key=lambda row: (
        order.get(row["dataset"], len(order)), row["dataset"], row["suite"], row["model"]))


def md_text(value):
    if value is None:
        return "—"
    return html.escape(str(value)).replace("|", r"\|").replace("\n", " ").replace("\r", " ")


def interval_metric(value, interval, signed=False):
    if value is None:
        return "—"
    value_text = f"{100 * value:+.1f}" if signed else f"{100 * value:.1f}"
    return value_text + ci(interval)


def labeled_pct(value):
    return f"{pct(value)}%" if value is not None else "—"


def combined_markdown(digests):
    out = ["# Combined evaluation results", ""]
    current = None
    for index, row in enumerate(digests):
        if row["dataset"] != current:
            current = row["dataset"]
            out.extend([
                f"## {md_text(current)}", "",
                "| Suite | Model | Test alerts / review-required | Comparator (WR %, recall %) | Pipeline WR % [95% CI] | Pipeline recall % (missed) | ΔWR pp [95% CI] | Hybrid WR % | Hybrid ΔWR pp [95% CI] | Model AUROC | Comparator AUROC | Run cost USD | Models observed |",
                "| --- | --- | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |",
            ])
        arms = row["arms"]
        pipeline = arms.get("pipeline", {})
        hybrid = arms.get("hybrid", {})
        comparator_name = pipeline.get("comparator")
        comparator = arms.get(comparator_name, {})
        split = row.get("split") or {}
        observed = row.get("models_observed")
        if isinstance(observed, list):
            observed = ", ".join(str(item) for item in observed) or None
        cost = row["run_cost_usd"]
        cells = [
            md_text(row["suite"]), md_text(row["model"]),
            f"{md_text(split.get('test_alerts'))} / {md_text(split.get('test_positive'))}",
            f"{md_text(comparator_name)} ({labeled_pct(comparator.get('workload_reduction'))}, {labeled_pct(comparator.get('recall'))})"
            if comparator_name else "—",
            interval_metric(pipeline.get("workload_reduction"), pipeline.get("workload_reduction_ci")),
            f"{pct(pipeline.get('recall'))} ({md_text(pipeline.get('missed'))})",
            interval_metric(pipeline.get("delta_workload_reduction"), pipeline.get("delta_ci"), signed=True),
            pct(hybrid.get("workload_reduction")),
            interval_metric(hybrid.get("delta_workload_reduction"), hybrid.get("delta_ci"), signed=True),
            num(arms.get("model", {}).get("auroc"), ".3f") or "—",
            num(comparator.get("auroc"), ".3f") or "—",
            f"${cost:.6f}" if cost is not None else "—",
            md_text(observed),
        ]
        out.append("| " + " | ".join(cells) + " |")
        next_index = index + 1
        if next_index == len(digests) or digests[next_index]["dataset"] != current:
            out.append("")
    out.append("*mfaks rows can differ in test size when a model ran on the 1,200-window sample.*")
    return "\n".join(out)


def suite_marker(index, x, y, color):
    shape = index % 4
    if shape == 0:
        return f'<circle cx="{x}" cy="{y}" r="4" fill="{color}"/>'
    if shape == 1:
        return f'<rect x="{x - 4}" y="{y - 4}" width="8" height="8" fill="{color}"/>'
    if shape == 2:
        return f'<path d="M{x} {y - 5} l5 9 h-10 z" fill="{color}"/>'
    return f'<path d="M{x} {y - 5} l5 5 -5 5 -5 -5 z" fill="{color}"/>'


def combined_forest(digests, path):
    rows = [row for row in digests
            if row["arms"].get("pipeline", {}).get("available")
            and row["arms"]["pipeline"].get("delta_workload_reduction") is not None]
    suites = sorted({row["suite"] for row in rows})
    palette = ["#0072B2", "#D55E00", "#009E73", "#CC79A7", "#E69F00", "#56B4E9", "#000000"]
    styles = {suite: (index, palette[index % len(palette)]) for index, suite in enumerate(suites)}
    legend_rows = max(1, (len(suites) + 3) // 4)
    width, left, right, row_h = 1000, 330, 40, 26
    top = 58 + legend_rows * 22
    groups = sum(index == 0 or row["dataset"] != rows[index - 1]["dataset"]
                 for index, row in enumerate(rows))
    height = top + groups * 24 + len(rows) * row_h + 65

    def x(value):
        return left + (value + 1.0) * (width - left - right) / 2

    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" font-family="system-ui,sans-serif" font-size="12">',
        "<title>Pipeline workload-reduction difference versus comparator, by dataset and suite</title>",
        f'<text x="{left}" y="20" font-weight="600">ΔWR (pipeline − comparator), 95% cluster-bootstrap CI</text>',
    ]
    for index, suite in enumerate(suites):
        marker_index, color = styles[suite]
        legend_x, legend_y = 24 + (index % 4) * 230, 40 + (index // 4) * 22
        parts.append(suite_marker(marker_index, legend_x, legend_y, color))
        parts.append(f'<text x="{legend_x + 12}" y="{legend_y + 4}">{html.escape(suite)}</text>')
    parts.append(f'<line x1="{x(0)}" y1="{top - 10}" x2="{x(0)}" y2="{height - 40}" stroke="#555" stroke-dasharray="4 3"/>')
    for tick in [-1, -0.5, 0, 0.5, 1]:
        parts.append(f'<text x="{x(tick)}" y="{height - 20}" text-anchor="middle">{int(tick * 100)} pp</text>')
    y = top
    previous = None
    for row in rows:
        if row["dataset"] != previous:
            previous = row["dataset"]
            parts.append(f'<text x="12" y="{y + 13}" font-weight="600">{html.escape(previous)}</text>')
            y += 24
        pipeline = row["arms"]["pipeline"]
        marker_index, color = styles[row["suite"]]
        midpoint = y + row_h / 2
        label = f"{row['suite']} / {row['model']}"
        parts.append(f'<text x="{left - 10}" y="{midpoint + 4}" text-anchor="end">{html.escape(label)}</text>')
        interval = pipeline.get("delta_ci") or {}
        if interval.get("lower") is not None and interval.get("upper") is not None:
            parts.append(f'<line x1="{x(interval["lower"])}" y1="{midpoint}" x2="{x(interval["upper"])}" y2="{midpoint}" stroke="{color}" stroke-width="2"/>')
        parts.append(suite_marker(marker_index, x(pipeline["delta_workload_reduction"]), midpoint, color))
        y += row_h
    parts.append("</svg>")
    path.write_text("\n".join(parts) + "\n", encoding="utf-8")


def combined_main(argv):
    parser = argparse.ArgumentParser(description="Combine evaluation results from multiple suites")
    parser.add_argument("--combined", nargs="+", type=Path, required=True, metavar="ROOT")
    parser.add_argument("--out", type=Path, required=True, metavar="DIRECTORY")
    args = parser.parse_args(argv)
    digests = combined_digests(args.combined)
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "summary-all.json").write_text(json.dumps(digests, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    (args.out / "summary-all.md").write_text(combined_markdown(digests) + "\n", encoding="utf-8")
    combined_forest(digests, args.out / "forest-all.svg")
    print(f"summarised {len(digests)} runs from {len(args.combined)} suites into {args.out}")


def main():
    if "--combined" in sys.argv[1:]:
        combined_main(sys.argv[1:])
        return
    root = Path(sys.argv[1] if len(sys.argv) > 1 else "eval/results/local")
    runs = sorted(p.parent for p in root.glob("*/*/analysis.json"))
    digests = [digest(r) for r in runs]
    (root / "summary.json").write_text(json.dumps(digests, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    (root / "summary.md").write_text(markdown(digests) + "\n", encoding="utf-8")
    forest(digests, root / "forest.svg")
    print(f"summarised {len(digests)} runs into {root}")


if __name__ == "__main__":
    main()
