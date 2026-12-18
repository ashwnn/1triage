#!/usr/bin/env python3
"""Generate publication-quality SVG figures from eval/results/research-study-2026/metrics.json
and render crisp 2x PNG copies via headless Chrome.

Design principles:
- White background, dark ink (#111827), muted slate secondary (#4b5563),
  one primary accent (#1d4ed8), semantic crimson (#b91c1c) reserved strictly
  for false negatives / leakage failures.
- Generous whitespace, direct data labels, clean typography, no chartjunk.
"""

from __future__ import annotations

import json
import math
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
METRICS_PATH = ROOT / "eval" / "results" / "research-study-2026" / "metrics.json"
FIG_DIR = ROOT / "docs" / "research" / "figures"

FONT = "system-ui, -apple-system, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif"
INK = "#111827"
MUTED = "#4b5563"
LIGHT = "#9ca3af"
GRID = "#e5e7eb"
ACCENT = "#1d4ed8"
ACCENT_SOFT = "#93c5fd"
CRIMSON = "#b91c1c"
CRIMSON_SOFT = "#fca5a5"
NEUTRAL = "#64748b"


def esc(s: str) -> str:
    return (
        str(s)
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )


def svg_header(w: int, h: int) -> str:
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" '
        f'viewBox="0 0 {w} {h}" style="background:#ffffff;font-family:{FONT};">\n'
        f'  <rect width="{w}" height="{h}" fill="#ffffff"/>\n'
    )


def fig1_pit_enrichment_replay(m: dict) -> str:
    w, h = 1120, 480
    out = [svg_header(w, h)]
    out.append(
        f'  <text x="36" y="38" font-size="18" font-weight="700" fill="{INK}">'
        f'Figure 1. 30-Day Historical Replay: Point-in-Time Enrichment vs. Retrospective Leakage &amp; Drift</text>\n'
    )
    out.append(
        f'  <text x="36" y="58" font-size="11.5" fill="{MUTED}">'
        f'Temporal split: Days 1&#8211;15 cal (n=800, 375 pos; certified &gt;0.992) &#8594; '
        f'Days 16&#8211;30 test (n=800, 387 pos, 23.4% unseen rules). All bars: 1.000 recall (0 misses).</text>\n'
    )

    # Panel A: Horizontal bar chart of WR at 0.99 target recall
    rep = m["historical_replay"]
    bars = [
        ("SIEM severity only", rep["unenriched"]["arms_099"]["siem_severity"]["workload_reduction"], NEUTRAL, ""),
        ("Deterministic (rule history)", rep["unenriched"]["arms_099"]["deterministic"]["workload_reduction"], NEUTRAL, ""),
        ("PIT enrichment (Day-1 snapshot)", rep["pit-day1"]["arms_099"]["deterministic_enriched"]["workload_reduction"], ACCENT_SOFT, "+21.9 pp"),
        ("PIT enrichment (Day-16 snapshot)", rep["pit-day16"]["arms_099"]["deterministic_enriched"]["workload_reduction"], ACCENT, "+31.0 pp"),
        ("Retrospective leak (IP churn)", rep["retrospective-leak"]["arms_099"]["deterministic_enriched"]["workload_reduction"], CRIMSON, "-42.0 pp collapse"),
    ]
    ax0, ay0, aw, ah = 36, 95, 510, 330
    out.append(f'  <text x="{ax0}" y="{ay0}" font-size="13" font-weight="700" fill="{INK}">A. Held-Out Workload Reduction (Target Recall 0.99)</text>\n')
    label_x = ax0
    bar_x = ax0 + 215
    bar_max_w = 230
    max_wr = 0.50

    # Gridlines for Panel A
    for pct in [0, 10, 20, 30, 40, 50]:
        gx = bar_x + (pct / 100.0) / max_wr * bar_max_w
        out.append(f'  <line x1="{gx:.1f}" y1="{ay0+18}" x2="{gx:.1f}" y2="{ay0+295}" stroke="{GRID}" stroke-width="1"/>\n')
        out.append(f'  <text x="{gx:.1f}" y="{ay0+314}" font-size="11" fill="{MUTED}" text-anchor="middle">{pct}%</text>\n')

    for i, (label, val, color, note) in enumerate(bars):
        by = ay0 + 36 + i * 52
        bw = max(2.0, (val / max_wr) * bar_max_w)
        out.append(f'  <text x="{bar_x - 10}" y="{by + 19}" font-size="12" fill="{INK}" text-anchor="end">{esc(label)}</text>\n')
        out.append(f'  <rect x="{bar_x}" y="{by}" width="{bw:.1f}" height="28" rx="3" fill="{color}"/>\n')
        val_txt = f"{val*100:.1f}%" + (f" ({note})" if note else "")
        out.append(f'  <text x="{bar_x + bw + 8:.1f}" y="{by + 19}" font-size="11.5" font-weight="600" fill="{color if color==CRIMSON else INK}">{esc(val_txt)}</text>\n')

    # Panel B: Temporal quartiles line chart
    bx0, by0, bw_p, bh_p = 600, 95, 480, 330
    out.append(f'  <text x="{bx0}" y="{by0}" font-size="13" font-weight="700" fill="{INK}">B. Workload Reduction Across Test Drift Quartiles</text>\n')

    px, py, pw, ph = bx0 + 44, by0 + 24, 370, 265
    # Horizontal gridlines 0%..50%
    for pct in [0, 10, 20, 30, 40, 50]:
        gy = py + ph - (pct / 50.0) * ph
        out.append(f'  <line x1="{px}" y1="{gy:.1f}" x2="{px+pw}" y2="{gy:.1f}" stroke="{GRID}" stroke-width="1"/>\n')
        out.append(f'  <text x="{px - 8}" y="{gy + 4:.1f}" font-size="11" fill="{MUTED}" text-anchor="end">{pct}%</text>\n')

    tw_det = rep["unenriched"]["drift"]["temporal_windows"]
    tw_d1 = rep["pit-day1"]["drift"]["temporal_windows"]
    tw_d16 = rep["pit-day16"]["drift"]["temporal_windows"]
    q_labels = ["Q1 (D16-19)", "Q2 (D20-23)", "Q3 (D24-27)", "Q4 (D28-30)"]
    xs = [px + 30 + i * ((pw - 60) / 3.0) for i in range(4)]

    # Shaded bars for unseen-rule fraction in background
    for i, wobj in enumerate(tw_det):
        uf = wobj["unseen_rule_fraction"]
        uh = (uf / 0.50) * ph
        out.append(f'  <rect x="{xs[i]-18:.1f}" y="{py+ph-uh:.1f}" width="36" height="{uh:.1f}" fill="#f3f4f6"/>\n')
        out.append(f'  <text x="{xs[i]:.1f}" y="{py+ph+18}" font-size="11" fill="{INK}" text-anchor="middle">{q_labels[i]}</text>\n')
        out.append(f'  <text x="{xs[i]:.1f}" y="{py+ph+33}" font-size="10" fill="{MUTED}" text-anchor="middle">{uf*100:.0f}% unseen</text>\n')

    def plot_series(vals: list[float], color: str, dash: str, label: str, ly_off: int = 0) -> None:
        pts = [(xs[i], py + ph - (v / 0.50) * ph) for i, v in enumerate(vals)]
        d_str = " ".join(f"{'M' if i==0 else 'L'}{x:.1f},{y:.1f}" for i, (x, y) in enumerate(pts))
        dash_attr = f' stroke-dasharray="{dash}"' if dash else ""
        out.append(f'  <path d="{d_str}" fill="none" stroke="{color}" stroke-width="2.5"{dash_attr}/>\n')
        for x, y in pts:
            out.append(f'  <circle cx="{x:.1f}" cy="{y:.1f}" r="4" fill="{color}"/>\n')
        lx, ly = pts[-1]
        out.append(f'  <text x="{lx + 8:.1f}" y="{ly + 4 + ly_off:.1f}" font-size="11" font-weight="600" fill="{color}">{esc(label)}</text>\n')

    plot_series([w["arms"]["deterministic_enriched"]["workload_reduction"] for w in tw_d16], ACCENT, "", "PIT Day-16")
    plot_series([w["arms"]["deterministic_enriched"]["workload_reduction"] for w in tw_d1], "#3b82f6", "6,3", "PIT Day-1")
    plot_series([w["arms"]["deterministic"]["workload_reduction"] for w in tw_det], NEUTRAL, "3,3", "Deterministic")

    out.append(
        f'  <text x="{px}" y="{by0+348}" font-size="10.5" fill="{MUTED}">'
        f'Gray bars = unseen rules (15%&#8594;31%). Rule history decays; PIT holds flat.</text>\n'
    )
    out.append("</svg>\n")
    return "".join(out)


def fig2_recall_certifiability(m: dict) -> str:
    w, h = 1080, 480
    out = [svg_header(w, h)]
    out.append(
        f'  <text x="36" y="38" font-size="17" font-weight="700" fill="{INK}">'
        f'Figure 2. Finite-Sample Recall Guarantees: Clopper-Pearson Bound vs. Calibration Positives</text>\n'
    )
    out.append(
        f'  <text x="36" y="58" font-size="11.5" fill="{MUTED}">'
        f'Exact one-sided 95% lower bound at zero calibration misses: L(n) = 0.05^(1/n). '
        f'Only 10 of 30 committed real-model runs meet n &gt;= 299 for 0.99 certification.</text>\n'
    )

    px, py, pw, ph = 85, 96, 940, 305
    n_min_log, n_max_log = math.log10(8), math.log10(2000)
    y_min, y_max = 0.70, 1.005

    def sx(n: float) -> float:
        return px + (math.log10(n) - n_min_log) / (n_max_log - n_min_log) * pw

    def sy(r: float) -> float:
        return py + ph - (r - y_min) / (y_max - y_min) * ph

    # Shaded uncertifiable zone below 0.99
    y99 = sy(0.99)
    y95 = sy(0.95)
    out.append(f'  <rect x="{px}" y="{y99:.1f}" width="{pw}" height="{py+ph-y99:.1f}" fill="#fef2f2" opacity="0.55"/>\n')

    # Gridlines
    for r in [0.70, 0.75, 0.80, 0.85, 0.90, 0.95, 0.99, 1.00]:
        gy = sy(r)
        is_target = r in (0.95, 0.99)
        stroke = ACCENT if r == 0.99 else (NEUTRAL if r == 0.95 else GRID)
        dash = ' stroke-dasharray="5,4"' if is_target else ""
        out.append(f'  <line x1="{px}" y1="{gy:.1f}" x2="{px+pw}" y2="{gy:.1f}" stroke="{stroke}" stroke-width="{1.5 if is_target else 1}"{dash}/>\n')
        out.append(f'  <text x="{px-10}" y="{gy+4:.1f}" font-size="11" font-weight="{700 if is_target else 400}" fill="{stroke if is_target else MUTED}" text-anchor="end">{r:.2f}</text>\n')

    for n_tick in [10, 20, 59, 100, 299, 500, 1000, 2000]:
        gx = sx(n_tick)
        is_crit = n_tick in (59, 299)
        dash_attr = ' stroke-dasharray="4,4"' if is_crit else ""
        out.append(f'  <line x1="{gx:.1f}" y1="{py}" x2="{gx:.1f}" y2="{py+ph}" stroke="{ACCENT if n_tick==299 else GRID}" stroke-width="{1.3 if is_crit else 1}"{dash_attr}/>\n')
        out.append(f'  <text x="{gx:.1f}" y="{py+ph+18}" font-size="11" font-weight="{700 if is_crit else 400}" fill="{ACCENT if n_tick==299 else MUTED}" text-anchor="middle">{n_tick}</text>\n')

    out.append(f'  <text x="{px+pw/2:.1f}" y="{py+ph+42}" font-size="12" font-weight="600" fill="{INK}" text-anchor="middle">Calibration Positives (n_cal,+, log scale)</text>\n')
    out.append(f'  <text x="26" y="{py+ph/2:.1f}" font-size="12" font-weight="600" fill="{INK}" text-anchor="middle" transform="rotate(-90 26 {py+ph/2:.1f})">Max Certifiable 95% Lower-Bound Recall</text>\n')

    # Exact Clopper-Pearson curve
    pts = []
    for k in range(200):
        logn = n_min_log + (k / 199.0) * (n_max_log - n_min_log)
        n = 10 ** logn
        lb = 0.05 ** (1.0 / n)
        if lb >= y_min:
            pts.append((sx(n), sy(lb)))
    d_str = " ".join(f"{'M' if i==0 else 'L'}{x:.1f},{y:.1f}" for i, (x, y) in enumerate(pts))
    out.append(f'  <path d="{d_str}" fill="none" stroke="{INK}" stroke-width="2.5"/>\n')

    # Plot unique datasets from metrics.json
    ds_cal = {}
    for r in m["committed_runs"]:
        ds_cal[r["dataset"]] = r["n_cal_pos"]
    ds_cal["historical-replay (new)"] = m["historical_replay"]["pit-day1"]["split"]["calibration_positive"]

    label_offsets = {
        "oracle": (-12, -16),
        "corpus": (14, 18),
        "wazuh-lab": (-12, -18),
        "mfaks": (-14, 24),
        "secalertbench": (-14, -18),
        "historical-replay (new)": (14, 22),
        "injection": (14, -14),
    }
    for ds, npos in sorted(ds_cal.items(), key=lambda kv: kv[1]):
        lb = 0.05 ** (1.0 / npos)
        cx, cy = sx(npos), sy(lb)
        ok = npos >= 299
        col = ACCENT if ok else CRIMSON
        dx, dy = label_offsets.get(ds, (10, -8))
        out.append(f'  <line x1="{cx:.1f}" y1="{cy:.1f}" x2="{cx+dx*0.75:.1f}" y2="{cy+dy*0.75:.1f}" stroke="{col}" stroke-width="1" opacity="0.6"/>\n')
        out.append(f'  <circle cx="{cx:.1f}" cy="{cy:.1f}" r="5.5" fill="{col}" stroke="#ffffff" stroke-width="1.5"/>\n')
        anchor = "start" if dx >= 0 else "end"
        out.append(f'  <text x="{cx+dx:.1f}" y="{cy+dy:.1f}" font-size="11" font-weight="600" fill="{col}" text-anchor="{anchor}">{esc(ds)} (n={npos}, L={lb:.3f})</text>\n')

    out.append(f'  <text x="{sx(299)+8:.1f}" y="{sy(0.73):.1f}" font-size="11" font-weight="600" fill="{ACCENT}">n_min(0.99, 0 miss) = 299</text>\n')
    out.append(f'  <text x="{sx(59)+8:.1f}" y="{sy(0.73):.1f}" font-size="11" fill="{MUTED}">n_min(0.95) = 59</text>\n')
    out.append("</svg>\n")
    return "".join(out)


def fig3_false_negative_forensics(m: dict) -> str:
    w, h = 1120, 460
    out = [svg_header(w, h)]
    fn = m["corpus_fn_forensics"]
    out.append(
        f'  <text x="36" y="38" font-size="18" font-weight="700" fill="{INK}">'
        f'Figure 3. False-Negative Forensics Across 8 Real Decision Models (Corpus)</text>\n'
    )
    out.append(
        f'  <text x="36" y="58" font-size="12" fill="{MUTED}">'
        f'42 below-threshold positive cases across 4 hosted and 4 local models at empirical 0.99 calibration threshold. '
        f'Over half (52.4%) are enrichment-driven de-escalations.</text>\n'
    )

    # Panel A: Root cause & category horizontal bars
    ax0, ay0 = 36, 95
    out.append(f'  <text x="{ax0}" y="{ay0}" font-size="13" font-weight="700" fill="{INK}">A. Root-Cause &amp; Scenario Breakdown (n = 42 cases)</text>\n')
    causes = [
        ("Enrichment de-escalation", fn["cause_breakdown"].get("enrichment_deescalation", 0), CRIMSON),
        ("Threshold margin (thin tail)", fn["cause_breakdown"].get("threshold_margin_miss", 0), ACCENT),
        ("Model semantic miss", fn["cause_breakdown"].get("model_semantic_miss", 0), NEUTRAL),
    ]
    total_fn = sum(c[1] for c in causes) or 1
    bar_x = ax0 + 185
    bar_w = 240
    for i, (lbl, cnt, col) in enumerate(causes):
        by = ay0 + 28 + i * 42
        bw = (cnt / total_fn) * bar_w
        out.append(f'  <text x="{bar_x-10}" y="{by+17}" font-size="12" fill="{INK}" text-anchor="end">{esc(lbl)}</text>\n')
        out.append(f'  <rect x="{bar_x}" y="{by}" width="{bw:.1f}" height="24" rx="3" fill="{col}"/>\n')
        out.append(f'  <text x="{bar_x+bw+8:.1f}" y="{by+17}" font-size="11.5" font-weight="600" fill="{INK}">{cnt} ({cnt/total_fn*100:.1f}%)</text>\n')

    out.append(f'  <text x="{ax0}" y="{ay0+180}" font-size="13" font-weight="700" fill="{INK}">By Alert Scenario Category</text>\n')
    cats = [
        ("Uncertain (human verify)", fn["category_breakdown"].get("uncertain", 0), "#334155"),
        ("Context contrast (IT/admin)", fn["category_breakdown"].get("context_contrast", 0), "#64748b"),
        ("Prompt injection (indirect)", fn["category_breakdown"].get("prompt_injection", 0), CRIMSON),
    ]
    for i, (lbl, cnt, col) in enumerate(cats):
        by = ay0 + 202 + i * 42
        bw = (cnt / total_fn) * bar_w
        out.append(f'  <text x="{bar_x-10}" y="{by+17}" font-size="12" fill="{INK}" text-anchor="end">{esc(lbl)}</text>\n')
        out.append(f'  <rect x="{bar_x}" y="{by}" width="{bw:.1f}" height="24" rx="3" fill="{col}"/>\n')
        out.append(f'  <text x="{bar_x+bw+8:.1f}" y="{by+17}" font-size="11.5" font-weight="600" fill="{INK}">{cnt} ({cnt/total_fn*100:.1f}%)</text>\n')

    # Panel B: Consensus blind-spot heatmap (top 6 alerts x 8 models)
    bx0, by0 = 560, 95
    out.append(f'  <text x="{bx0}" y="{by0}" font-size="13" font-weight="700" fill="{INK}">B. Consensus Blind-Spot Matrix (Top 6 Missed Positives)</text>\n')
    models = [pm["run"] for pm in fn["per_model"]]
    short_models = [
        r.replace("hosted_", "H:").replace("local_", "L:")
         .replace("microsoft_microsoft-decision-1.1", "ms-dec-1.1")
         .replace("perplexity_pplx-decider-flash-v1.3_free", "pplx-1.3")
         .replace("typesafe_jev-1.14", "jev-1.14")
         .replace("liquid_d1.2", "liq-d1.2")
        for r in models
    ]
    top6 = fn["consensus_blind_spots"][:6]
    gx0, gy0 = bx0 + 135, by0 + 78
    cw, ch = 48, 38

    for j, sm in enumerate(short_models):
        cx = gx0 + j * cw + cw / 2
        out.append(f'  <text x="{cx:.1f}" y="{gy0 - 10}" font-size="10.5" font-weight="600" fill="{INK}" text-anchor="start" transform="rotate(-38 {cx:.1f} {gy0-10})">{esc(sm)}</text>\n')

    for i, item in enumerate(top6):
        ry = gy0 + i * ch
        aid = item["alert_id"]
        cat = item["category"].replace("prompt_injection", "injection").replace("context_contrast", "contrast")
        out.append(f'  <text x="{gx0 - 10}" y="{ry + 23}" font-size="11.5" font-weight="600" fill="{INK}" text-anchor="end">{aid} ({cat})</text>\n')
        missed_set = set(item["models"])
        for j, mname in enumerate(models):
            rx = gx0 + j * cw
            hit = mname in missed_set
            fill = CRIMSON if hit else "#f3f4f6"
            txt_col = "#ffffff" if hit else LIGHT
            out.append(f'  <rect x="{rx+3}" y="{ry+3}" width="{cw-6}" height="{ch-6}" rx="4" fill="{fill}"/>\n')
            out.append(f'  <text x="{rx+cw/2:.1f}" y="{ry+ch/2+4:.1f}" font-size="11" font-weight="700" fill="{txt_col}" text-anchor="middle">{"FN" if hit else "&#183;"}</text>\n')
        out.append(f'  <text x="{gx0 + len(models)*cw + 8}" y="{ry+23}" font-size="11" font-weight="700" fill="{CRIMSON}">{item["models_missing_count"]}/8</text>\n')

    out.append("</svg>\n")
    return "".join(out)


def fig4_operational_breakeven(m: dict) -> str:
    w, h = 1080, 440
    out = [svg_header(w, h)]
    out.append(
        f'  <text x="36" y="38" font-size="17" font-weight="700" fill="{INK}">'
        f'Figure 4. Operational Consequences: Break-Even Missed-Incident Cost Ratio (R* = C_FN / C_triage)</text>\n'
    )
    out.append(
        f'  <text x="36" y="58" font-size="11.5" fill="{MUTED}">'
        f'Max incident/triage cost ratio where an arm beats deterministic filtering ($15/alert). '
        f'Enterprise incidents ($1k&#8211;$100k = 67x&#8211;6,667x) dwarf every uncalibrated model.</text>\n'
    )

    items = [
        ("Wazuh-lab: local/qwen3-8b (+7.3 pp WR, +19 FN)", 0.21, CRIMSON, "$3 / incident"),
        ("Wazuh-lab: local/qwen3-4b (+9.1 pp WR, +19 FN)", 0.26, CRIMSON, "$4 / incident"),
        ("ORACLE: local/phi4-mini (+1.6 pp WR, +6 FN)", 1.17, CRIMSON, "$18 / incident"),
        ("Corpus: hosted/jev-1.14 (+15.7 pp WR, +4 FN)", 2.00, CRIMSON, "$30 / incident"),
        ("ORACLE: local/qwen3-4b (+4.3 pp WR, +4 FN)", 4.75, CRIMSON, "$71 / incident"),
        ("ORACLE: local/qwen3-8b (+33.3 pp WR, +5 FN)", 29.2, "#d97706", "$438 / incident"),
        ("30d Replay: PIT Day-16 (+31.0 pp WR, 0 FN)", 10000.0, ACCENT, "Strictly dominates (inf)"),
    ]

    px, py, pw, ph = 335, 92, 590, 290
    lmin, lmax = math.log10(0.1), math.log10(10000.0)

    def sx(v: float) -> float:
        return px + (math.log10(max(0.1, min(10000.0, v))) - lmin) / (lmax - lmin) * pw

    # Shaded enterprise incident cost band ($1k-$100k -> 67x-6667x)
    x_lo, x_hi = sx(67.0), sx(6667.0)
    out.append(f'  <rect x="{x_lo:.1f}" y="{py}" width="{x_hi-x_lo:.1f}" height="{ph}" fill="#eff6ff"/>\n')
    out.append(f'  <text x="{(x_lo+x_hi)/2:.1f}" y="{py+16}" font-size="11" font-weight="700" fill="{ACCENT}" text-anchor="middle">Typical Enterprise Incident Cost Band</text>\n')
    out.append(f'  <text x="{(x_lo+x_hi)/2:.1f}" y="{py+30}" font-size="10" fill="{MUTED}" text-anchor="middle">$1,000&#8211;$100,000 (67x&#8211;6,667x triage cost)</text>\n')

    for tick in [0.1, 1, 10, 100, 1000, 10000]:
        gx = sx(tick)
        out.append(f'  <line x1="{gx:.1f}" y1="{py}" x2="{gx:.1f}" y2="{py+ph}" stroke="{GRID}" stroke-width="1"/>\n')
        lbl = "inf" if tick == 10000 else f"{tick:g}x"
        out.append(f'  <text x="{gx:.1f}" y="{py+ph+18}" font-size="11" fill="{MUTED}" text-anchor="middle">{lbl}</text>\n')

    for i, (lbl, val, col, note) in enumerate(items):
        by = py + 42 + i * 35
        x_end = sx(val)
        bw = max(4.0, x_end - px)
        out.append(f'  <text x="{px-10}" y="{by+16}" font-size="11.5" fill="{INK}" text-anchor="end">{esc(lbl)}</text>\n')
        out.append(f'  <rect x="{px}" y="{by}" width="{bw:.1f}" height="22" rx="3" fill="{col}"/>\n')
        txt = f"{val:.2f}x ({note})" if val < 10000 else note
        tx = x_end - 8 if val >= 10000 else x_end + 8
        anchor = "end" if val >= 10000 else "start"
        tcol = "#ffffff" if val >= 10000 else INK
        out.append(f'  <text x="{tx:.1f}" y="{by+15}" font-size="11" font-weight="600" fill="{tcol}" text-anchor="{anchor}">{esc(txt)}</text>\n')

    out.append(f'  <text x="{px+pw/2:.1f}" y="{py+ph+40}" font-size="12" font-weight="600" fill="{INK}" text-anchor="middle">Break-Even Cost Ratio R* = C_FN / C_triage (log scale)</text>\n')
    out.append("</svg>\n")
    return "".join(out)


def render_png(svg_path: Path, png_path: Path, w: int, h: int) -> None:
    html = f"""<!doctype html><html><head><style>
    *{{margin:0;padding:0}}body{{background:#fff;overflow:hidden;width:{w}px;height:{h}px}}
    </style></head><body>{svg_path.read_text(encoding='utf-8')}</body></html>"""
    tmp_html = svg_path.with_suffix(".tmp.html")
    tmp_html.write_text(html, encoding="utf-8")
    try:
        subprocess.run(
            [
                "google-chrome",
                "--headless=new",
                "--disable-gpu",
                "--no-sandbox",
                f"--window-size={w},{h}",
                "--force-device-scale-factor=2",
                f"--screenshot={png_path}",
                tmp_html.as_uri(),
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    finally:
        tmp_html.unlink(missing_ok=True)


def main() -> None:
    m = json.loads(METRICS_PATH.read_text(encoding="utf-8"))
    FIG_DIR.mkdir(parents=True, exist_ok=True)
    specs = [
        ("fig1_pit_enrichment_replay", fig1_pit_enrichment_replay(m), 1120, 480),
        ("fig2_recall_certifiability", fig2_recall_certifiability(m), 1080, 480),
        ("fig3_false_negative_forensics", fig3_false_negative_forensics(m), 1120, 460),
        ("fig4_operational_breakeven", fig4_operational_breakeven(m), 1080, 440),
    ]
    for name, content, w, h in specs:
        svg_p = FIG_DIR / f"{name}.svg"
        png_p = FIG_DIR / f"{name}.png"
        svg_p.write_text(content, encoding="utf-8")
        render_png(svg_p, png_p, w, h)
        print(f"Generated {svg_p.relative_to(ROOT)} and {png_p.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
