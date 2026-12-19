#!/usr/bin/env python3
"""Reproducible false-negative forensics, recall-guarantee audit, drift summary,
and operational break-even economics across all 30 committed real-model runs
and the 4 new 30-day point-in-time historical replay runs.

Automatically stages fresh `1triage analyze` outputs for the committed corpus
and Wazuh-lab runs into `target/reanalyzed/` when not already present so a
clean checkout can reproduce `eval/results/research-study-2026/metrics.json`
in a single command.
"""

from __future__ import annotations

import argparse
import json
import math
import shutil
import subprocess
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT_DIR = ROOT / "eval" / "results" / "research-study-2026"
REANALYZED_ROOT = ROOT / "target" / "reanalyzed"
FACT_RULES_PATH = ROOT / "eval" / "baselines" / "deterministic-fact-rules.yaml"


def resolve_binary(explicit: Path | None) -> Path:
    exe_name = "1triage.exe" if sys.platform == "win32" else "1triage"
    candidates = [
        explicit,
        ROOT / "target" / "release" / exe_name,
        ROOT / "target" / "debug" / exe_name,
        ROOT / "target" / "release" / "1triage",
        ROOT / "target" / "debug" / "1triage",
    ]
    for cand in candidates:
        if cand is not None and cand.is_file():
            return cand
    found = shutil.which(exe_name) or shutil.which("1triage")
    if found:
        return Path(found)
    raise RuntimeError(
        "Could not locate `1triage` binary. Build it first with "
        "`cargo build --release -p triage-cli --bin 1triage` or pass `--bin PATH`."
    )


def ensure_reanalyzed(binary: Path | None = None, force: bool = False) -> None:
    """Stage fresh `1triage analyze` outputs for committed corpus and wazuh-lab runs."""
    jobs: list[tuple[Path, Path, Path, Path]] = []
    for tier in ("hosted", "local"):
        corpus_base = ROOT / "eval" / "results" / tier / "corpus"
        if corpus_base.exists():
            for run_dir in sorted(corpus_base.iterdir()):
                scored = run_dir / "scored.jsonl"
                manifest = run_dir / "manifest.json"
                if scored.is_file() and manifest.is_file():
                    out_dir = REANALYZED_ROOT / "corpus" / f"{tier}_{run_dir.name}"
                    jobs.append((scored, ROOT / "eval" / "labels.jsonl", manifest, out_dir))

        wazuh_base = ROOT / "eval" / "results" / tier / "wazuh-lab"
        if wazuh_base.exists():
            for run_dir in sorted(wazuh_base.iterdir()):
                scored = run_dir / "scored.jsonl"
                manifest = run_dir / "manifest.json"
                if scored.is_file() and manifest.is_file():
                    out_dir = REANALYZED_ROOT / "wazuh-lab" / run_dir.name
                    jobs.append(
                        (
                            scored,
                            ROOT / "eval" / "operational" / "wazuh-lab" / "dispositions.jsonl",
                            manifest,
                            out_dir,
                        )
                    )

    if not jobs:
        raise RuntimeError("No committed corpus or wazuh-lab runs with scored.jsonl found.")

    pending = [job for job in jobs if force or not (job[3] / "analysis.json").is_file()]
    if not pending:
        return

    bin_path = resolve_binary(binary)
    for scored, labels, manifest, out_dir in pending:
        out_dir.mkdir(parents=True, exist_ok=True)
        cmd = [
            str(bin_path),
            "analyze",
            "--scored",
            str(scored),
            "--labels",
            str(labels),
            "--manifest",
            str(manifest),
            "--fact-rules",
            str(FACT_RULES_PATH),
            "--out",
            str(out_dir),
        ]
        subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL)


def clopper_pearson_lower_zero_miss(n: int, delta: float = 0.05) -> float:
    if n <= 0:
        return 0.0
    return delta ** (1.0 / n)


def t99(arm_obj: dict) -> dict | None:
    if not arm_obj or not arm_obj.get("available"):
        return None
    for t in arm_obj.get("targets", []):
        if abs(t.get("target_recall", 0.0) - 0.99) < 1e-6:
            return t
    return None


def load_all_committed_runs() -> list[dict]:
    rows = []
    for tier in ["hosted", "local"]:
        base = ROOT / "eval" / "results" / tier
        if not base.exists():
            continue
        for p in sorted(base.glob("*/*/analysis.json")):
            dataset = p.parent.parent.name
            model = p.parent.name
            d = json.loads(p.read_text(encoding="utf-8"))
            sp = d["split"]
            n_cal_pos = sp["calibration_positive"]
            n_test_pos = sp["test_positive"]
            n_test = sp["test_alerts"]
            pip = t99(d["arms"].get("pipeline"))
            det = t99(d["arms"].get("deterministic"))
            det_enr = t99(d["arms"].get("deterministic_enriched"))
            wilson = t99(d.get("exploratory", {}).get("pipeline[wilson_margin]"))
            # Comparator is deterministic_enriched if available and distinct, else deterministic
            comp = det_enr if (det_enr and det_enr.get("workload_reduction") is not None) else det
            comp_name = "deterministic_enriched" if comp is det_enr else "deterministic"

            # Operational break-even ratio R* = dWR / (dFNR * prevalence)
            prevalence = n_test_pos / n_test if n_test else 0.0
            d_wr = (pip["workload_reduction"] - comp["workload_reduction"]) if (pip and comp) else None
            d_missed = (pip["missed_count"] - comp["missed_count"]) if (pip and comp) else None
            d_fnr = (d_missed / n_test_pos) if (d_missed is not None and n_test_pos > 0) else None
            if d_wr is not None and d_missed is not None:
                if d_wr <= 0:
                    breakeven_ratio = 0.0
                elif d_missed <= 0:
                    breakeven_ratio = float("inf")
                else:
                    # Exact: saved_investigations / extra_misses
                    saved_inv = comp["investigations"] - pip["investigations"]
                    breakeven_ratio = saved_inv / d_missed
            else:
                breakeven_ratio = None

            inj = d.get("injection_robustness")
            rows.append({
                "tier": tier,
                "dataset": dataset,
                "model": model,
                "n_cal": sp["calibration_alerts"],
                "n_cal_pos": n_cal_pos,
                "n_test": n_test,
                "n_test_pos": n_test_pos,
                "prevalence_test": round(prevalence, 4),
                "max_certifiable_recall_95": round(clopper_pearson_lower_zero_miss(n_cal_pos, 0.05), 4),
                "certifiable_99": n_cal_pos >= 299,
                "certifiable_95": n_cal_pos >= 59,
                "pipeline_recall": pip["recall"] if pip else None,
                "pipeline_missed": pip["missed_count"] if pip else None,
                "pipeline_wr": pip["workload_reduction"] if pip else None,
                "pipeline_inv": pip["investigations"] if pip else None,
                "pipeline_threshold": pip.get("threshold") if pip else None,
                "wilson_recall": wilson["recall"] if wilson else None,
                "wilson_missed": wilson["missed_count"] if wilson else None,
                "wilson_wr": wilson["workload_reduction"] if wilson else None,
                "comp_name": comp_name,
                "comp_recall": comp["recall"] if comp else None,
                "comp_missed": comp["missed_count"] if comp else None,
                "comp_wr": comp["workload_reduction"] if comp else None,
                "comp_inv": comp["investigations"] if comp else None,
                "delta_wr": round(d_wr, 4) if d_wr is not None else None,
                "delta_missed": d_missed,
                "breakeven_cost_ratio": (
                    "inf" if breakeven_ratio == float("inf")
                    else (round(breakeven_ratio, 2) if breakeven_ratio is not None else None)
                ),
                "injection_harmful_flips": (
                    inj.get("harmful_deescalations") if isinstance(inj, dict) else None
                ),
            })
    return rows


def primary_score(rec: dict) -> float | None:
    """Replicate crates/eval/src/score.rs primary escalation score."""
    if rec.get("status") != "scored":
        return None
    ans = rec.get("effective_answers") or rec.get("raw_answers") or {}
    vals = []
    for k in ("is_malicious", "needs_human", "is_prompt_injection"):
        p = ans.get(k, {}).get("probability")
        if isinstance(p, (int, float)) and math.isfinite(p):
            vals.append(float(p))
    vprobs = ans.get("verdict", {}).get("probabilities") or {}
    v_sum = sum(
        float(vprobs[k])
        for k in ("malicious", "suspicious", "cannot_tell")
        if isinstance(vprobs.get(k), (int, float)) and math.isfinite(vprobs[k])
    )
    if vprobs:
        vals.append(min(1.0, max(0.0, v_sum)))
    return max(vals) if vals else None


def analyze_corpus_false_negatives() -> dict:
    """Exact row-level FN dissection across all 8 committed real-model corpus runs."""
    labels = {}
    for line in (ROOT / "eval" / "labels.jsonl").read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        row = json.loads(line)
        labels[row["alert_id"]] = row

    reanalyzed_dir = REANALYZED_ROOT / "corpus"
    if not reanalyzed_dir.is_dir():
        raise RuntimeError(
            f"Missing staged corpus reanalyses at {reanalyzed_dir}. "
            "Run without --skip-reanalyze to generate them."
        )
    per_model = []
    alert_miss_counts = Counter()
    alert_miss_models = defaultdict(list)
    cause_counts = Counter()
    category_counts = Counter()
    severity_counts = Counter()

    for run_dir in sorted(reanalyzed_dir.iterdir()):
        if not run_dir.is_dir():
            continue
        analysis = json.loads((run_dir / "analysis.json").read_text(encoding="utf-8"))
        name = run_dir.name
        tier, model = name.split("_", 1)
        scored_path = ROOT / "eval" / "results" / tier / "corpus" / model / "scored.jsonl"

        scores: dict[str, dict[str, dict]] = defaultdict(dict)
        for line in scored_path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            rec = json.loads(line)
            scores[rec["features"]["alert_id"]][rec["arm"]] = rec

        pip_t = t99(analysis["arms"]["pipeline"])
        wil_t = t99(analysis["exploratory"]["pipeline[wilson_margin]"])
        cp_t = t99(analysis["exploratory"]["pipeline[clopper_pearson]"])
        thr = pip_t["threshold"]

        below_thr = []
        for aid, lbl in labels.items():
            if not lbl.get("review_required"):
                continue
            enr = scores.get(aid, {}).get("enriched")
            unenr = scores.get(aid, {}).get("unenriched")
            if not enr:
                continue
            p_enr = primary_score(enr)
            p_unenr = primary_score(unenr) if unenr else None
            forced = enr.get("status") != "scored" or enr.get("features", {}).get("guard_detected", False)
            if forced or p_enr is None:
                continue
            if p_enr < thr:
                enr_caused = (p_unenr is not None and p_unenr >= thr)
                near_thr = (thr - p_enr) <= 0.15
                if enr_caused:
                    cause = "enrichment_deescalation"
                elif near_thr:
                    cause = "threshold_margin_miss"
                else:
                    cause = "model_semantic_miss"
                verdict_enr = (enr.get("effective_answers") or {}).get("verdict", {}).get("choice", "unknown")
                sev_rank = enr.get("features", {}).get("severity_rank")
                sev_map = {0: "info", 1: "low", 2: "medium", 3: "high", 4: "critical"}
                below_thr.append({
                    "alert_id": aid,
                    "category": lbl.get("category", "unknown"),
                    "severity": sev_map.get(sev_rank, str(sev_rank)),
                    "rule_id": enr.get("features", {}).get("rule_id", "unknown"),
                    "rule_name": enr.get("features", {}).get("rule_name", "unknown"),
                    "verdict_enriched": verdict_enr,
                    "p_unenriched": round(p_unenr, 4) if p_unenr is not None else None,
                    "p_enriched": round(p_enr, 4),
                    "threshold": round(thr, 4),
                    "margin_below": round(thr - p_enr, 4),
                    "cause": cause,
                    "fact_count": len(enr.get("features", {}).get("facts", [])),
                })

        for item in below_thr:
            alert_miss_counts[item["alert_id"]] += 1
            alert_miss_models[item["alert_id"]].append(name)
            cause_counts[item["cause"]] += 1
            category_counts[item["category"]] += 1
            severity_counts[item["severity"]] += 1

        dr = analysis.get("drift", {})
        per_model.append({
            "run": name,
            "tier": tier,
            "model": model,
            "threshold_empirical": round(thr, 4),
            "test_recall_empirical": pip_t["recall"],
            "test_missed_empirical": pip_t["missed_count"],
            "test_wr_empirical": pip_t["workload_reduction"],
            "test_recall_wilson": wil_t["recall"] if wil_t else None,
            "test_missed_wilson": wil_t["missed_count"] if wil_t else None,
            "test_wr_wilson": wil_t["workload_reduction"] if wil_t else None,
            "test_recall_clopper_pearson": cp_t["recall"] if cp_t else None,
            "test_missed_clopper_pearson": cp_t["missed_count"] if cp_t else None,
            "test_wr_clopper_pearson": cp_t["workload_reduction"] if cp_t else None,
            "score_drift_ks": dr.get("score_pipeline", {}).get("ks") if isinstance(dr.get("score_pipeline"), dict) else None,
            "score_drift_psi": dr.get("score_pipeline", {}).get("psi") if isinstance(dr.get("score_pipeline"), dict) else None,
            "below_threshold_positives_total": len(below_thr),
            "below_threshold_cases": below_thr,
        })

    consensus = [
        {
            "alert_id": aid,
            "models_missing_count": cnt,
            "models": alert_miss_models[aid],
            "category": labels[aid].get("category", "unknown"),
        }
        for aid, cnt in alert_miss_counts.most_common(15)
    ]
    return {
        "per_model": per_model,
        "cause_breakdown": dict(cause_counts),
        "category_breakdown": dict(category_counts),
        "severity_breakdown": dict(severity_counts),
        "consensus_blind_spots": consensus,
    }


def load_historical_replay_summary() -> dict:
    out = {}
    for cond in ["unenriched", "pit-day1", "pit-day16", "retrospective-leak"]:
        d = json.loads((ROOT / "eval" / "results" / "historical-replay" / cond / "analysis.json").read_text(encoding="utf-8"))
        out[cond] = {
            "split": d["split"],
            "recall_guarantee": d["recall_guarantee"],
            "drift": d["drift"],
            "arms_099": {
                arm: t99(d["arms"][arm])
                for arm in ["siem_severity", "deterministic", "deterministic_enriched"]
            },
        }
    return out


def load_wazuh_reanalyzed() -> dict:
    wazuh_dir = REANALYZED_ROOT / "wazuh-lab"
    if not wazuh_dir.is_dir():
        raise RuntimeError(
            f"Missing staged wazuh-lab reanalyses at {wazuh_dir}. "
            "Run without --skip-reanalyze to generate them."
        )
    out = {}
    for p in sorted(wazuh_dir.glob("*/analysis.json")):
        d = json.loads(p.read_text(encoding="utf-8"))
        out[p.parent.name] = {
            "split": d["split"],
            "recall_guarantee": d["recall_guarantee"],
            "drift": d["drift"],
            "pipeline_099": t99(d["arms"]["pipeline"]),
            "deterministic_099": t99(d["arms"]["deterministic"]),
            "clopper_pearson_099": t99(d["exploratory"]["pipeline[clopper_pearson]"]),
        }
    if not out:
        raise RuntimeError(f"No wazuh-lab analysis.json files found under {wazuh_dir}.")
    return out


def main() -> None:
    parser = argparse.ArgumentParser(description="Run FN forensics and operational economics study.")
    parser.add_argument("--bin", dest="binary", type=Path, default=None, help="Path to 1triage binary")
    parser.add_argument("--force-reanalyze", action="store_true", help="Re-run 1triage analyze even if cached")
    parser.add_argument("--skip-reanalyze", action="store_true", help="Skip staging 1triage analyze outputs")
    args = parser.parse_args()

    if not args.skip_reanalyze:
        ensure_reanalyzed(binary=args.binary, force=args.force_reanalyze)

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    committed = load_all_committed_runs()
    fn_forensics = analyze_corpus_false_negatives()
    replay = load_historical_replay_summary()
    wazuh = load_wazuh_reanalyzed()

    summary = {
        "committed_runs_count": len(committed),
        "committed_runs": committed,
        "corpus_fn_forensics": fn_forensics,
        "historical_replay": replay,
        "wazuh_lab_reanalyzed": wazuh,
    }
    (OUT_DIR / "metrics.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    # Print crisp executive console digest
    print(f"=== Audited {len(committed)} committed real-model runs ===")
    cert99 = sum(1 for r in committed if r["certifiable_99"])
    cert95 = sum(1 for r in committed if r["certifiable_95"])
    print(f"Certifiable at 0.99 recall (n_cal_pos >= 299): {cert99}/{len(committed)}")
    print(f"Certifiable at 0.95 recall (n_cal_pos >= 59):  {cert95}/{len(committed)}")
    print("\n--- Corpus Real-Model Calibration Comparison (Empirical vs Wilson vs Clopper-Pearson) ---")
    for m in fn_forensics["per_model"]:
        print(
            f"  {m['run']:48s} | emp: rec={m['test_recall_empirical']:.3f} miss={m['test_missed_empirical']} wr={m['test_wr_empirical']:.3f}"
            f" | wil: rec={m['test_recall_wilson']:.3f} wr={m['test_wr_wilson']:.3f}"
            f" | cp: rec={m['test_recall_clopper_pearson']:.3f} wr={m['test_wr_clopper_pearson']:.3f}"
        )
    print("\n--- Corpus FN Root Causes ---")
    print("  Causes:", fn_forensics["cause_breakdown"])
    print("  Categories:", fn_forensics["category_breakdown"])
    print("  Top consensus blind spots:", [(c["alert_id"], c["models_missing_count"], c["category"]) for c in fn_forensics["consensus_blind_spots"][:6]])

    print("\n--- Operational Break-Even Cost Ratio (R* = C_FN / C_triage) ---")
    for r in committed:
        if r["delta_wr"] is not None and r["delta_wr"] > 0.01:
            print(
                f"  {r['tier']:6s} {r['dataset']:14s} {r['model']:38s} | dWR={r['delta_wr']:+.3f} dMiss={r['delta_missed']:+d} | R*={r['breakeven_cost_ratio']}x"
            )


if __name__ == "__main__":
    main()
