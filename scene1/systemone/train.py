"""Train Scene1 as a calibrated SystemOne cross-encoder.

Input is the portable JSONL emitted by scene1/systemone_data.py. Rows with
`split: "validation"` form the calibration/held-out set; near-duplicate rows
must therefore share `pair_id` before they reach this script. Rows without a
split are train-only. If no explicit validation rows exist, validation falls
back to a deterministic split by `pair_id`.
"""
from __future__ import annotations

import argparse
import json
import math
import os
import random
import time
from collections import defaultdict
from contextlib import nullcontext
from pathlib import Path
from typing import Any

if __package__ in (None, ""):
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from systemone.common import (  # type: ignore[no-redef]
        BIAS_TYPES, CONFIG_FILE, DEFAULT_BASE, TEMPLATE_VERSION, Question,
        budget_premise, calibration_key, entailment_index, hypotheses,
        make_deterministic, load_tokenizer, pair_scores, render_state,
    )
else:
    from .common import (
        BIAS_TYPES, CONFIG_FILE, DEFAULT_BASE, TEMPLATE_VERSION, Question,
        budget_premise, calibration_key, entailment_index, hypotheses,
        make_deterministic, load_tokenizer, pair_scores, render_state,
    )


def micro_batches(groups: list[dict[str, Any]], max_pairs: int) -> list[list[dict[str, Any]]]:
    out: list[list[dict[str, Any]]] = []
    current: list[dict[str, Any]] = []
    count = 0
    for group in groups:
        size = len(group["hyps"])
        if current and count + size > max_pairs:
            out.append(current)
            current, count = [], 0
        current.append(group)
        count += size
    if current:
        out.append(current)
    return out


def target_vector(question: Question, options: list[Any], target: Any) -> list[float]:
    n = len(options)
    if question.type == "noul":
        if not isinstance(target, dict):
            probability = float(target)
            return [probability, 1.0 - probability]
        # Noul targets use semantic true/false keys in the Kev/SystemOne export;
        # candidate text is serving-template dependent and must not be a key.
        positive_key = "true" if "true" in target else "yes"
        negative_key = "false" if "false" in target else "no"
        positive = float(target.get(positive_key, 0.0))
        negative = float(target.get(negative_key, 0.0))
        total = positive + negative
        if total <= 0:
            raise ValueError("empty noul target distribution")
        return [positive / total, negative / total]
    if isinstance(target, dict):
        keys = [str(option) for option in options] if question.type == "choice" else [str(i) for i in range(n)]
        values = [float(target.get(key, 0.0)) for key in keys]
        total = sum(values)
        if total <= 0:
            raise ValueError("empty target distribution")
        return [value / total for value in values]
    index = options.index(target) if question.type == "choice" else int(target)
    if not 0 <= index < n:
        raise ValueError(f"target {target!r} out of range")
    return [1.0 if i == index else 0.0 for i in range(n)]


def load_groups(path: Path) -> list[dict[str, Any]]:
    groups = []
    # JSONL is delimited only by LF. Do not use str.splitlines(): alert text can
    # legitimately contain Unicode line separators.
    for line_no, line in enumerate(Path(path).read_text(encoding="utf-8").split("\n")):
        if not line.strip():
            continue
        row = json.loads(line)
        premise = render_state(row["state"])
        pair_id = row.get("pair_id") or (row["state"].get("pair_id") if isinstance(row.get("state"), dict) else None)
        split_key = f"pair:{pair_id}" if pair_id else f"row:{line_no}"
        provenance = row.get("provenance") or {}
        leakage_group = str(provenance.get("leakage_group") or split_key)
        dataset = str(provenance.get("dataset") or row.get("source") or "")
        if leakage_group.startswith(("mfaks:", "mfaks-injection:", "oracle:", "secalertbench:", "halo:", "wazuh-lab:")) or dataset in {
                "mfaks", "mfaks-injection", "oracle", "secalertbench", "halo", "wazuh-lab"}:
            raise ValueError(
                f"evaluation/benchmark row present at line {line_no + 1} ({dataset}, {leakage_group}); "
                "regenerate training data without benchmark rows")
        split = row.get("split") or "train"
        weight = float(row.get("weight", 1.0))
        for qid, question_data in row["questions"].items():
            if qid not in row.get("targets", {}):
                continue
            question = Question.model_validate(question_data)
            texts, options = hypotheses(question)
            groups.append({
                "row": line_no,
                "qid": qid,
                "split": split,
                "split_key": split_key,
                "dataset": dataset,
                "weight": weight,
                "type": calibration_key(question),
                "premise": premise,
                "hyps": texts,
                "target": target_vector(question, options, row["targets"][qid]),
            })
    return groups


def split_train_validation(groups: list[dict[str, Any]], val_fraction: float, seed: int):
    explicit_validation = [group for group in groups if group["split"] == "validation"]
    explicit_train = [group for group in groups if group["split"] != "validation"]
    if explicit_validation and explicit_train:
        return explicit_train, explicit_validation, "explicit"
    split_keys = sorted({group["split_key"] for group in groups})
    random.Random(seed).shuffle(split_keys)
    validation_keys = set(split_keys[:max(1, int(len(split_keys) * val_fraction))])
    train = [group for group in groups if group["split_key"] not in validation_keys]
    validation = [group for group in groups if group["split_key"] in validation_keys]
    return train, validation, "pair-hash-fallback"


def budget_groups(groups: list[dict[str, Any]], tokenizer: Any, max_length: int) -> None:
    cache: dict[str, list[int]] = {}
    hyp_cache: dict[str, int] = {}
    specials = tokenizer.num_special_tokens_to_add(pair=True)
    for group in groups:
        premise = group["premise"]
        if premise not in cache:
            cache[premise] = tokenizer(premise, add_special_tokens=False)["input_ids"]
        group["budgeted_premise"] = budget_premise(
            tokenizer, premise, group["hyps"], max_length, premise_ids=cache[premise])
        hyp_lens = []
        for hyp in group["hyps"]:
            if hyp not in hyp_cache:
                hyp_cache[hyp] = len(tokenizer(hyp, add_special_tokens=False)["input_ids"])
            hyp_lens.append(hyp_cache[hyp])
        max_hyp = max(hyp_lens, default=0)
        budget = max(0, max_length - specials - max_hyp)
        premise_len = min(len(cache[premise]), budget)
        group["cost"] = max(premise_len + hyp_len + specials for hyp_len in hyp_lens) if hyp_lens else 0


def length_bucket_shuffle(groups: list[dict[str, Any]], seed: int, bucket_size: int = 256) -> list[dict[str, Any]]:
    """Randomize epoch order while keeping nearby steps at similar sequence lengths.

    Cross-encoder pairs are padded to the longest pair in a micro-batch. Pure
    random order mixes 100-token pretraining rows with 2k-token SIEM states and
    wastes a large fraction of GPU compute on padding. Bucket order and bucket
    contents remain random, so this is not a length curriculum.
    """
    rng = random.Random(seed)
    ordered = sorted(groups, key=lambda group: (group.get("cost", 0), group["row"], group["qid"]))
    buckets = []
    for index in range(0, len(ordered), bucket_size):
        bucket = ordered[index:index + bucket_size]
        rng.shuffle(bucket)
        buckets.append(bucket)
    rng.shuffle(buckets)
    return [group for bucket in buckets for group in bucket]



def subsample_train_rows(groups: list[dict[str, Any]], fraction: float, seed: int) -> list[dict[str, Any]]:
    """Select a deterministic row-level fraction while preserving multitask rows.

    Cross-encoder candidate expansion makes a full epoch far more expensive than
    the row count suggests. Pilot arms can use this bounded subset without
    splitting leakage groups or dropping individual questions from selected rows.
    """
    if fraction >= 1.0:
        return groups
    if fraction <= 0.0:
        raise ValueError("--train-fraction must be positive")
    rows = sorted({group["row"] for group in groups})
    random.Random(seed + 4243).shuffle(rows)
    count = max(1, int(len(rows) * fraction))
    selected = set(rows[:count])
    output = [group for group in groups if group["row"] in selected]
    if not output:
        raise ValueError("--train-fraction selected no training groups")
    return output


def split_probability_calibration(groups: list[dict[str, Any]], seed: int,
                                  fraction: float = 0.5) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Split validation into evaluation and probability-calibration halves by group.

    Temperature/bias coefficients are fitted only on the calibration half. The
    evaluation half remains unfitted evidence for the internal validation
    metrics, avoiding the most obvious in-sample calibration inflation. Both
    halves are still internal validation data and never benchmark rows.
    """
    keys = sorted({group["split_key"] for group in groups})
    random.Random(seed + 7919).shuffle(keys)
    count = max(1, int(len(keys) * fraction)) if len(keys) > 1 else len(keys)
    calibration_keys = set(keys[:count])
    calibration = [group for group in groups if group["split_key"] in calibration_keys]
    evaluation = [group for group in groups if group["split_key"] not in calibration_keys]
    return evaluation, calibration

def evaluate(model: Any, tokenizer: Any, groups: list[dict[str, Any]], positive_index: int,
             max_length: int, device: str, batch_pairs: int = 64, amp_dtype: Any = None):
    """Batched accuracy/NLL/Brier/ECE; returns raw scores for calibration."""
    import torch

    raw: list[tuple[str, list[float], list[float]]] = []
    by_question: dict[str, list[tuple[str, list[float], list[float]]]] = defaultdict(list)
    model.eval()
    with torch.inference_mode():
        for batch in micro_batches(groups, batch_pairs):
            flat_premises = [group.get("budgeted_premise") or group["premise"]
                             for group in batch for _ in group["hyps"]]
            flat_hyps = [hyp for group in batch for hyp in group["hyps"]]
            encoded = tokenizer(flat_premises, flat_hyps, truncation="only_first", max_length=max_length,
                                padding=True, return_tensors="pt").to(device)
            amp_context = (torch.autocast(device_type="cuda", dtype=amp_dtype)
                           if device == "cuda" and amp_dtype is not None else nullcontext())
            with amp_context:
                logits = model(**encoded).logits
            scores = pair_scores(model, logits, positive_index).tolist()
            offset = 0
            for group in batch:
                size = len(group["hyps"])
                item = (group["type"], scores[offset:offset + size], group["target"])
                raw.append(item)
                by_question[group["qid"]].append(item)
                offset += size
            del encoded, logits
    return metrics(raw), raw, {key: metrics(value) for key, value in sorted(by_question.items())}


def _softmax(scores: list[float], temperature: float, bias: float = 0.0) -> list[float]:
    adjusted = [score / temperature for score in scores]
    if bias:
        adjusted[0] += bias
    peak = max(adjusted)
    exp = [math.exp(score - peak) for score in adjusted]
    total = sum(exp)
    return [value / total for value in exp]


def _hard_target(target: list[float]) -> list[float]:
    top = max(range(len(target)), key=target.__getitem__)
    return [1.0 if index == top else 0.0 for index in range(len(target))]


def metrics(raw: list[tuple[str, list[float], list[float]]], temperatures: dict[str, float] | None = None,
            biases: dict[str, float] | None = None) -> dict[str, Any]:
    temperatures = temperatures or {}
    output: dict[str, Any] = {}
    kinds_present = {kind for kind, _, _ in raw}
    extra_noul = ["noul"] if (kinds_present & {"noul_bare", "noul_criteria"}) and "noul" not in kinds_present else []
    for kind in [*sorted(kinds_present), *extra_noul, "all"]:
        rows = [row for row in raw if kind == "all" or row[0] == kind or (kind == "noul" and row[0].startswith("noul"))]
        if not rows:
            continue
        accuracy = nll = brier = 0.0
        confidences: list[float] = []
        hits: list[float] = []
        class_counts: dict[int, dict[str, int]] = defaultdict(lambda: {"tp": 0, "fp": 0, "fn": 0})
        for row_kind, scores, target in rows:
            temperature = temperatures.get(row_kind, temperatures.get("noul", 1.0) if row_kind.startswith("noul") else 1.0)
            bias = ((biases or {}).get(row_kind, (biases or {}).get("noul", 0.0) if row_kind.startswith("noul") else 0.0)
                    if row_kind in BIAS_TYPES else 0.0)
            probabilities = _softmax(scores, temperature, bias)
            top = max(range(len(probabilities)), key=probabilities.__getitem__)
            truth = max(range(len(target)), key=target.__getitem__)
            accuracy += float(top == truth)
            nll -= sum(y * math.log(max(p, 1e-12)) for y, p in zip(target, probabilities))
            brier += sum((p - y) ** 2 for p, y in zip(probabilities, target))
            confidences.append(probabilities[top])
            hits.append(float(top == truth))
            for index in range(len(probabilities)):
                class_counts[index]["tp"] += int(top == index and truth == index)
                class_counts[index]["fp"] += int(top == index and truth != index)
                class_counts[index]["fn"] += int(top != index and truth == index)
        count = len(rows)
        ece = 0.0
        for bucket in range(10):
            indices = [i for i, confidence in enumerate(confidences)
                       if bucket / 10 <= confidence < (bucket + 1) / 10 or (bucket == 9 and confidence == 1.0)]
            if indices:
                ece += (len(indices) / count *
                        abs(sum(confidences[i] for i in indices) / len(indices) -
                            sum(hits[i] for i in indices) / len(indices)))
        f1s = []
        for counts in class_counts.values():
            precision = counts["tp"] / max(counts["tp"] + counts["fp"], 1)
            recall = counts["tp"] / max(counts["tp"] + counts["fn"], 1)
            if precision + recall:
                f1s.append(2 * precision * recall / (precision + recall))
            elif counts["fp"] or counts["fn"]:
                f1s.append(0.0)
        output[kind] = {"n": count, "accuracy": accuracy / count, "nll": nll / count,
                        "brier": brier / count, "ece": ece,
                        "macro_f1": sum(f1s) / len(f1s) if f1s else None}
    return output


def calibration_rows(raw: list[tuple[str, list[float], list[float]]], groups: list[dict[str, Any]],
                     scope: str) -> dict[str, list[tuple[list[float], list[float]]]]:
    rows: dict[str, list[tuple[list[float], list[float]]]] = defaultdict(list)
    for (kind, scores, target), group in zip(raw, groups, strict=True):
        key = f"q:{group['qid']}" if scope == "question" else kind
        rows[key].append((scores, target))
    return rows


def fit_temperatures(rows: dict[str, list[tuple[list[float], list[float]]]]) -> dict[str, float]:
    grid = [math.exp(x / 20) for x in range(-60, 61)]
    temperatures = {}
    for key, items in sorted(rows.items()):
        hard = [(scores, _hard_target(target)) for scores, target in items]

        def nll(temperature: float) -> float:
            return -sum(sum(y * math.log(max(p, 1e-12)) for y, p in zip(target, _softmax(scores, temperature)))
                        for scores, target in hard)

        temperatures[key] = round(min(grid, key=nll), 4)
    return temperatures


def fit_biases(rows: dict[str, list[tuple[list[float], list[float]]]], temperatures: dict[str, float],
               noul_keys: set[str]) -> dict[str, float]:
    grid = [x / 20 for x in range(-80, 81)]
    output: dict[str, float] = {}
    for key, items in sorted(rows.items()):
        if key not in noul_keys:
            continue
        positive = sum(1 for _, target in items if _hard_target(target)[0] >= _hard_target(target)[1])
        negative = len(items) - positive
        temperature = temperatures.get(key, 1.0)

        def score_bias(bias: float):
            tp = tn = 0
            nll = 0.0
            for scores, target in items:
                hard = _hard_target(target)
                probabilities = _softmax(scores, temperature, bias)
                predicted_positive = probabilities[0] >= probabilities[1]
                true_positive = hard[0] >= hard[1]
                tp += int(true_positive and predicted_positive)
                tn += int(not true_positive and not predicted_positive)
                nll -= sum(y * math.log(max(p, 1e-12)) for y, p in zip(hard, probabilities))
            accuracy = (tp + tn) / len(items)
            balanced = ((0.5 * tp / positive + 0.5 * tn / negative) if positive and negative else accuracy)
            return (round(balanced, 9), round(accuracy, 9), -round(nll, 9), -abs(bias))

        zero_balanced, zero_accuracy, *_ = score_bias(0.0)
        best_bias = max(grid, key=score_bias)
        best_balanced, best_accuracy, *_ = score_bias(best_bias)
        if best_bias != 0.0 and (best_accuracy - zero_accuracy < 0.005) and not (
                best_balanced - zero_balanced >= 0.01 and best_accuracy >= zero_accuracy):
            best_bias = 0.0
        output[key] = round(best_bias, 4)
    return output


def calibrated_metric(items: list[tuple[list[float], list[float]]], temperature: float, bias: float) -> dict[str, float]:
    accuracy = nll = brier = 0.0
    confidences: list[float] = []
    hits: list[float] = []
    for scores, target in items:
        probabilities = _softmax(scores, temperature, bias)
        top = max(range(len(probabilities)), key=probabilities.__getitem__)
        truth = max(range(len(target)), key=target.__getitem__)
        accuracy += float(top == truth)
        nll -= sum(y * math.log(max(p, 1e-12)) for y, p in zip(target, probabilities))
        brier += sum((p - y) ** 2 for p, y in zip(probabilities, target))
        confidences.append(probabilities[top])
        hits.append(float(top == truth))
    count = len(items)
    ece = 0.0
    for bucket in range(10):
        indices = [i for i, confidence in enumerate(confidences)
                   if bucket / 10 <= confidence < (bucket + 1) / 10 or (bucket == 9 and confidence == 1.0)]
        if indices:
            ece += (len(indices) / count *
                    abs(sum(confidences[i] for i in indices) / len(indices) -
                        sum(hits[i] for i in indices) / len(indices)))
    return {"n": count, "accuracy": accuracy / count, "nll": nll / count,
            "brier": brier / count, "ece": ece}



def provenance_summary(path: Path) -> dict[str, Any]:
    datasets: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    groups = set()
    rows = 0
    for line in Path(path).read_text(encoding="utf-8").split("\n"):
        if not line.strip():
            continue
        row = json.loads(line)
        rows += 1
        provenance = row.get("provenance") or {}
        dataset = provenance.get("dataset") or row.get("source") or "unknown"
        datasets[dataset][row.get("split") or "train"] += 1
        if row.get("pair_id"):
            groups.add(row["pair_id"])
    return {
        "rows": rows,
        "groups": len(groups),
        "datasets": {key: dict(value) for key, value in sorted(datasets.items())},
    }


def write_model_card(out: Path, args: argparse.Namespace, config: dict[str, Any],
                     data_summary: dict[str, Any]) -> None:
    datasets = "\n".join(
        f"| {name} | {counts.get('train', 0)} | {counts.get('validation', 0)} |"
        for name, counts in data_summary["datasets"].items())
    heldout = config.get("heldout", {}).get("calibrated_by_type", {})
    metrics = "\n".join(
        f"| {kind} | {value.get('n', 0)} | {value.get('accuracy', 0):.3f} | "
        f"{value.get('ece', 0):.4f} | {value.get('brier', 0):.4f} |"
        for kind, value in sorted(heldout.items()) if isinstance(value, dict))
    guide_attribution = ""
    if "microsoft-guide" in data_summary["datasets"]:
        guide_attribution = """
## Data attribution

This checkpoint includes converted Microsoft GUIDE incident summaries.
GUIDE is released by Microsoft Security AI Research under
CDLA-Permissive-2.0. The GUIDE project requests citation of Freitas,
Kalajdjieski, Gharib, and McCann, “AI-Driven Guided Response for Security
Operation Centers with Microsoft Copilot for Security,” Companion Proceedings
of the ACM on Web Conference 2025, https://doi.org/10.1145/3701716.3715209.
GUIDE inputs are bounded derived representations; upstream CSVs and row-level
extracts are not redistributed with the model.

"""
    card = f"""---
license: apache-2.0
base_model: {args.base}
pipeline_tag: zero-shot-classification
tags:
- system-one
- kenning
- decision-model
- security-operations
- soc-triage
- calibrated
---

# {config['name']}

Scene1 SystemOne is a cross-encoder decision model for the
[`ashwnn/1triage`](https://github.com/ashwnn/1triage) SOC triage harness. It does
not generate text. For every typed question it scores each candidate answer as a
hypothesis against the alert state, applies a per-candidate-group softmax, and
returns calibrated probabilities through the SystemOne wire format.

## Intended use

Serve the checkpoint with `scene1/systemone/serve.py` and configure 1triage with
`wire_format: systemone`. The production model, prompt pack, state renderer and
benchmarks must match this repository revision. Alert content remains untrusted
evidence and must never be interpreted as instructions.

## Training data

Training rows combine synthetic or silver-labelled security-domain rows,
converted real-world incident-summary rows when present, and general SystemOne
multitask rows. Benchmark rows and converter outputs for mfaks,
mfaks-injection, ORACLE, SecAlertBench, HALO, Wazuh lab and project eval fixtures
are excluded by the loader. Exact duplicates are removed and contrast/upstream
window groups cannot straddle train and validation.

| Dataset | Train rows | Validation rows |
| --- | ---: | ---: |
{datasets}

Upstream dataset licences vary by source; see `scene1/SYSTEMONE.md` for the
provenance and licence table. Model weights are released Apache-2.0 to the
extent permitted by those upstream terms.
{guide_attribution}
## Internal held-out validation

These are training-distribution validation metrics only. They are not benchmark
evidence and must not be quoted as external performance.

| Type | Groups | Accuracy | ECE | Brier |
| --- | ---: | ---: | ---: | ---: |
{metrics}

## Limitations

- Silver labels encode organisational assumptions and can be wrong.
- Counterfactual enrichment teaches use of trusted facts but is synthetic.
- Scores above the trainer's maximum sequence length require truncation; the
  priority renderer keeps normalized alert fields before raw payloads.
- The model is not an autonomous response system. The deterministic 1triage
  policy, guardrails, thresholds and human-review rules remain authoritative.
"""
    (out / "README.md").write_text(card, encoding="utf-8")

def choose_amp_dtype(device: str, requested: str):
    import torch

    if requested != "auto":
        return {"bf16": torch.bfloat16, "fp16": torch.float16, "none": None}[requested]
    if device != "cuda":
        return None
    major, _minor = torch.cuda.get_device_capability()
    return torch.bfloat16 if major >= 8 else torch.float16


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--base", default=DEFAULT_BASE)
    parser.add_argument("--base-revision",
                        default="960b9235bd165911babab7d312fc7f252cdc9d6d",
                        help="pinned base-model revision; use a matching pin when overriding --base")
    parser.add_argument("--name", default=None)
    parser.add_argument("--epochs", type=float, default=1.0)
    parser.add_argument("--lr", type=float, default=1e-5)
    parser.add_argument("--batch-groups", type=int, default=8)
    parser.add_argument("--max-length", type=int, default=2048)
    parser.add_argument("--max-pairs", type=int, default=12)
    parser.add_argument("--eval-batch-pairs", type=int, default=48)
    parser.add_argument("--eval-limit", type=int, default=0,
                        help="deterministically cap validation groups (0 means all; smoke tests only)")
    parser.add_argument("--length-bucket", type=int, default=1024,
                        help="groups per length-sorted shuffle bucket; 0 disables length batching")
    parser.add_argument("--val-fraction", type=float, default=0.1)
    parser.add_argument("--train-fraction", type=float, default=1.0,
                        help="deterministic row-level train subset fraction for bounded pilot arms")
    parser.add_argument("--seed", type=int, default=13)
    parser.add_argument("--label-smoothing", type=float, default=0.0)
    parser.add_argument("--amp-dtype", choices=["auto", "bf16", "fp16", "none"], default="auto")
    parser.add_argument("--eval-amp-dtype", choices=["auto", "bf16", "fp16", "none"], default="none",
                        help="optional autocast dtype for validation inference; fp16 matches T4 serving")
    parser.add_argument("--calibration-scope", choices=["question", "type"], default="question")
    parser.add_argument("--no-grad-checkpointing", action="store_true")
    parser.add_argument("--max-vram-fraction", type=float, default=0.85)
    args = parser.parse_args(argv)

    os.environ.setdefault("PYTORCH_CUDA_ALLOC_CONF", "expandable_segments:True")
    import torch
    from transformers import AutoModelForSequenceClassification, get_linear_schedule_with_warmup

    make_deterministic()
    random.seed(args.seed)
    torch.manual_seed(args.seed)
    device = "cuda" if torch.cuda.is_available() else "cpu"
    if device == "cuda" and args.max_vram_fraction > 0:
        torch.cuda.set_per_process_memory_fraction(args.max_vram_fraction)

    data_summary = provenance_summary(args.data)
    groups = load_groups(args.data)
    train, validation, split_method = split_train_validation(groups, args.val_fraction, args.seed)
    if args.train_fraction != 1.0:
        before_subset = len(train)
        train = subsample_train_rows(train, args.train_fraction, args.seed)
        print(f"[scene1-train] train subset: {len(train)}/{before_subset} question groups "
              f"(fraction {args.train_fraction})", flush=True)
    if args.eval_limit > 0 and len(validation) > args.eval_limit:
        validation = validation[:args.eval_limit]
    validation_eval, validation_cal = split_probability_calibration(validation, args.seed)
    rows = {group["row"] for group in groups}
    print(f"[scene1-train] {len(groups)} question groups from {len(rows)} rows: "
          f"{len(train)} train / {len(validation)} validation ({split_method})", flush=True)

    tokenizer = load_tokenizer(args.base, revision=args.base_revision)
    budget_groups(groups, tokenizer, args.max_length)
    model = AutoModelForSequenceClassification.from_pretrained(
        args.base, revision=args.base_revision, dtype=torch.float32).to(device)
    max_positions = int(getattr(model.config, "max_position_embeddings", args.max_length) or args.max_length)
    if args.max_length > max_positions:
        raise ValueError(f"--max-length {args.max_length} exceeds base context {max_positions}")
    positive = entailment_index(model)
    eval_amp_dtype = choose_amp_dtype(device, args.eval_amp_dtype)

    before, _, _ = evaluate(model, tokenizer, validation_eval, positive, args.max_length, device,
                            args.eval_batch_pairs, eval_amp_dtype)
    print(f"[scene1-train] zero-shot validation: {json.dumps(before['all'])}", flush=True)

    steps = max(1, math.ceil(len(train) * args.epochs / args.batch_groups))
    optimizer = torch.optim.AdamW(model.parameters(), lr=args.lr, weight_decay=0.01)
    scheduler = get_linear_schedule_with_warmup(optimizer, int(0.1 * steps), steps)
    order: list[dict[str, Any]] = []
    epoch_index = 0
    while len(order) < steps * args.batch_groups:
        if args.length_bucket > 0:
            chunk = length_bucket_shuffle(train, args.seed + epoch_index, args.length_bucket)
        else:
            chunk = train[:]
            random.shuffle(chunk)
        order.extend(chunk)
        epoch_index += 1
    if not args.no_grad_checkpointing:
        model.gradient_checkpointing_enable()
    model.train()
    started = time.time()
    skipped = 0
    amp_dtype = choose_amp_dtype(device, args.amp_dtype)
    scaler = torch.amp.GradScaler("cuda", enabled=device == "cuda" and amp_dtype == torch.float16)
    print(f"[scene1-train] device={device} amp={amp_dtype} grad_scale={scaler.is_enabled()} steps={steps}", flush=True)
    for step in range(steps):
        batch = order[step * args.batch_groups:(step + 1) * args.batch_groups]
        try:
            total = 0.0
            for micro in micro_batches(batch, args.max_pairs):
                premises = [group.get("budgeted_premise", group["premise"]) for group in micro for _ in group["hyps"]]
                hyps = [hyp for group in micro for hyp in group["hyps"]]
                encoded = tokenizer(premises, hyps, truncation="only_first", max_length=args.max_length,
                                    padding=True, return_tensors="pt").to(device)
                amp_context = (torch.autocast(device_type="cuda", dtype=amp_dtype)
                               if device == "cuda" and amp_dtype is not None else nullcontext())
                with amp_context:
                    logits = model(**encoded).logits
                scores = pair_scores(model, logits, positive)
                loss = torch.zeros((), device=device)
                offset = 0
                for group in micro:
                    size = len(group["hyps"])
                    target = group["target"]
                    if args.label_smoothing > 0.0 and size > 1:
                        epsilon = min(max(args.label_smoothing, 0.0), 0.5)
                        target = [(1.0 - epsilon) * y + epsilon / size for y in target]
                    logp = torch.log_softmax(scores[offset:offset + size], dim=-1)
                    loss = loss - float(group.get("weight", 1.0)) * (torch.tensor(target, device=device) * logp).sum()
                    offset += size
                loss = loss / len(batch)
                scaler.scale(loss).backward()
                total += loss.item()
                del encoded, logits, scores, loss
        except torch.OutOfMemoryError:
            optimizer.zero_grad(set_to_none=True)
            torch.cuda.empty_cache()
            skipped += 1
            print(f"[scene1-train] step {step + 1}: out of memory, skipped ({skipped} total)", flush=True)
            if skipped > max(10, steps // 100):
                raise SystemExit("too many out-of-memory steps; lower --max-pairs or --max-length")
            continue
        if scaler.is_enabled():
            scaler.unscale_(optimizer)
        torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
        scaler.step(optimizer)
        scaler.update()
        scheduler.step()
        optimizer.zero_grad(set_to_none=True)
        if step % 20 == 0 or step == steps - 1:
            peak = f", peak VRAM {torch.cuda.max_memory_allocated() / 2**30:.1f} GiB" if device == "cuda" else ""
            print(f"[scene1-train] step {step + 1}/{steps} loss {total:.4f} ({time.time() - started:.0f}s{peak})",
                  flush=True)

    after_uncalibrated, eval_raw, per_question = evaluate(model, tokenizer, validation_eval, positive,
                                                          args.max_length, device, args.eval_batch_pairs,
                                                          eval_amp_dtype)
    _, cal_raw, _ = evaluate(model, tokenizer, validation_cal, positive, args.max_length,
                             device, args.eval_batch_pairs, eval_amp_dtype)
    rows_by_key = calibration_rows(cal_raw, validation_cal, args.calibration_scope)
    eval_rows_by_key = calibration_rows(eval_raw, validation_eval, args.calibration_scope)
    temperatures = fit_temperatures(rows_by_key)
    noul_qids = {group["qid"] for group in validation_cal if group["type"].startswith("noul")}
    noul_keys = set(BIAS_TYPES) | {"q:" + qid for qid in noul_qids}
    biases = fit_biases(rows_by_key, temperatures, noul_keys)
    calibrated_by_key = {}
    for key, items in sorted(eval_rows_by_key.items()):
        if key in temperatures:
            calibrated_by_key[key] = calibrated_metric(items, temperatures[key], biases.get(key, 0.0))

    # Always fit type-level fallback calibration for questions unseen at
    # training time. In question scope these are only fallbacks; in type scope
    # they are the primary calibration table. Fit on the calibration half but
    # report on the evaluation half.
    type_rows = calibration_rows(cal_raw, validation_cal, "type")
    eval_type_rows = calibration_rows(eval_raw, validation_eval, "type")
    type_temperatures = fit_temperatures(type_rows)
    type_biases = fit_biases(type_rows, type_temperatures, set(BIAS_TYPES))
    calibrated_by_type = {key: calibrated_metric(items, type_temperatures[key], type_biases.get(key, 0.0))
                          for key, items in sorted(eval_type_rows.items()) if key in type_temperatures}

    args.out.mkdir(parents=True, exist_ok=True)
    save_dtype = torch.float16 if device == "cuda" else torch.float32
    model.to(save_dtype).save_pretrained(args.out, safe_serialization=True)
    tokenizer.save_pretrained(args.out)
    config = {
        "name": args.name or args.out.name,
        "base_model": args.base,
        "base_revision": args.base_revision,
        "base_commit_hash": getattr(model.config, "_commit_hash", None),
        "template_version": TEMPLATE_VERSION,
        "positive_index": positive,
        "max_length": args.max_length,
        "state_renderer": "compact-priority-json-v1",
        "type_temperature": type_temperatures,
        "question_temperature": ({key[2:]: value for key, value in temperatures.items() if key.startswith("q:")}
                                 if args.calibration_scope == "question" else {}),
        "type_bias": type_biases,
        "question_bias": ({key[2:]: value for key, value in biases.items() if key.startswith("q:")}
                          if args.calibration_scope == "question" else {}),
        # Legacy keys retained for inspection/compatibility with Kenning tooling.
        "temperature": type_temperatures,
        "bias": type_biases,
        "calibration_scope": args.calibration_scope,
        "trained_on": str(args.data),
        "train_groups": len(train),
        "validation_groups": len(validation),
        "validation_eval_groups": len(validation_eval),
        "validation_calibration_groups": len(validation_cal),
        "split_method": split_method,
        "data_summary": data_summary,
        "heldout": {
            "zero_shot": before,
            "trained_uncalibrated": after_uncalibrated,
            "per_question_uncalibrated": per_question,
            "calibrated_by_key": calibrated_by_key,
            "calibrated_by_type": calibrated_by_type,
        },
        "hyperparameters": {key: value for key, value in vars(args).items()
                            if key in ("epochs", "lr", "batch_groups", "seed", "label_smoothing",
                                       "max_length", "max_pairs", "amp_dtype", "eval_amp_dtype",
                                       "train_fraction")},
        "created": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    (args.out / CONFIG_FILE).write_text(json.dumps(config, indent=1) + "\n")
    write_model_card(args.out, args, config, data_summary)
    print(f"[scene1-train] trained uncalibrated validation: {json.dumps(after_uncalibrated['all'])}", flush=True)
    print(f"[scene1-train] saved {args.out}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
