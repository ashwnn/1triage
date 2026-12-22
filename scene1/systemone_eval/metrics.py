"""Coverage, calibration, classification, and workload metrics.

These implementations are deliberately small and deterministic.  They mirror
native metric definitions closely enough for fixture tests and fairness
audits; confirmatory numbers should still come from ``1triage analyze``.
"""

from __future__ import annotations

import math
from collections import Counter, defaultdict
from typing import Any, Iterable


def finite_unit_interval(value: Any) -> float | None:
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        return None
    value = float(value)
    return value if math.isfinite(value) and 0.0 <= value <= 1.0 else None


def answer_probability(answer: Any) -> float | None:
    if isinstance(answer, dict) and answer.get("type") == "noul":
        return finite_unit_interval(answer.get("probability"))
    return None


def option_probability(answer: Any, option: str) -> float | None:
    if not isinstance(answer, dict) or answer.get("type") not in {"choice", "score"}:
        return None
    probabilities = answer.get("probabilities")
    if not isinstance(probabilities, dict):
        return None
    return finite_unit_interval(probabilities.get(option))


def score_components(answers: dict[str, Any]) -> dict[str, float | None]:
    verdict = answers.get("verdict")
    benign = option_probability(verdict, "benign_authorized")
    false_positive = option_probability(verdict, "false_positive")
    attention = None
    if benign is not None and false_positive is not None:
        attention = 1.0 - benign - false_positive
        attention = attention if 0.0 <= attention <= 1.0 else None
    return {
        "is_malicious": answer_probability(answers.get("is_malicious")),
        "needs_human": answer_probability(answers.get("needs_human")),
        "verdict_attention": attention,
    }


def primary_score(answers: dict[str, Any]) -> float | None:
    values = [value for value in score_components(answers).values() if value is not None]
    return max(values) if values else None


def binary_calibration(observations: Iterable[tuple[float, bool]]) -> dict[str, Any] | None:
    """Ten-bin ECE/MCE/Brier using the native bin boundary convention."""

    observations = list(observations)
    if not observations or any(not math.isfinite(p) or not 0 <= p <= 1 for p, _ in observations):
        return None
    counts = [0] * 10
    sums = [0.0] * 10
    positives = [0] * 10
    brier = 0.0
    for probability, label in observations:
        index = min(9, int(probability * 10.0))
        counts[index] += 1
        sums[index] += probability
        positives[index] += int(label)
        brier += (probability - float(label)) ** 2
    ece = 0.0
    mce = 0.0
    bins = []
    for index in range(10):
        count = counts[index]
        mean = sums[index] / count if count else None
        fraction = positives[index] / count if count else None
        if mean is not None and fraction is not None:
            error = abs(mean - fraction)
            ece += error * count / len(observations)
            mce = max(mce, error)
        bins.append(
            {
                "lower": index / 10.0,
                "upper": (index + 1) / 10.0,
                "count": count,
                "mean_probability": mean,
                "observed_fraction": fraction,
            }
        )
    return {"ece": ece, "mce": mce, "brier": brier / len(observations), "bins": bins}


def macro_f1(confusion_matrix: dict[str, dict[str, int]]) -> float | None:
    classes = (set(confusion_matrix) | {predicted for row in confusion_matrix.values() for predicted in row}) - {"missing"}
    scores = []
    for label in classes:
        tp = confusion_matrix.get(label, {}).get(label, 0)
        total = sum(confusion_matrix.get(label, {}).values()) + sum(row.get(label, 0) for row in confusion_matrix.values())
        if total:
            scores.append(2 * tp / total)
    return sum(scores) / len(scores) if scores else None


def auroc_average_precision(observations: Iterable[tuple[float, bool]]) -> dict[str, float | None]:
    rows = sorted(observations, key=lambda item: item[0], reverse=True)
    positive = sum(label for _, label in rows)
    negative = len(rows) - positive
    tp = fp = 0
    concordant = 0.0
    average_precision = 0.0
    index = 0
    while index < len(rows):
        end = index + 1
        while end < len(rows) and rows[end][0] == rows[index][0]:
            end += 1
        group_positive = sum(label for _, label in rows[index:end])
        group_negative = end - index - group_positive
        concordant += group_negative * (tp + group_positive / 2.0)
        tp += group_positive
        fp += group_negative
        if positive:
            average_precision += group_positive / positive * tp / (tp + fp)
        index = end
    return {
        "auroc": concordant / (positive * negative) if positive and negative else None,
        "average_precision": average_precision if positive else None,
    }


def score_coverage(records: Iterable[dict[str, Any]], required_questions: Iterable[str]) -> dict[str, Any]:
    """Measure whether scored rows carry usable typed probabilities.

    Coverage is reported per unique alert/arm rather than per JSONL line so a
    duplicate or retried line cannot hide missing decisions.
    """

    required = list(required_questions)
    latest: dict[tuple[str, str], dict[str, Any]] = {}
    duplicate_lines = 0
    for record in records:
        features = record.get("features") if isinstance(record.get("features"), dict) else {}
        key = (str(features.get("alert_id", "")), str(record.get("arm", "")))
        if key in latest:
            duplicate_lines += 1
            existing = latest[key]
            if existing.get("status") == "scored" and record.get("status") != "scored":
                continue
        latest[key] = record

    arms: dict[str, dict[str, Any]] = defaultdict(lambda: {
        "alerts": 0,
        "status": Counter(),
        "questions": {name: 0 for name in required},
        "components": Counter(),
        "model_present": 0,
    })
    for (_, arm), record in latest.items():
        view = arms[arm]
        view["alerts"] += 1
        status = str(record.get("status", "missing"))
        view["status"][status] += 1
        if record.get("model"):
            view["model_present"] += 1
        if status != "scored":
            continue
        answers = record.get("raw_answers") if isinstance(record.get("raw_answers"), dict) else {}
        for name in required:
            if name in answers and answers[name].get("type") != "refusal":
                view["questions"][name] += 1
        components = score_components(answers)
        for name, value in components.items():
            if value is not None:
                view["components"][name] += 1
        if primary_score(answers) is not None:
            view["components"]["primary"] += 1

    result = {}
    for arm, view in sorted(arms.items()):
        total = view["alerts"]
        scored = view["status"].get("scored", 0)
        result[arm] = {
            "alerts": total,
            "status": dict(sorted(view["status"].items())),
            "scored_fraction": scored / total if total else None,
            "model_identity_fraction": view["model_present"] / total if total else None,
            "question_coverage": {
                name: {
                    "count": count,
                    "fraction": count / total if total else None,
                    "fraction_of_scored": count / scored if scored else None,
                }
                for name, count in sorted(view["questions"].items())
            },
            "component_coverage": {
                name: {
                    "count": view["components"].get(name, 0),
                    "fraction": view["components"].get(name, 0) / total if total else None,
                    "fraction_of_scored": view["components"].get(name, 0) / scored if scored else None,
                }
                for name in ("is_malicious", "needs_human", "verdict_attention", "primary")
            },
        }
    return {
        "unique_alert_arms": len(latest),
        "duplicate_lines": duplicate_lines,
        "arms": result,
    }


def operating_point(metrics: dict[str, Any], analysis: dict[str, Any], arm: str) -> dict[str, Any] | None:
    targets = analysis.get("arms", {}).get(arm, {}).get("targets") or []
    primary = analysis.get("primary_target")
    row = next((item for item in targets if item.get("target_recall") == primary), None)
    if row is None:
        return None
    positives = row.get("n_positive", 0)
    total = row.get("n_alerts", 0)
    negatives = total - positives
    benign_escalated = row.get("escalated_alerts", 0) - (positives - row.get("missed_count", 0))
    return {
        "target_calibration_recall": row.get("target_recall"),
        "observed_calibration_recall": row.get("calibration_recall"),
        "test_review_required_recall": row.get("recall"),
        "test_benign_workload_reduction": (negatives - benign_escalated) / negatives if negatives else None,
        "test_workload_reduction": row.get("workload_reduction"),
        "test_missed_review_required": row.get("missed_count"),
        "threshold": row.get("threshold"),
        "threshold_infinite": row.get("threshold_infinite"),
    }


def matched_recall_reductions(
    comparisons: Iterable[tuple], *, target: float = 0.99
) -> tuple[float | None, dict[str, float | None]]:
    """Descriptive test-set frontier at a recall shared by every system.

    Preferred entries are ``(label, arm_json, metrics)``, where ``metrics`` is
    the operating-point summary containing ``test_missed_review_required``.
    Legacy ``(arm_json, metrics)`` entries are also accepted and receive
    positional labels.  The method follows the existing Scene1 leaderboard:
    precision/recall oracle-curve points are converted to covered positives
    and benign escalations, then the lowest commonly achieved covered-positive
    count at or above ``target`` is used.  This is descriptive only and must
    never select thresholds or systems by itself.
    """

    normalized: list[tuple[str, dict[str, Any], dict[str, Any]]] = []
    for position, entry in enumerate(comparisons):
        if len(entry) == 3:
            label, arm, metrics = entry
        elif len(entry) == 2:
            arm, metrics = entry
            label = f"system-{position}"
        else:
            raise ValueError("matched-recall entries must be (label, arm, metrics) or (arm, metrics)")
        normalized.append((str(label), arm, metrics))

    labels = [label for label, _, _ in normalized]
    unavailable = {label: None for label in labels}
    frontiers: list[tuple[int, dict[int, float]]] = []
    for label, arm, metrics in normalized:
        points = (arm.get("targets") or [])
        if not points or "test_missed_review_required" not in metrics:
            return None, unavailable
        point = points[0]
        positives = point.get("n_positive", 0)
        negatives = point.get("n_alerts", 0) - positives
        frontier: dict[int, float] = {}
        if positives and negatives:
            for row in arm.get("test_set_oracle_curve", []) or []:
                recall = row.get("recall")
                precision = row.get("precision")
                if recall is None or recall < target or not precision:
                    continue
                covered = round(recall * positives)
                if covered <= 0:
                    continue
                benign_escalated = round(covered / precision) - covered
                frontier[covered] = max(frontier.get(covered, 0.0), 1.0 - benign_escalated / negatives)
        frontiers.append((positives, frontier))
    if not frontiers or len({positives for positives, _ in frontiers}) != 1:
        return None, unavailable
    shared = set.intersection(*(set(frontier) for _, frontier in frontiers)) if frontiers else set()
    if not shared:
        return None, unavailable
    covered = min(shared)
    matched_recall = covered / frontiers[0][0]
    return matched_recall, {
        label: frontier.get(covered)
        for label, (_, frontier) in zip(labels, frontiers)
    }
