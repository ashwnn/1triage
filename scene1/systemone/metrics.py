"""Validation metrics and temperature fitting for grouped candidate logits."""

import math
from collections import defaultdict
from dataclasses import dataclass


@dataclass(frozen=True)
class ScoredGroup:
    question: str
    logits: tuple[float, ...]
    target_distribution: tuple[float, ...]


def _validate_groups(grouped_logits, target_distributions):
    if len(grouped_logits) != len(target_distributions):
        raise ValueError("logit and target group counts differ")
    for logits, target in zip(grouped_logits, target_distributions, strict=True):
        if len(logits) != len(target) or len(logits) < 2:
            raise ValueError("each group needs at least two candidates and matching targets")
        if not all(math.isfinite(value) for value in logits):
            raise ValueError("logits must be finite")
        if any(value < 0 for value in target) or not math.isclose(sum(target), 1.0, abs_tol=0.02):
            raise ValueError("target distributions must be non-negative and sum to one")


def softmax(logits, temperature=1.0):
    if temperature <= 0 or not math.isfinite(temperature):
        raise ValueError("temperature must be positive and finite")
    scaled = [value / temperature for value in logits]
    offset = max(scaled)
    weights = [math.exp(value - offset) for value in scaled]
    total = sum(weights)
    return [value / total for value in weights]


def cross_entropy(logits, target_distribution, temperature=1.0):
    probabilities = softmax(logits, temperature)
    return -sum(target * math.log(max(probability, 1e-15))
                for target, probability in zip(target_distribution, probabilities, strict=True))


def mean_cross_entropy(grouped_logits, target_distributions, temperature=1.0):
    _validate_groups(grouped_logits, target_distributions)
    if not grouped_logits:
        return None
    return sum(cross_entropy(logits, target, temperature)
               for logits, target in zip(grouped_logits, target_distributions, strict=True)) / len(grouped_logits)


def fit_temperature(grouped_logits, target_distributions, minimum=0.05, maximum=20.0):
    """Fit one scalar temperature by minimizing validation negative log likelihood.

    The search is over log-temperature with golden-section minimization, which is
    deterministic and dependency-free. The caller is responsible for using a
    calibration split rather than the final test split.
    """
    _validate_groups(grouped_logits, target_distributions)
    if not grouped_logits:
        raise ValueError("cannot fit temperature without validation groups")
    if minimum <= 0 or maximum <= minimum:
        raise ValueError("invalid temperature bounds")

    def objective(log_temperature):
        return mean_cross_entropy(grouped_logits, target_distributions, math.exp(log_temperature))

    left = math.log(minimum)
    right = math.log(maximum)
    inverse_phi = (math.sqrt(5.0) - 1.0) / 2.0
    first = right - inverse_phi * (right - left)
    second = left + inverse_phi * (right - left)
    first_value = objective(first)
    second_value = objective(second)
    for _ in range(100):
        if first_value < second_value:
            right = second
            second, second_value = first, first_value
            first = right - inverse_phi * (right - left)
            first_value = objective(first)
        else:
            left = first
            first, first_value = second, second_value
            second = left + inverse_phi * (right - left)
            second_value = objective(second)
    return math.exp((left + right) / 2.0)


def macro_f1(truth, predictions):
    labels = sorted(set(truth) | set(predictions))
    if not labels:
        return None
    scores = []
    for label in labels:
        tp = sum(t == label and p == label for t, p in zip(truth, predictions, strict=True))
        fp = sum(t != label and p == label for t, p in zip(truth, predictions, strict=True))
        fn = sum(t == label and p != label for t, p in zip(truth, predictions, strict=True))
        denominator = 2 * tp + fp + fn
        scores.append(0.0 if denominator == 0 else 2 * tp / denominator)
    return sum(scores) / len(scores)


def expected_calibration_error(confidences, correct, bins=10):
    if len(confidences) != len(correct):
        raise ValueError("confidence and correctness counts differ")
    if not confidences:
        return None
    if bins < 1:
        raise ValueError("bins must be positive")
    grouped = [[] for _ in range(bins)]
    for confidence, is_correct in zip(confidences, correct, strict=True):
        index = min(bins - 1, int(confidence * bins))
        grouped[index].append((confidence, is_correct))
    error = 0.0
    for bucket in grouped:
        if not bucket:
            continue
        mean_confidence = sum(item[0] for item in bucket) / len(bucket)
        accuracy = sum(1 for item in bucket if item[1]) / len(bucket)
        error += len(bucket) / len(confidences) * abs(accuracy - mean_confidence)
    return error


def classification_metrics(grouped_logits, target_distributions, temperature=1.0):
    """Return pooled grouped-classification metrics.

    Macro-F1 is meaningful within one fixed question. Pooled macro-F1 across
    different questions is only a rough diagnostic because class indices are not
    semantically shared.
    """
    _validate_groups(grouped_logits, target_distributions)
    count = len(grouped_logits)
    if count == 0:
        return {"count": 0, "cross_entropy": None, "accuracy": None, "macro_f1": None,
                "brier": None, "ece": None}
    truth = []
    predictions = []
    confidences = []
    correct = []
    brier = 0.0
    nll = 0.0
    for logits, target in zip(grouped_logits, target_distributions, strict=True):
        probabilities = softmax(logits, temperature)
        predicted = max(range(len(probabilities)), key=lambda index: probabilities[index])
        expected = max(range(len(target)), key=lambda index: target[index])
        truth.append(expected)
        predictions.append(predicted)
        confidences.append(probabilities[predicted])
        correct.append(predicted == expected)
        brier += sum((probability - target_probability) ** 2
                     for probability, target_probability in zip(probabilities, target, strict=True))
        nll += -sum(target_probability * math.log(max(probability, 1e-15))
                    for target_probability, probability in zip(target, probabilities, strict=True))
    return {
        "count": count,
        "cross_entropy": nll / count,
        "accuracy": sum(correct) / count,
        "macro_f1": macro_f1(truth, predictions),
        "brier": brier / count,
        "ece": expected_calibration_error(confidences, correct),
    }


def summarize_records(records, temperature=1.0):
    """Summarize `(question, logits, target)` records overall and per question."""
    grouped = defaultdict(list)
    for record in records:
        grouped[record.question].append(record)

    def unpack(items):
        return ([tuple(item.logits) for item in items],
                [tuple(item.target_distribution) for item in items])

    all_logits, all_targets = unpack(records)
    result = {"overall": classification_metrics(all_logits, all_targets, temperature),
              "per_question": {}}
    for question in sorted(grouped):
        logits, targets = unpack(grouped[question])
        result["per_question"][question] = classification_metrics(logits, targets, temperature)
    per_question = result["per_question"]
    if per_question:
        result["macro_question_accuracy"] = sum(
            metric["accuracy"] for metric in per_question.values()) / len(per_question)
        result["macro_question_f1"] = sum(
            metric["macro_f1"] for metric in per_question.values()) / len(per_question)
    else:
        result["macro_question_accuracy"] = None
        result["macro_question_f1"] = None
    return result
