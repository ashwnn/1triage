"""Batching, calibration, and response construction for SystemOne serving."""

from __future__ import annotations

import math
import time
from dataclasses import dataclass
from typing import Any

try:
    from .backends import BackendError, CrossEncoderBackend
    from .contract import (
        ANSWER_IN_CONTEXT_TEMPLATE,
        DecisionInput,
        Limits,
        Question,
        RequestValidationError,
        describe,
        hypotheses,
        render_premise,
        render_systemone_state,
        validate_request,
    )
except ImportError:  # Direct script execution
    import sys
    from pathlib import Path

    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from backends import BackendError, CrossEncoderBackend
    from contract import (
        ANSWER_IN_CONTEXT_TEMPLATE,
        DecisionInput,
        Limits,
        Question,
        RequestValidationError,
        describe,
        hypotheses,
        render_premise,
        render_systemone_state,
        validate_request,
    )


@dataclass(frozen=True)
class PreparedQuestion:
    question: Question
    candidates: tuple[Any, ...]
    start: int
    count: int


def spread_confidence(probabilities: list[float]) -> float:
    """Concentration measure used by the public SystemOne examples."""

    count = len(probabilities)
    if count < 2:
        return 1.0
    value = (max(probabilities) - 1 / count) / (1 - 1 / count)
    return round(min(max(value, 0.0), 1.0), 6)


def softmax(scores: list[float]) -> list[float]:
    if not scores or any(not math.isfinite(score) for score in scores):
        raise ValueError("scores must be finite")
    offset = max(scores)
    values = [math.exp(score - offset) for score in scores]
    total = sum(values)
    if not math.isfinite(total) or total <= 0:
        raise ValueError("softmax normalization failed")
    return [value / total for value in values]


def calibration_key(question: Question) -> str:
    if question.qtype != "noul":
        return question.qtype
    if question.criteria is None:
        return "noul_bare"
    if isinstance(question.criteria, str) and not question.criteria.strip():
        return "noul_bare"
    if isinstance(question.criteria, dict) and not any(
        describe(value) for value in question.criteria.values()
    ):
        return "noul_bare"
    return "noul_criteria"


class DecisionEngine:
    """Prepare candidate pairs once per request, then decode per-question groups."""

    def __init__(
        self, backend: CrossEncoderBackend, limits: Limits | None = None
    ) -> None:
        self.backend = backend
        self.limits = limits or Limits()

    def _prepare(
        self, request: DecisionInput
    ) -> tuple[list[PreparedQuestion], list[tuple[str, str]]]:
        prepared: list[PreparedQuestion] = []
        pairs: list[tuple[str, str]] = []
        template = getattr(self.backend, "template_style", "kenning-systemone-v1")
        state_text = (
            request.premise
            if template == ANSWER_IN_CONTEXT_TEMPLATE
            else render_systemone_state(request.state)
        )
        if len(state_text.encode("utf-8")) > self.limits.max_state_bytes:
            raise RequestValidationError(
                "state_too_large",
                f"rendered state exceeds {self.limits.max_state_bytes} bytes",
                413,
            )
        for question in request.questions:
            texts, candidates = hypotheses(question, template)
            premise = render_premise(question, state_text, template)
            shared = self.backend.shared_premise(premise, texts)
            start = len(pairs)
            pairs.extend((shared, text) for text in texts)
            prepared.append(
                PreparedQuestion(
                    question=question,
                    candidates=tuple(candidates),
                    start=start,
                    count=len(texts),
                )
            )
        return prepared, pairs

    def _temperature(self, question: Question) -> float:
        key = calibration_key(question)
        value = self.backend.temperatures.get(
            key, self.backend.temperatures.get(question.qtype, 1.0)
        )
        return value if math.isfinite(value) and value > 0 else 1.0

    def _bias(self, question: Question) -> float:
        if question.qtype != "noul":
            return 0.0
        key = calibration_key(question)
        value = self.backend.biases.get(key, self.backend.biases.get("noul", 0.0))
        return value if math.isfinite(value) else 0.0

    def _group_probabilities(
        self, item: PreparedQuestion, flat_scores: list[float]
    ) -> list[float]:
        raw = flat_scores[item.start : item.start + item.count]
        if len(raw) != item.count or any(not math.isfinite(score) for score in raw):
            raise ValueError("model did not return finite scores for every candidate")
        temperature = self._temperature(item.question)
        scaled = [score / temperature for score in raw]
        bias = self._bias(item.question)
        if bias:
            scaled[0] += bias
        return softmax(scaled)

    @staticmethod
    def _refusal(reason: str) -> dict[str, Any]:
        return {"type": "refusal", "reason": reason}

    def _format_noul(self, probabilities: list[float], dialect: str) -> dict[str, Any]:
        probability = round(probabilities[0], 6)
        if dialect == "canonical":
            return {"type": "noul", "probability": probability}
        return {"type": "noul", "noul": probability}

    def _format_choice(
        self,
        candidates: tuple[Any, ...],
        probabilities: list[float],
    ) -> dict[str, Any]:
        best = max(range(len(probabilities)), key=probabilities.__getitem__)
        options = [str(candidate) for candidate in candidates]
        return {
            "type": "choice",
            "choice": options[best],
            "confidence": spread_confidence(probabilities),
            "probabilities": {
                option: round(probability, 6)
                for option, probability in zip(options, probabilities)
            },
        }

    def _format_score(
        self,
        candidates: tuple[Any, ...],
        probabilities: list[float],
        dialect: str,
    ) -> dict[str, Any]:
        labels = [describe(candidate) for candidate in candidates]
        expected = round(
            sum(index * probability for index, probability in enumerate(probabilities)),
            6,
        )
        confidence = spread_confidence(probabilities)
        best = max(range(len(probabilities)), key=probabilities.__getitem__)
        if dialect == "canonical":
            return {
                "type": "score",
                "score": expected,
                "label": labels[best],
                "confidence": confidence,
                "probabilities": {
                    label: round(probability, 6)
                    for label, probability in zip(labels, probabilities)
                },
            }
        return {
            "type": "score",
            "score": expected,
            "confidence": confidence,
            "legend": {str(index): label for index, label in enumerate(labels)},
            "probabilities": {
                str(index): round(probability, 6)
                for index, probability in enumerate(probabilities)
            },
        }

    def _format_answer(
        self,
        item: PreparedQuestion,
        probabilities: list[float] | None,
        dialect: str,
    ) -> dict[str, Any]:
        if probabilities is None:
            return self._refusal("model_no_finite_score")
        if item.question.qtype == "noul":
            return self._format_noul(probabilities, dialect)
        if item.question.qtype == "choice":
            return self._format_choice(item.candidates, probabilities)
        return self._format_score(item.candidates, probabilities, dialect)

    def answer(self, body: Any, forced_dialect: str | None = None) -> dict[str, Any]:
        started = time.perf_counter()
        request = validate_request(body, self.limits, forced_dialect)  # type: ignore[arg-type]
        prepared, pairs = self._prepare(request)
        try:
            flat_scores, input_tokens = self.backend.score_pairs(pairs)
        except BackendError:
            raise
        except Exception as exc:
            raise BackendError(
                "model backend failed before returning a complete batch"
            ) from exc
        if len(flat_scores) != len(pairs):
            raise BackendError(
                "model backend returned the wrong number of candidate scores"
            )
        if not isinstance(input_tokens, int) or input_tokens < 0:
            raise BackendError("model backend returned invalid usage accounting")

        answers: dict[str, Any] = {}
        for item in prepared:
            try:
                probabilities = self._group_probabilities(item, flat_scores)
            except ValueError:
                probabilities = None
            answers[item.question.name] = self._format_answer(
                item, probabilities, request.dialect
            )

        latency_ms = round((time.perf_counter() - started) * 1000, 3)
        metadata = self.backend.metadata()
        response = {
            "answers": answers,
            "model": self.backend.name,
            "model_version": self.backend.version,
            "usage": {"input_tokens": input_tokens, "output_tokens": 0},
            "latency_ms": latency_ms,
            "model_metadata": metadata,
            "calibration": {
                "temperature": dict(self.backend.temperatures),
                "bias": dict(self.backend.biases),
                "source": self.backend.calibration_source,
                "scope": "model bundle temperature scaling; validate on local alert history before policy use",
            },
        }
        if request.requested_model:
            response["requested_model"] = request.requested_model
        return response
