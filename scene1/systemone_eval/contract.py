"""Question-pack and decision-envelope contract helpers.

This module implements the small, eval-only slice of the tolerant wire parser
in ``crates/providers/src/wire.rs``.  It accepts the SystemOne dialect
(``noul`` values, score legends) and the canonical 1triage dialect
(``probability`` values), then emits canonical typed answers suitable for a
``1triage.scored/v1`` record.  It never invents missing probabilities.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[2]
PACK_PATH = ROOT / "packs/soc-triage/v1/pack.yaml"
POLICY_PATH = ROOT / "packs/soc-triage/v1/policy.yaml"
PROBABILITY_EPSILON = 1e-6


class ContractError(ValueError):
    """A decision envelope or answer violates the typed contract."""


@dataclass(frozen=True)
class ParsedEnvelope:
    answers: dict[str, dict[str, Any]]
    model: str | None
    version: str | None
    usage: dict[str, Any]
    warnings: tuple[str, ...]


def load_question_specs(path: Path = PACK_PATH) -> dict[str, dict[str, Any]]:
    """Load the ordered question pack as ``name -> {prompt, kind}``."""

    pack = yaml.safe_load(path.read_text(encoding="utf-8"))
    specs: dict[str, dict[str, Any]] = {}
    for question in pack["questions"]:
        qtype = question["type"]
        if qtype == "noul":
            kind: Any = "noul"
        elif qtype == "choice":
            kind = {"choice": {"options": list(question["options"])}}
        elif qtype == "score":
            kind = {"score": {"scale": list(question["scale"])}}
        else:
            raise ContractError(f"unsupported question type {qtype!r}")
        specs[question["name"]] = {"prompt": question["prompt"], "kind": kind}
    return specs


def question_options(spec: dict[str, Any]) -> list[str]:
    kind = spec.get("kind")
    if isinstance(kind, dict) and "choice" in kind:
        return list(kind["choice"].get("options", []))
    return []


def question_scale(spec: dict[str, Any]) -> list[str]:
    kind = spec.get("kind")
    if isinstance(kind, dict) and "score" in kind:
        return list(kind["score"].get("scale", []))
    return []


def finite_probability(value: Any, context: str) -> float:
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        raise ContractError(f"{context} is not a number")
    try:
        probability = float(value)
    except OverflowError as error:
        raise ContractError(f"{context} is not finite") from error
    if not math.isfinite(probability):
        raise ContractError(f"{context} is not finite")
    if probability < -PROBABILITY_EPSILON or probability > 1.0 + PROBABILITY_EPSILON:
        raise ContractError(f"{context} probability {probability} outside [0, 1]")
    return min(1.0, max(0.0, probability))


def optional_confidence(obj: dict[str, Any], context: str) -> float | None:
    if "confidence" not in obj or obj["confidence"] is None:
        return None
    return finite_probability(obj["confidence"], f"{context} confidence")


def parse_probabilities(value: Any, context: str) -> dict[str, float]:
    """Parse object or entry-array probabilities into a string-keyed map."""

    out: dict[str, float] = {}
    if isinstance(value, dict):
        items = value.items()
    elif isinstance(value, list):
        entries = []
        for entry in value:
            if not isinstance(entry, dict):
                raise ContractError(f"{context} entry is not an object")
            key = entry.get("value")
            if isinstance(key, str):
                rendered = key
            elif isinstance(key, (int, float)) and not isinstance(key, bool) and math.isfinite(float(key)):
                rendered = str(key)
            else:
                raise ContractError(f"{context} entry is missing a string/number value")
            entries.append((rendered, entry.get("probability")))
        items = entries
    else:
        raise ContractError(f"{context} probabilities must be an object or array")
    for key, raw in items:
        out[str(key)] = finite_probability(raw, f"{context}.{key}")
    return out


def legend_label(legend: Any, score: float) -> str | None:
    # Rust f64::round rounds halves away from zero. The wire parser also keeps
    # negative object keys and clamps negative array indices to zero; preserve
    # those quirks because this module is a compatibility parser, not a policy.
    rounded = math.floor(score + 0.5) if score >= 0 else math.ceil(score - 0.5)
    if abs(rounded) >= 1e15:
        return None
    if isinstance(legend, dict):
        value = legend.get(str(int(rounded)))
        return value if isinstance(value, str) else None
    if isinstance(legend, list):
        index = max(0, int(rounded))
        if index < len(legend) and isinstance(legend[index], str):
            return legend[index]
    return None


def parse_answer(name: str, value: Any, spec: dict[str, Any] | None = None) -> dict[str, Any]:
    """Parse one SystemOne/canonical answer into canonical answer JSON."""

    context = f"answer {name}"
    if not isinstance(value, dict):
        raise ContractError(f"{context} is not an object")
    answer_type = value.get("type")
    if not isinstance(answer_type, str):
        raise ContractError(f"{context} is missing a type field")

    if answer_type in {"noul", "predicate"}:
        raw = value.get("noul", value.get("probability"))
        probability = finite_probability(raw, f"{context} noul/probability")
        answer: dict[str, Any] = {"type": "noul", "probability": probability}
        confidence = optional_confidence(value, context)
        if confidence is not None:
            answer["confidence"] = confidence
        return answer

    if answer_type == "choice":
        choice = value.get("choice")
        if not isinstance(choice, str) or not choice:
            raise ContractError(f"{context} choice answer has no choice string")
        options = question_options(spec or {})
        if options and choice not in options:
            raise ContractError(f"{context} winning choice {choice!r} is not a requested option")
        probabilities = (
            parse_probabilities(value["probabilities"], context)
            if "probabilities" in value
            else {}
        )
        answer = {"type": "choice", "choice": choice, "probabilities": probabilities}
        confidence = optional_confidence(value, context)
        if confidence is not None:
            answer["confidence"] = confidence
        return answer

    if answer_type == "score":
        raw_score = value.get("score")
        if not isinstance(raw_score, (int, float)) or isinstance(raw_score, bool):
            raise ContractError(f"{context} score answer has no numeric score")
        score = float(raw_score)
        if not math.isfinite(score):
            raise ContractError(f"{context} score is not finite")
        probabilities = (
            parse_probabilities(value["probabilities"], context)
            if "probabilities" in value
            else {}
        )
        label = value.get("label")
        if not isinstance(label, str):
            label = legend_label(value.get("legend"), score)
        answer = {"type": "score", "score": score, "probabilities": probabilities}
        if label is not None:
            answer["label"] = label
        confidence = optional_confidence(value, context)
        if confidence is not None:
            answer["confidence"] = confidence
        return answer

    if answer_type == "refusal":
        answer = {"type": "refusal"}
        if isinstance(value.get("reason"), str):
            answer["reason"] = value["reason"]
        return answer

    raise ContractError(f"{context} has unexpected answer type {answer_type!r}")


def parse_usage(value: Any) -> dict[str, Any]:
    """Parse decision/chat usage while preserving incomplete-cost honesty."""

    usage = {
        "input_tokens": 0,
        "output_tokens": 0,
        "cost_complete": True,
        "unpriced_tokens": 0,
        "unknown_cost_calls": 0,
    }
    if not isinstance(value, dict):
        return usage
    input_tokens = value.get("input_tokens", value.get("prompt_tokens", 0))
    output_tokens = value.get("output_tokens", value.get("completion_tokens", 0))
    if isinstance(input_tokens, int) and not isinstance(input_tokens, bool) and input_tokens >= 0:
        usage["input_tokens"] = input_tokens
    if isinstance(output_tokens, int) and not isinstance(output_tokens, bool) and output_tokens >= 0:
        usage["output_tokens"] = output_tokens
    cost = value.get("cost", value.get("cost_usd"))
    if isinstance(cost, (int, float)) and not isinstance(cost, bool) and math.isfinite(float(cost)):
        usage["cost_usd"] = float(cost)
        usage["cost_complete"] = bool(value.get("cost_complete", True))
    else:
        usage["cost_complete"] = False
        usage["unpriced_tokens"] = usage["input_tokens"] + usage["output_tokens"]
    if isinstance(value.get("unpriced_tokens"), int) and not isinstance(value.get("unpriced_tokens"), bool):
        usage["unpriced_tokens"] = max(0, value["unpriced_tokens"])
    if isinstance(value.get("unknown_cost_calls"), int) and not isinstance(value.get("unknown_cost_calls"), bool):
        usage["unknown_cost_calls"] = max(0, value["unknown_cost_calls"])
    return usage


def answer_warnings(
    answers: dict[str, dict[str, Any]], specs: dict[str, dict[str, Any]]
) -> tuple[str, ...]:
    """Non-fatal semantic issues used by coverage and fairness reports."""

    warnings: list[str] = []
    for name, spec in specs.items():
        answer = answers.get(name)
        if answer is None:
            warnings.append(f"missing_answer:{name}")
            continue
        options = question_options(spec)
        scale = question_scale(spec)
        probabilities = answer.get("probabilities")
        expected = options if options else scale
        if expected and isinstance(probabilities, dict):
            missing = [key for key in expected if key not in probabilities and str(expected.index(key)) not in probabilities]
            if missing:
                warnings.append(f"incomplete_distribution:{name}")
            total = sum(probabilities.values())
            if probabilities and abs(total - 1.0) > 0.02:
                warnings.append(f"distribution_sum:{name}:{total:.6f}")
    return tuple(sorted(set(warnings)))


def parse_envelope(
    response: dict[str, Any], specs: dict[str, dict[str, Any]]
) -> ParsedEnvelope:
    """Parse a complete SystemOne/canonical decision response envelope.

    Like the native provider adapters, a missing or malformed answer makes the
    whole decision a provider/schema error.  Partial answers are not silently
    retained because doing so would manufacture score coverage that the serving
    contract did not actually provide.
    """

    if not isinstance(response, dict):
        raise ContractError("decision response is not an object")
    answers_value = response.get("answers")
    if not isinstance(answers_value, dict):
        raise ContractError("response has no answers object")
    answers: dict[str, dict[str, Any]] = {}
    for name, spec in specs.items():
        if name not in answers_value:
            raise ContractError(f"response is missing an answer for question {name}")
        answers[name] = parse_answer(name, answers_value[name], spec)

    model: str | None = None
    version: str | None = None
    raw_model = response.get("model")
    if isinstance(raw_model, str) and raw_model:
        model = raw_model
    elif isinstance(raw_model, dict):
        if isinstance(raw_model.get("model"), str):
            model = raw_model["model"]
        elif isinstance(raw_model.get("name"), str):
            model = raw_model["name"]
        if isinstance(raw_model.get("version"), str):
            version = raw_model["version"]
    if isinstance(response.get("model_version"), str):
        version = response["model_version"]
    elif isinstance(response.get("version"), str):
        version = response["version"]

    return ParsedEnvelope(
        answers=answers,
        model=model,
        version=version,
        usage=parse_usage(response.get("usage")),
        warnings=answer_warnings(answers, specs),
    )


def qualified_model(provider: str, model: str | None, version: str | None) -> str | None:
    if not model:
        return None
    name = f"{provider}/{model}"
    return f"{name}@{version}" if version else name
