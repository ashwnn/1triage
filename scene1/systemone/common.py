"""Shared SystemOne cross-encoder primitives for Scene1.

Adapted from systemone-builder's Apache-2.0 Kenning implementation (see
LICENSE-Apache-2.0.txt in this directory). The Scene1 version uses compact,
deterministically sorted JSON state rendering and explicit train/validation
split metadata.
"""
from __future__ import annotations

import json
import math
import os
import threading
import time
from pathlib import Path
from typing import Any, Literal, Sequence

from pydantic import BaseModel, ConfigDict, Field, model_validator

CONFIG_FILE = "kenning.json"
TEMPLATE_VERSION = 2
DEFAULT_BASE = "cisco-ai/SecureBERT2.0-cross_encoder"
BIAS_TYPES = {"noul", "noul_bare", "noul_criteria"}
BIAS_LIMIT = 4.0


class Question(BaseModel):
    model_config = ConfigDict(extra="forbid")

    type: Literal["noul", "choice", "score"]
    instructions: str = Field(min_length=1)
    criteria: dict[str, Any] | list[Any] | str | None = None

    @model_validator(mode="after")
    def _check_criteria(self) -> "Question":
        criteria = self.criteria
        if self.type == "choice":
            if not isinstance(criteria, dict) or not 2 <= len(criteria) <= 255:
                raise ValueError("choice criteria must map option names to descriptions")
        elif self.type == "score":
            if not isinstance(criteria, list) or not 2 <= len(criteria) <= 10:
                raise ValueError("score criteria must be an ordered list of levels")
        elif criteria is not None and not isinstance(criteria, (str, dict)):
            raise ValueError("noul criteria must be a string or object")
        return self


class SystemOneRequest(BaseModel):
    state: str | dict[str, Any]
    model: str | None = None
    questions: dict[str, Question] = Field(min_length=1)


class NoulAnswer(BaseModel):
    type: Literal["noul"] = "noul"
    noul: float


class ChoiceAnswer(BaseModel):
    type: Literal["choice"] = "choice"
    choice: str
    confidence: float
    probabilities: dict[str, float]


class ScoreAnswer(BaseModel):
    type: Literal["score"] = "score"
    score: float
    confidence: float
    legend: dict[str, str] = Field(default_factory=dict)
    probabilities: dict[str, float]


class Usage(BaseModel):
    input_tokens: int = 0
    output_tokens: int = 0


class SystemOneResponse(BaseModel):
    model: str
    model_version: str | None = None
    answers: dict[str, NoulAnswer | ChoiceAnswer | ScoreAnswer]
    usage: Usage = Field(default_factory=Usage)
    latency_ms: float | None = None


# Keys that carry compact, high-value decision structure must survive token
# budgeting. Raw telemetry is evidence too, but it is unbounded and therefore
# serialized after the alert's normalized fields. Unknown keys sort stably in
# the middle so arbitrary SystemOne states remain deterministic.
_KEY_ORDER = {
    "alerts": 0, "facts": 1, "schema": 2, "security": 3, "meta": 4,
    "rule": 0, "severity": 1, "source": 2, "time": 3, "occurred_at": 3,
    "entities": 4, "mitre": 5, "summary": 6, "description": 7,
    "key": 0, "entity": 1, "value": 2, "confidence": 3,
    "id": 30, "tenant_id": 31, "observed_at": 32,
    "metadata": 80, "raw_payload_untrusted_data": 90, "raw_payload": 90,
    "raw": 91, "payload": 92, "events": 93, "untrusted_data_notice": 99,
}


def _ordered(value: Any) -> Any:
    if isinstance(value, dict):
        keys = sorted(value, key=lambda key: (_KEY_ORDER.get(str(key), 40), str(key)))
        return {key: _ordered(value[key]) for key in keys}
    if isinstance(value, list):
        return [_ordered(item) for item in value]
    return value


def render_state(state: str | dict[str, Any]) -> str:
    """Render state exactly as training does: compact, priority-ordered JSON."""
    if isinstance(state, str):
        return state
    return json.dumps(_ordered(state), ensure_ascii=False, separators=(",", ":"), default=str)


def describe(description: Any) -> str:
    if description is None:
        return ""
    if isinstance(description, str):
        return description
    if isinstance(description, dict):
        parts = []
        for key, value in description.items():
            rendered = "; ".join(map(str, value)) if isinstance(value, list) else str(value)
            parts.append(rendered if key == "what" else f"{key.replace('_', ' ')}: {rendered}")
        return " | ".join(parts)
    return str(description)


def spread_confidence(probs: Sequence[float]) -> float:
    n = len(probs)
    if n < 2:
        return 1.0
    confidence = (max(probs) - 1 / n) / (1 - 1 / n)
    return round(min(max(confidence, 0.0), 1.0), 6)


def _normalize(probs: Sequence[float]) -> list[float]:
    total = sum(probs)
    if total <= 0:
        return [1 / len(probs)] * len(probs)
    return [p / total for p in probs]


def noul_answer(p_yes: float, p_no: float) -> NoulAnswer:
    yes, _ = _normalize([p_yes, p_no])
    return NoulAnswer(noul=round(yes, 6))


def choice_answer(options: Sequence[str], probs: Sequence[float]) -> ChoiceAnswer:
    probabilities = _normalize(probs)
    best = max(range(len(probabilities)), key=probabilities.__getitem__)
    return ChoiceAnswer(
        choice=options[best],
        confidence=spread_confidence(probabilities),
        probabilities={option: round(x, 6) for option, x in zip(options, probabilities)},
    )


def score_answer(levels: Sequence[Any], probs: Sequence[float]) -> ScoreAnswer:
    probabilities = _normalize(probs)
    return ScoreAnswer(
        score=round(sum(i * x for i, x in enumerate(probabilities)), 6),
        confidence=spread_confidence(probabilities),
        legend={str(i): describe(level) for i, level in enumerate(levels)},
        probabilities={str(i): round(x, 6) for i, x in enumerate(probabilities)},
    )


def has_criteria(question: Question) -> bool:
    return question.criteria not in (None, "", {}, [])


def calibration_key(question: Question) -> str:
    if question.type == "noul":
        return "noul_criteria" if has_criteria(question) else "noul_bare"
    return question.type


def hypotheses(question: Question) -> tuple[list[str], list[Any]]:
    """Candidate-answer hypothesis texts; shared by training and serving."""
    stem = question.instructions.strip()
    if question.type == "noul":
        criteria = question.criteria
        if isinstance(criteria, dict) and ({"true", "false"} & set(criteria) or {"yes", "no"} & set(criteria)):
            yes_description = describe(criteria.get("true", criteria.get("yes")))
            no_description = describe(criteria.get("false", criteria.get("no")))
            return ([f"{stem} Answer: yes." + (f" {yes_description}" if yes_description else ""),
                     f"{stem} Answer: no." + (f" {no_description}" if no_description else "")], ["yes", "no"])
        shared = describe(criteria)
        suffix = f" ({shared})" if shared else ""
        return [f"{stem}{suffix} Answer: yes.", f"{stem}{suffix} Answer: no."], ["yes", "no"]
    if question.type == "choice":
        options = list(question.criteria)  # type: ignore[arg-type]
        texts = []
        for option, description in question.criteria.items():  # type: ignore[union-attr]
            rendered = describe(description)
            texts.append(f"{stem} Answer: {option}." + (f" {rendered}" if rendered else ""))
        return texts, options
    levels = list(question.criteria)  # type: ignore[arg-type]
    return [f"{stem} Answer: {describe(level)}." for level in levels], levels


def budget_premise(tokenizer: Any, premise: str, hyps: list[str], max_length: int,
                   premise_ids: list[int] | None = None) -> str:
    """Truncate the premise to one budget shared by every option in a group."""
    if not hyps:
        return premise
    specials = tokenizer.num_special_tokens_to_add(pair=True)
    if premise_ids is None:
        premise_ids = tokenizer(premise, add_special_tokens=False)["input_ids"]
    max_hyp = max(len(tokenizer(h, add_special_tokens=False)["input_ids"]) for h in hyps)
    budget = max(0, max_length - specials - max_hyp)
    if len(premise_ids) <= budget:
        return premise
    if budget <= 0:
        return ""
    decoded = tokenizer.decode(premise_ids[:budget], skip_special_tokens=True)

    def token_count(value: str) -> int:
        return len(tokenizer(value, add_special_tokens=False)["input_ids"])

    if token_count(decoded) <= budget:
        return decoded
    # Byte-pair merges can make a decoded token prefix re-tokenize longer than
    # the prefix. The exact character boundary does not matter; candidate
    # fairness does. Bounded binary search finds a premise prefix that fits the
    # shared budget instead of shrinking one token at a time.
    best = ""
    low, high = 0, len(premise)
    while low <= high:
        middle = (low + high) // 2
        candidate = premise[:middle]
        if token_count(candidate) <= budget:
            best = candidate
            low = middle + 1
        else:
            high = middle - 1
    return best


def pair_scores(model: Any, logits: Any, positive_index: int) -> Any:
    """Entailment log-odds for an NLI head, or the raw score for a one-logit head."""
    import torch

    logits = logits.float()
    if logits.shape[-1] == 1:
        return logits[:, 0]
    positive = logits[:, positive_index]
    others = torch.cat([logits[:, :positive_index], logits[:, positive_index + 1:]], dim=-1)
    return positive - torch.logsumexp(others, dim=-1)


def entailment_index(model: Any) -> int:
    label2id = {key.lower(): value for key, value in (getattr(model.config, "label2id", None) or {}).items()}
    return int(label2id.get("entailment", 0))


def make_deterministic() -> None:
    import torch

    os.environ.setdefault("CUBLAS_WORKSPACE_CONFIG", ":4096:8")
    torch.backends.cudnn.deterministic = True
    torch.backends.cudnn.benchmark = False
    torch.backends.cuda.matmul.allow_tf32 = False
    torch.backends.cudnn.allow_tf32 = False
    torch.use_deterministic_algorithms(True, warn_only=True)


def read_config(path: str | os.PathLike[str]) -> dict[str, Any]:
    config = Path(path) / CONFIG_FILE
    return json.loads(config.read_text()) if config.exists() else {}


def local_dir(path: str, revision: str | None = None) -> str:
    if Path(path).is_dir():
        return path
    from huggingface_hub import snapshot_download

    snapshot = snapshot_download(path, revision=revision, allow_patterns=["*.json", "*.safetensors", "*.model", "*.txt", "*.jinja"])
    if not any(Path(snapshot).glob("*.safetensors")):
        snapshot = snapshot_download(path, revision=revision, allow_patterns=["*.json", "*.bin", "*.model", "*.txt", "*.jinja"])
    return snapshot


def load_tokenizer(path: str, revision: str | None = None) -> Any:
    """Load a tokenizer, tolerating Kenning v0.6's newer TokenizersBackend metadata.

    The tokenizer.json file itself is complete and pair-aware; older transformers
    releases only fail on the tokenizer_config class name. Falling back to the
    fast tokenizer preserves the exact token stream used to train that model.
    """
    from transformers import AutoTokenizer, PreTrainedTokenizerFast

    try:
        return AutoTokenizer.from_pretrained(path, revision=revision)
    except ValueError as exc:
        if "TokenizersBackend" not in str(exc):
            raise
        local = local_dir(path, revision=revision)
        tokenizer_json = Path(local) / "tokenizer.json"
        if not tokenizer_json.exists():
            raise
        return PreTrainedTokenizerFast(tokenizer_file=str(tokenizer_json))


def clean_bias(raw: Any) -> dict[str, float]:
    output: dict[str, float] = {}
    for key, value in (raw or {}).items():
        if not isinstance(key, str):
            continue
        try:
            bias = float(value)
        except (TypeError, ValueError):
            continue
        if math.isfinite(bias) and abs(bias) <= BIAS_LIMIT:
            output[key] = bias
    return output
