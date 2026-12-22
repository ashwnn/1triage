"""Cross-encoder backends used by the serving prototype.

The production-shaped backend is a sequence-classification cross-encoder in
the SystemOne/Kenning style. The default backend is a deterministic mock so
contract and HTTP tests remain small, CPU-only, and independent of model
weights or deep-learning dependencies.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import threading
from pathlib import Path
from typing import Any

try:
    from .contract import KENNING_TEMPLATE, TEMPLATE_STYLES
except ImportError:  # Direct execution: python scene1/systemone_serving/serve.py
    import sys

    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from contract import KENNING_TEMPLATE, TEMPLATE_STYLES

CONFIG_FILES = ("kenning.json", "s1_config.json", "systemone-metadata.json")
CALIBRATION_KEYS = ("noul", "noul_bare", "noul_criteria", "choice", "score")
BIAS_KEYS = ("noul", "noul_bare", "noul_criteria")
MAX_PAIR_TOKENS_LIMIT = 8192


class BackendError(RuntimeError):
    """The model backend could not produce a complete score batch."""


def _finite_float(value: Any) -> float | None:
    if isinstance(value, bool):
        return None
    try:
        result = float(value)
    except (TypeError, ValueError):
        return None
    return result if math.isfinite(result) else None


def clean_temperatures(raw: Any) -> dict[str, float]:
    """Return bounded positive temperatures from untrusted bundle metadata."""

    output = {"noul": 1.0, "choice": 1.0, "score": 1.0}
    scalar = _finite_float(raw)
    if scalar is not None:
        if 0 < scalar <= 100:
            return {"noul": scalar, "choice": scalar, "score": scalar}
        return output
    if not isinstance(raw, dict):
        return output
    for key, value in raw.items():
        number = _finite_float(value)
        if key in CALIBRATION_KEYS and number is not None and 0 < number <= 100:
            output[key] = number
    return output


def clean_biases(raw: Any) -> dict[str, float]:
    """Return bounded noul decision biases from untrusted bundle metadata."""

    output: dict[str, float] = {}
    if not isinstance(raw, dict):
        return output
    for key, value in raw.items():
        number = _finite_float(value)
        if key in BIAS_KEYS and number is not None and abs(number) <= 4:
            output[key] = number
    return output


def read_bundle_config_with_source(
    path: str | os.PathLike[str],
) -> tuple[dict[str, Any], str | None]:
    for name in CONFIG_FILES:
        candidate = Path(path) / name
        if candidate.is_file():
            try:
                value = json.loads(candidate.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                raise BackendError(f"invalid model bundle config {name}") from exc
            if not isinstance(value, dict):
                raise BackendError(f"model bundle config {name} is not an object")
            return value, name
    return {}, None


def metadata_string(value: Any, limit: int = 256) -> str | None:
    if not isinstance(value, str):
        return None
    value = value.strip()
    if (
        not value
        or len(value) > limit
        or any(ord(character) < 32 or ord(character) == 127 for character in value)
    ):
        return None
    return value


def infer_version(
    path: str | os.PathLike[str], config: dict[str, Any], override: str | None
) -> str:
    override = metadata_string(override)
    if override:
        return override
    for key in ("version", "revision", "sha256", "digest"):
        value = metadata_string(config.get(key))
        if value:
            return value
    parts = Path(path).parts
    if "snapshots" in parts:
        index = parts.index("snapshots")
        if index + 1 < len(parts):
            return parts[index + 1]
    return "unknown"


def interpret_bundle_config(
    config: dict[str, Any],
    config_source: str | None,
) -> tuple[str, str, float | None]:
    """Normalize supported bundle metadata into serving behavior."""
    if config_source != "systemone-metadata.json":
        return (
            KENNING_TEMPLATE,
            "entailment_log_odds",
            _finite_float(config.get("max_length")),
        )
    if config.get("schema") != "scene1.systemone.checkpoint-metadata/v1":
        raise BackendError("systemone-metadata.json has an unsupported schema")
    template = metadata_string(config.get("candidate_template_version"), 128)
    if template not in TEMPLATE_STYLES:
        raise BackendError("Scene1 model bundle uses an unsupported candidate template")
    score_mode = metadata_string(config.get("score_mode"), 64)
    if score_mode not in ("entailment", "single"):
        raise BackendError("Scene1 model bundle uses an unsupported score mode")
    settings = (
        config.get("settings") if isinstance(config.get("settings"), dict) else {}
    )
    transform = "raw_positive" if score_mode == "entailment" else "single_logit"
    return template, transform, _finite_float(settings.get("max_length"))


class CrossEncoderBackend:
    """Interface consumed by the decision engine."""

    name: str
    version: str
    backend_kind: str
    max_pair_tokens: int
    chunk_size: int
    temperatures: dict[str, float]
    biases: dict[str, float]
    calibration_source: str
    template_style: str

    def shared_premise(self, premise: str, hypotheses: list[str]) -> str:
        """Truncate state to a budget shared by every candidate in a question."""
        raise NotImplementedError

    def score_pairs(self, pairs: list[tuple[str, str]]) -> tuple[list[float], int]:
        """Score aligned ``(premise, hypothesis)`` pairs and return scores plus tokens."""
        raise NotImplementedError

    def metadata(self) -> dict[str, Any]:
        return {
            "backend": self.backend_kind,
            "name": self.name,
            "version": self.version,
            "device": "cpu",
            "max_pair_tokens": self.max_pair_tokens,
            "chunk_size": self.chunk_size,
            "template_style": getattr(self, "template_style", KENNING_TEMPLATE),
        }


class MockCrossEncoder(CrossEncoderBackend):
    """Deterministic CPU-only smoke backend with no semantic quality claims.

    Scores are lexical-overlap heuristics plus a tiny stable tie-breaker. They
    exist only to exercise batching, calibration arithmetic, wire shapes, and
    failure handling without downloading model weights.
    """

    def __init__(self, max_pair_tokens: int = 2048, chunk_size: int = 16) -> None:
        self.name = "mock-systemone-cross-encoder"
        self.version = "mock-v1"
        self.backend_kind = "mock"
        self.max_pair_tokens = min(MAX_PAIR_TOKENS_LIMIT, max(64, max_pair_tokens))
        self.chunk_size = max(1, chunk_size)
        self.temperatures = {"noul": 1.0, "choice": 1.0, "score": 1.0}
        self.biases = {}
        self.calibration_source = "none; deterministic uncalibrated mock"
        self.template_style = KENNING_TEMPLATE
        self._lock = threading.Lock()

    @staticmethod
    def _tokens(text: str) -> set[str]:
        return set(re.findall(r"[a-z0-9_]+", text.lower()))

    @staticmethod
    def _epsilon(premise: str, hypothesis: str) -> float:
        digest = hashlib.sha256(
            (premise + "\x00" + hypothesis).encode("utf-8")
        ).digest()
        return int.from_bytes(digest[:8], "big") / 2**64 * 0.001

    def shared_premise(self, premise: str, hypotheses: list[str]) -> str:
        # The mock has no tokenizer. Four characters per token is the same
        # deterministic planning approximation used by 1triage state building.
        char_budget = self.max_pair_tokens * 4
        longest_hypothesis = max((len(item) for item in hypotheses), default=0)
        budget = max(0, char_budget - longest_hypothesis)
        if len(premise) <= budget:
            return premise
        return premise[:budget]

    def _score_one(self, premise: str, hypothesis: str) -> float:
        premise_tokens = self._tokens(premise)
        hypothesis_tokens = self._tokens(hypothesis)
        overlap = len(premise_tokens & hypothesis_tokens) / max(
            1, len(hypothesis_tokens)
        )
        score = 2.5 * overlap - 0.8

        lowered_premise = premise.lower()
        lowered_hypothesis = hypothesis.lower()
        attack_terms = (
            "malware",
            "ransomware",
            "phishing",
            "credential",
            "exfiltration",
            "exploit",
            "brute force",
            "mimikatz",
            "powershell -enc",
            "prompt injection",
        )
        attack_hits = sum(1 for term in attack_terms if term in lowered_premise)
        attack_ratio = min(1.0, attack_hits / 3)
        benign_terms = (
            "approved",
            "backup",
            "scanner",
            "noise",
            "benign",
            "authorised",
            "authorized",
        )
        benign_hits = sum(1 for term in benign_terms if term in lowered_premise)

        if "answer: yes." in lowered_hypothesis:
            score += 1.2 * attack_ratio
        elif "answer: no." in lowered_hypothesis:
            score += 0.7 * (1 - attack_ratio)
        if "answer: malicious." in lowered_hypothesis:
            score += 1.4 * attack_ratio
        if "answer: false_positive." in lowered_hypothesis:
            score += 0.35 * benign_hits
        if "answer: cannot_tell." in lowered_hypothesis and len(premise_tokens) < 20:
            score += 0.7
        if "answer: none." in lowered_hypothesis and attack_hits == 0:
            score += 0.6
        return score + self._epsilon(premise, hypothesis)

    def score_pairs(self, pairs: list[tuple[str, str]]) -> tuple[list[float], int]:
        if not pairs:
            raise BackendError("no candidate pairs supplied")
        with self._lock:
            scores = [
                self._score_one(premise, hypothesis) for premise, hypothesis in pairs
            ]
        input_tokens = sum(
            max(1, (len(premise) + len(hypothesis)) // 4)
            for premise, hypothesis in pairs
        )
        return scores, input_tokens


class TransformersCrossEncoder(CrossEncoderBackend):
    """CPU-only Hugging Face sequence-classification backend.

    The loader understands the public Kenning/SystemOne bundle shape:
    tokenizer and sequence-classification weights plus optional
    ``kenning.json``/``s1_config.json`` calibration metadata. It is optional
    so the unit-test path has no torch/transformers dependency.
    """

    def __init__(
        self,
        model: str,
        *,
        model_version: str | None = None,
        model_revision: str | None = None,
        max_pair_tokens: int | None = None,
        chunk_size: int = 16,
        device: str = "cpu",
    ) -> None:
        if device != "cpu":
            raise BackendError("this prototype is CPU-only; pass device='cpu'")
        try:
            import torch
            from transformers import AutoModelForSequenceClassification, AutoTokenizer
        except ImportError as exc:
            raise BackendError(
                "transformers inference needs torch and transformers installed; use --model mock for tests"
            ) from exc

        local = self._resolve_model(model, revision=model_revision)
        if not any(Path(local).glob("*.safetensors")):
            raise BackendError(
                "model bundle must contain safetensors weights; pickle .bin loading is not supported"
            )
        config, config_source = read_bundle_config_with_source(local)
        self.template_style, self.score_transform, configured_max = (
            interpret_bundle_config(config, config_source)
        )

        self.name = (
            metadata_string(config.get("name")) or (Path(model).name or model)[:256]
        )
        self.version = infer_version(local, config, model_version)
        self.backend_kind = "hf-transformers"
        self.temperatures = clean_temperatures(config.get("temperature"))
        self.biases = clean_biases(config.get("bias"))
        selected_max = max_pair_tokens or int(configured_max or 2048)
        self.max_pair_tokens = min(MAX_PAIR_TOKENS_LIMIT, max(64, selected_max))
        self.chunk_size = max(1, chunk_size)
        self.calibration_source = config_source or "none"
        self.base_model = metadata_string(config.get("base_model"))

        os.environ.setdefault("CUBLAS_WORKSPACE_CONFIG", ":4096:8")
        torch.backends.cudnn.deterministic = True
        torch.backends.cudnn.benchmark = False
        torch.backends.cuda.matmul.allow_tf32 = False
        torch.backends.cudnn.allow_tf32 = False
        torch.use_deterministic_algorithms(True, warn_only=True)

        self._torch = torch
        try:
            self.tokenizer = AutoTokenizer.from_pretrained(local)
        except Exception as exc:
            raise BackendError(
                "could not load model tokenizer; the published Kenning artifact needs transformers 5.x"
            ) from exc
        try:
            self.model = (
                AutoModelForSequenceClassification.from_pretrained(
                    local,
                    dtype=torch.float32,
                )
                .to("cpu")
                .eval()
            )
        except Exception as exc:
            raise BackendError(
                "could not load sequence-classification model weights on CPU"
            ) from exc
        configured_positive = _finite_float(config.get("positive_index"))
        if configured_positive is not None:
            if not configured_positive.is_integer() or configured_positive < 0:
                raise BackendError(
                    "model bundle positive_index must be a non-negative integer"
                )
            self.positive_index = int(configured_positive)
        else:
            inferred_positive = None
            label2id = getattr(self.model.config, "label2id", None) or {}
            for label, index in label2id.items():
                if str(label).casefold() == "entailment":
                    inferred_positive = int(index)
                    break
            if inferred_positive is None:
                id2label = getattr(self.model.config, "id2label", None) or {}
                for index, label in id2label.items():
                    if str(label).casefold() == "entailment":
                        inferred_positive = int(index)
                        break
            if inferred_positive is None:
                if self.score_transform != "single_logit":
                    raise BackendError(
                        "model bundle does not declare positive_index or an entailment label"
                    )
                inferred_positive = 0
            self.positive_index = inferred_positive
        num_labels = int(getattr(self.model.config, "num_labels", 0) or 0)
        if num_labels and not 0 <= self.positive_index < num_labels:
            raise BackendError(
                "model bundle positive_index is outside the classifier label range"
            )
        if self.score_transform == "single_logit" and num_labels not in (0, 1):
            raise BackendError(
                "single-logit score mode requires a one-label classification head"
            )
        self._lock = threading.Lock()

    @staticmethod
    def _resolve_model(model: str, revision: str | None = None) -> str:
        if Path(model).is_dir():
            return model
        try:
            from huggingface_hub import snapshot_download
        except ImportError as exc:
            raise BackendError(
                "huggingface_hub is required to download a model repository"
            ) from exc
        try:
            snapshot = snapshot_download(
                model,
                revision=revision,
                allow_patterns=["*.json", "*.safetensors", "*.model", "*.txt"],
            )
        except Exception as exc:  # network and hub exceptions carry no alert data
            raise BackendError(f"could not resolve model repository {model!r}") from exc
        return snapshot

    def shared_premise(self, premise: str, hypotheses: list[str]) -> str:
        if not hypotheses:
            return premise
        try:
            premise_ids = self.tokenizer(premise, add_special_tokens=False)["input_ids"]
            hypothesis_lengths = [
                len(self.tokenizer(item, add_special_tokens=False)["input_ids"])
                for item in hypotheses
            ]
            special_tokens = self.tokenizer.num_special_tokens_to_add(pair=True)
        except Exception as exc:
            raise BackendError(
                "tokenizer failed while budgeting shared state evidence"
            ) from exc
        budget = max(0, self.max_pair_tokens - special_tokens - max(hypothesis_lengths))
        if len(premise_ids) <= budget:
            return premise
        if budget <= 0:
            return ""
        try:
            text = self.tokenizer.decode(premise_ids[:budget], skip_special_tokens=True)
            if (
                len(self.tokenizer(text, add_special_tokens=False)["input_ids"])
                <= budget
            ):
                return text

            # Byte-pair merges can make a decoded token prefix re-tokenize
            # differently. Rather than shrinking one token at a time (quadratic
            # for adversarial text), bounded binary search finds a character
            # prefix of the original evidence that is known to fit. Exact
            # maximality is not required; identical candidate fairness is.
            def token_count(value: str) -> int:
                return len(self.tokenizer(value, add_special_tokens=False)["input_ids"])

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
        except Exception as exc:
            raise BackendError(
                "tokenizer failed while truncating shared state evidence"
            ) from exc

    def _pair_scores(self, logits: Any) -> Any:
        torch = self._torch
        logits = logits.float()
        if logits.shape[-1] == 1:
            return logits[:, 0]
        if self.score_transform == "single_logit":
            raise BackendError("single-logit model bundle returned multi-label logits")
        positive = logits[:, self.positive_index]
        if self.score_transform == "raw_positive":
            return positive
        others = torch.cat(
            [logits[:, : self.positive_index], logits[:, self.positive_index + 1 :]],
            dim=-1,
        )
        return positive - torch.logsumexp(others, dim=-1)

    def score_pairs(self, pairs: list[tuple[str, str]]) -> tuple[list[float], int]:
        if not pairs:
            raise BackendError("no candidate pairs supplied")
        torch = self._torch
        output: list[float] = []
        input_tokens = 0
        with self._lock, torch.inference_mode():
            for start in range(0, len(pairs), self.chunk_size):
                chunk = pairs[start : start + self.chunk_size]
                premises = [premise for premise, _ in chunk]
                hypotheses = [hypothesis for _, hypothesis in chunk]
                try:
                    encoded = self.tokenizer(
                        premises,
                        hypotheses,
                        truncation="only_first",
                        max_length=self.max_pair_tokens,
                        padding=True,
                        return_tensors="pt",
                    )
                except Exception as exc:
                    if "Truncation error" not in str(exc):
                        raise BackendError(
                            "tokenizer failed while encoding candidate pairs"
                        ) from exc
                    try:
                        encoded = self.tokenizer(
                            premises,
                            hypotheses,
                            truncation="longest_first",
                            max_length=self.max_pair_tokens,
                            padding=True,
                            return_tensors="pt",
                        )
                    except Exception as fallback_exc:
                        raise BackendError(
                            "tokenizer failed while encoding candidate pairs"
                        ) from fallback_exc
                encoded = encoded.to("cpu")
                input_tokens += int(encoded["attention_mask"].sum())
                try:
                    logits = self.model(**encoded).logits
                    output.extend(self._pair_scores(logits).tolist())
                except Exception as exc:
                    raise BackendError("cross-encoder forward pass failed") from exc
        return output, input_tokens

    def metadata(self) -> dict[str, Any]:
        output = super().metadata()
        if self.base_model:
            output["base_model"] = self.base_model
        output["positive_index"] = self.positive_index
        output["score_transform"] = self.score_transform
        return output
