"""Leakage and decontamination audit helpers.

The audit is intentionally metadata-first: reports contain schema, counts,
identifiers, digests, and overlap class, but never benchmark or training row
text.  A digest is not reversible row content and lets reviewers reproduce an
audit locally without redistributing upstream data.
"""

from __future__ import annotations

import json
import re
from collections import Counter, defaultdict
from typing import Any, Iterable

from .jsonutil import canonical_json, digest_concatenated, sha256_json, sha256_text

METHOD_VERSION = "systemone-eval-overlap-v1"
MIN_SHINGLES = 8
CONTAINMENT_THRESHOLD = 0.85
SHINGLE_WORDS = 5
FORBIDDEN_TRAIN_SOURCES = {
    "eval alerts",
    "halo",
    "wazuh lab",
    "historical replay",
    "oracle test",
    "oracle upstream test",
    "secalertbench",
}


def evidence_text(value: Any) -> str:
    """Flatten strings in deterministic object-key order."""

    if isinstance(value, str):
        return value
    if isinstance(value, dict):
        return " ".join(evidence_text(value[key]) for key in sorted(value))
    if isinstance(value, list):
        return " ".join(evidence_text(item) for item in value)
    return ""


def normalized_words(value: Any) -> list[str]:
    text = evidence_text(value).casefold()
    text = re.sub(r"\b\d{4}-\d\d-\d\dt\d\d:\d\d:\d\d(?:\.\d+)?z\b", " ", text)
    text = re.sub(r"\b(?:\d{1,3}\.){3}\d{1,3}\b|\b[0-9a-f]{12,}\b|\b\d+\b", " ", text)
    return re.findall(r"[a-z][a-z0-9_-]*", text)


def shingles(value: Any) -> set[str]:
    words = normalized_words(value)
    return {
        " ".join(words[index:index + SHINGLE_WORDS])
        for index in range(len(words) - SHINGLE_WORDS + 1)
    }


def content_digest(value: Any) -> str:
    return sha256_text(canonical_json(value))


class OverlapIndex:
    """Exact and near-duplicate index over training evidence."""

    def __init__(self, *, min_shingles: int = MIN_SHINGLES, threshold: float = CONTAINMENT_THRESHOLD):
        self.min_shingles = min_shingles
        self.threshold = threshold
        self.exact: set[str] = set()
        self.shingles: dict[str, list[int]] = defaultdict(list)
        self.sizes: list[int] = []
        self.row_digests: list[str] = []

    def add(self, raw: Any) -> str:
        digest = content_digest(raw)
        self.row_digests.append(digest)
        self.exact.add(digest)
        features = shingles(raw)
        if len(features) >= self.min_shingles:
            row_index = len(self.sizes)
            for feature in features:
                self.shingles[feature].append(row_index)
            self.sizes.append(len(features))
        return digest

    def match(self, raw: Any) -> tuple[str | None, str, float | None]:
        digest = content_digest(raw)
        if digest in self.exact:
            return "exact", digest, 1.0
        features = shingles(raw)
        if len(features) >= self.min_shingles:
            common: Counter[int] = Counter(
                row_index for feature in features for row_index in self.shingles.get(feature, ())
            )
            best = 0.0
            for row_index, count in common.items():
                best = max(best, count / min(self.sizes[row_index], len(features)))
            if best >= self.threshold:
                return "near", digest, best
        return None, digest, None


def extract_raw_evidence(row: dict[str, Any]) -> list[Any]:
    """Extract model-visible raw alert evidence from common local row shapes.

    Supported shapes are eval fixtures (``raw``), native state objects, and
    Scene1 chat-SFT rows whose user message contains a ``1triage.state/v1``
    JSON object.  Unknown shapes return an empty list; ``audit_overlap`` then
    conservatively falls back to the whole row so an unrecognized container does
    not silently bypass decontamination.
    """

    if isinstance(row.get("raw"), (dict, list, str)):
        return [row["raw"]]
    state = row if row.get("schema") == "1triage.state/v1" else None
    if state is None and isinstance(row.get("messages"), list):
        for message in row["messages"]:
            if isinstance(message, dict) and message.get("role") == "user" and isinstance(message.get("content"), str):
                try:
                    candidate = json.loads(message["content"])
                except json.JSONDecodeError:
                    continue
                if isinstance(candidate, dict) and candidate.get("schema") == "1triage.state/v1":
                    state = candidate
                    break
    if not isinstance(state, dict):
        return []
    raw = []
    for alert in state.get("alerts", []) if isinstance(state.get("alerts"), list) else []:
        if isinstance(alert, dict) and "raw_payload_untrusted_data" in alert:
            raw.append(alert["raw_payload_untrusted_data"])
    return raw


def audit_overlap(
    training_rows: Iterable[dict[str, Any]],
    eval_rows: Iterable[dict[str, Any]],
    *,
    row_id_key: str = "alert_id",
) -> dict[str, Any]:
    """Audit evaluation rows against training evidence without copying text."""

    training_rows = list(training_rows)
    eval_rows = list(eval_rows)
    index = OverlapIndex()
    train_evidence_count = 0
    for row in training_rows:
        evidence = extract_raw_evidence(row)
        if not evidence and row:
            evidence = [row]
        for raw in evidence:
            index.add(raw)
            train_evidence_count += 1

    counts = {"kept": 0, "exact": 0, "near": 0}
    matches: list[dict[str, Any]] = []
    eval_digests: list[str] = []
    eval_count = 0
    for position, row in enumerate(eval_rows):
        evidence = extract_raw_evidence(row)
        if not evidence and row:
            evidence = [row]
        row_id = str(row.get(row_id_key) or row.get("id") or f"row-{position}")
        classifications = []
        for raw in evidence:
            kind, digest, containment = index.match(raw)
            eval_digests.append(digest)
            classifications.append((kind, digest, containment))
            eval_count += 1
        if any(kind == "exact" for kind, _, _ in classifications):
            chosen = next(item for item in classifications if item[0] == "exact")
        elif any(kind == "near" for kind, _, _ in classifications):
            chosen = max((item for item in classifications if item[0] == "near"), key=lambda item: item[2] or 0)
        else:
            chosen = (None, classifications[0][1] if classifications else sha256_json(row), None)
        kind, digest, containment = chosen
        counts["kept" if kind is None else kind] += 1
        if kind is not None:
            matches.append(
                {
                    "eval_id": row_id,
                    "eval_sha256": digest,
                    "overlap": kind,
                    "containment": containment,
                }
            )
    return {
        "method": METHOD_VERSION,
        "parameters": {
            "min_shingles": MIN_SHINGLES,
            "shingle_words": SHINGLE_WORDS,
            "containment_threshold": CONTAINMENT_THRESHOLD,
        },
        "training_evidence_rows": train_evidence_count,
        "evaluation_rows": len(eval_rows),
        "evaluation_evidence_rows": eval_count,
        "counts": counts,
        "matches": matches,
        "training_digest_set_sha256": digest_concatenated(index.row_digests),
        "evaluation_digest_set_sha256": digest_concatenated(eval_digests),
    }


def source_is_forbidden(source: dict[str, Any]) -> str | None:
    """Return the forbidden benchmark family matched by a training source."""

    haystack = " ".join(
        str(source.get(key, "")) for key in ("name", "path", "url", "split")
    ).casefold()
    normalized = re.sub(r"[^a-z0-9]+", " ", haystack)
    for forbidden in FORBIDDEN_TRAIN_SOURCES:
        if forbidden in normalized:
            return forbidden
    if "oracle" in normalized and "test" in normalized:
        return "oracle test"
    return None


def audit_training_sources(sources: Iterable[dict[str, Any]]) -> dict[str, Any]:
    """Validate source metadata against the eval-only benchmark boundary."""

    sources = list(sources)
    violations = []
    for position, source in enumerate(sources):
        forbidden = source_is_forbidden(source)
        if forbidden:
            violations.append(
                {
                    "source_index": position,
                    "source_name": source.get("name"),
                    "forbidden_family": forbidden,
                }
            )
    return {
        "sources": len(sources),
        "violations": violations,
        "passed": not violations,
    }
