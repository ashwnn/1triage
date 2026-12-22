"""Deterministic JSON and JSONL helpers for evaluation artifacts.

The helpers intentionally mirror ``crates/core/src/util.rs``: object keys are
sorted recursively, arrays keep their order, and insignificant whitespace is
removed.  They are used for hashes and stable output, never for trusting or
interpreting alert content.
"""

from __future__ import annotations

import hashlib
import json
import math
from pathlib import Path
from typing import Any, Iterable, Iterator


def serde_float_text(value: float) -> str:
    """Render a finite float like serde_json's Ryu formatter.

    Python and Ryu choose the same shortest round-trip digits and fixed/scientific
    cutover, but Python writes ``e+16`` or zero-padded exponents where Ryu writes
    ``e16``/``e-7``.
    """

    if not math.isfinite(value):
        raise ValueError("canonical JSON cannot represent NaN or infinity")
    text = repr(value)
    if "e" not in text and "E" not in text:
        return text
    mantissa, exponent = text.lower().split("e", 1)
    sign = "-" if exponent.startswith("-") else ""
    digits = exponent.lstrip("+-").lstrip("0") or "0"
    return f"{mantissa}e{sign}{digits}"


def canonical_json(value: Any) -> str:
    """Serialize *value* in the same canonical shape used by 1triage.

    Object keys are sorted recursively, arrays keep order, whitespace is removed,
    non-ASCII text remains UTF-8, and finite floats use serde_json/Ryu exponent
    spelling. Numeric edge values are rejected because JSON cannot represent
    them portably.
    """

    def render(item: Any) -> str:
        if item is None:
            return "null"
        if item is True:
            return "true"
        if item is False:
            return "false"
        if isinstance(item, str):
            return json.dumps(item, ensure_ascii=False, separators=(",", ":"))
        if isinstance(item, int) and not isinstance(item, bool):
            return str(item)
        if isinstance(item, float):
            return serde_float_text(item)
        if isinstance(item, list):
            return "[" + ",".join(render(part) for part in item) + "]"
        if isinstance(item, dict):
            parts = sorted((str(key), part) for key, part in item.items())
            return "{" + ",".join(
                json.dumps(key, ensure_ascii=False) + ":" + render(part)
                for key, part in parts
            ) + "}"
        raise TypeError(f"canonical JSON cannot represent {type(item).__name__}")

    return render(value)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    return sha256_bytes(text.encode("utf-8"))


def sha256_json(value: Any) -> str:
    return sha256_text(canonical_json(value))


def file_sha256(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def read_jsonl(path: Path) -> Iterator[dict[str, Any]]:
    """Yield non-empty JSON object lines, rejecting non-object rows."""

    with path.open("r", encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, 1):
            if not line.strip():
                continue
            value = json.loads(line)
            if not isinstance(value, dict):
                raise ValueError(f"{path}:{line_number}: expected a JSON object")
            yield value


def write_jsonl(path: Path, rows: Iterable[dict[str, Any]]) -> int:
    """Write rows in canonical JSONL form and return the row count."""

    count = 0
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(canonical_json(row))
            handle.write("\n")
            count += 1
    return count


def write_json(path: Path, value: Any, *, pretty: bool = True) -> None:
    if pretty:
        text = json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False)
    else:
        text = canonical_json(value)
    path.write_text(text + "\n", encoding="utf-8")


def digest_concatenated(digests: Iterable[str]) -> str:
    """Hash sorted hex digests without exposing the underlying row content."""

    material = "".join(sorted(set(digests)))
    return sha256_text(material)
