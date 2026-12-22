"""Dataset-manifest construction and validation.

Manifests are provenance artifacts, not data containers.  They may carry
source URLs, local paths, licenses, row counts, schemas, hashes, split
configuration, and decontamination counters; they must not carry row-level
benchmark or training text.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Iterable

from .jsonutil import file_sha256, sha256_json, sha256_text
from .leakage import audit_training_sources

DATASET_MANIFEST_SCHEMA = "systemone-eval.dataset-manifest/v1"
CONVERSION_AUDIT_SCHEMA = "systemone-eval.conversion-audit/v1"
COMPARISON_SCHEMA = "systemone-eval.comparison/v1"
CAPTURE_SCHEMA = "systemone-eval.decision-capture/v1"

ROW_PAYLOAD_KEYS = {
    "rows",
    "data",
    "items",
    "text",
    "content",
    "raw",
    "alerts",
    "messages",
    "payload",
    "answer",
    "rationale",
}


def count_jsonl(path: Path) -> int:
    count = 0
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                count += 1
    return count


def source_entry(
    path: Path,
    *,
    name: str,
    license_name: str,
    url: str | None = None,
    split: str | None = None,
    redistribution: str = "unknown",
    row_count: int | None = None,
    schema: str | None = None,
    notes: str | None = None,
) -> dict[str, Any]:
    """Describe one source file by hash and count without copying rows."""

    entry: dict[str, Any] = {
        "name": name,
        "path": str(path),
        "sha256": file_sha256(path),
        "license": license_name,
        "redistribution": redistribution,
    }
    if url:
        entry["url"] = url
    if split:
        entry["split"] = split
    if schema:
        entry["schema"] = schema
    if notes:
        entry["notes"] = notes
    if row_count is not None:
        entry["rows"] = row_count
    elif path.suffix == ".jsonl":
        entry["rows"] = count_jsonl(path)
    return entry


def create_dataset_manifest(
    *,
    name: str,
    version: str,
    role: str,
    sources: list[dict[str, Any]],
    row_count: int,
    label_counts: dict[str, Any] | None = None,
    split: dict[str, Any] | None = None,
    decontamination: dict[str, Any] | None = None,
    license_summary: str | None = None,
    redistribution: str = "not_redistributed",
    notes: list[str] | None = None,
) -> dict[str, Any]:
    """Create a deterministic v1 dataset manifest."""

    if role not in {"training", "validation", "benchmark", "synthetic-fixture"}:
        raise ValueError("role must be training, validation, benchmark, or synthetic-fixture")
    manifest: dict[str, Any] = {
        "schema": DATASET_MANIFEST_SCHEMA,
        "name": name,
        "version": version,
        "role": role,
        "row_count": row_count,
        "sources": sorted(sources, key=lambda item: (str(item.get("name", "")), str(item.get("path", "")))),
        "redistribution": redistribution,
        "row_data": "not_included",
    }
    if label_counts:
        manifest["label_counts"] = label_counts
    if split:
        manifest["split"] = split
    if decontamination:
        manifest["decontamination"] = decontamination
    if license_summary:
        manifest["license_summary"] = license_summary
    if notes:
        manifest["notes"] = list(notes)
    manifest["manifest_content_sha256"] = sha256_json(manifest)
    return manifest


def contains_row_payload(value: Any, path: str = "") -> list[str]:
    """Find key names that strongly suggest embedded row-level payload data."""

    findings: list[str] = []
    if isinstance(value, dict):
        for key, item in value.items():
            current = f"{path}.{key}" if path else str(key)
            # ``rows`` is allowed only as a numeric count on source entries.
            if key in ROW_PAYLOAD_KEYS and not (key == "rows" and isinstance(item, int)):
                findings.append(current)
            findings.extend(contains_row_payload(item, current))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            findings.extend(contains_row_payload(item, f"{path}[{index}]"))
    return findings


def validate_dataset_manifest(manifest: dict[str, Any]) -> dict[str, Any]:
    """Validate provenance completeness and eval-only hygiene."""

    errors: list[str] = []
    warnings: list[str] = []
    if manifest.get("schema") != DATASET_MANIFEST_SCHEMA:
        errors.append("schema_must_be_systemone-eval.dataset-manifest/v1")
    if manifest.get("role") not in {"training", "validation", "benchmark", "synthetic-fixture"}:
        errors.append("role_missing_or_invalid")
    if not isinstance(manifest.get("row_count"), int) or manifest.get("row_count", -1) < 0:
        errors.append("row_count_missing_or_invalid")
    if manifest.get("row_data") != "not_included":
        errors.append("row_data_must_be_not_included")
    findings = contains_row_payload({key: value for key, value in manifest.items() if key != "manifest_content_sha256"})
    if findings:
        errors.append("row_payload_keys_present:" + ",".join(sorted(findings)))
    unsigned = {key: value for key, value in manifest.items() if key != "manifest_content_sha256"}
    expected_digest = sha256_json(unsigned)
    if manifest.get("manifest_content_sha256") != expected_digest:
        errors.append("manifest_content_sha256_mismatch")

    sources = manifest.get("sources")
    if not isinstance(sources, list) or not sources:
        errors.append("sources_missing")
        sources = []
    for index, source in enumerate(sources):
        if not isinstance(source, dict):
            errors.append(f"source_{index}_not_object")
            continue
        for field in ("name", "sha256", "license", "redistribution"):
            if not source.get(field):
                errors.append(f"source_{index}_missing_{field}")
        if not source.get("path") and not source.get("url"):
            errors.append(f"source_{index}_missing_path_or_url")
        if isinstance(source.get("rows"), int) and source["rows"] < 0:
            errors.append(f"source_{index}_negative_rows")
        if source.get("license") in {"unknown", "unspecified", None}:
            warnings.append(f"source_{index}_license_uncertain")
        if source.get("redistribution") == "unknown":
            warnings.append(f"source_{index}_redistribution_uncertain")

    if manifest.get("role") == "training":
        source_audit = audit_training_sources(sources)
        for violation in source_audit["violations"]:
            errors.append(
                "forbidden_benchmark_training_source:"
                + str(violation.get("forbidden_family"))
                + ":"
                + str(violation.get("source_name"))
            )
    if manifest.get("role") == "benchmark" and not manifest.get("split"):
        warnings.append("benchmark_split_not_recorded")
    if manifest.get("role") in {"training", "validation"} and not manifest.get("decontamination"):
        warnings.append("decontamination_not_recorded")
    return {
        "passed": not errors,
        "errors": sorted(set(errors)),
        "warnings": sorted(set(warnings)),
        "manifest_sha256": manifest.get("manifest_content_sha256"),
    }


def corpus_digest(entries: Iterable[tuple[str, str]], labels_sha256: str | None = None) -> str:
    """Hash sorted ``(path, digest)`` entries like the native corpus manifest."""

    material = "".join(f"{path}\t{digest}\n" for path, digest in sorted(entries))
    if labels_sha256:
        material += f"labels\t{labels_sha256}\n"
    return sha256_text(material)
