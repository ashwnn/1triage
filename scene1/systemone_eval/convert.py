"""Convert SystemOne decision captures into native 1triage scored runs.

The conversion is deliberately coverage-preserving: malformed or missing model
outputs become provider-error records rather than disappearing from the
benchmark. That mirrors the native fail-open escalation invariant and prevents
score coverage from being inflated by silently dropping hard rows.
"""

from __future__ import annotations

import argparse
import copy
import json
import math
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from .contract import (
    PACK_PATH,
    POLICY_PATH,
    ContractError,
    load_question_specs,
    parse_envelope,
    qualified_model,
)
from .jsonutil import file_sha256, read_jsonl, sha256_json, sha256_text, write_json, write_jsonl
from .manifest import CAPTURE_SCHEMA, CONVERSION_AUDIT_SCHEMA, corpus_digest
from .metrics import score_coverage
from .policy import PolicySet, load_default_policy, provider_error_policy
from .state import derive_features, fact_lites, injection_probability_floor, parse_time, state_alert, usage_state_bytes

SCORED_SCHEMA = "1triage.scored/v1"
RUN_MANIFEST_SCHEMA = "1triage.run-manifest/v1"
VALID_ARMS = {"unenriched", "enriched"}
CONVERTER_VERSION = "systemone-eval-prototype-v1"
DEFAULT_FACT_RULES = Path(__file__).resolve().parents[2] / "eval/baselines/deterministic-fact-rules.yaml"


@dataclass(frozen=True)
class Capture:
    alert_id: str | None
    arm: str
    status_hint: str | None
    state: dict[str, Any] | None
    response: dict[str, Any] | None
    native_features: dict[str, Any] | None
    latency_ms: float | None
    error_kind: str | None
    error: str | None
    run_id: str | None
    row_index: int
    capture_schema: str | None = None
    source_name: str | None = None


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def first_mapping(*values: Any) -> dict[str, Any] | None:
    for value in values:
        if isinstance(value, dict):
            return value
    return None


def extract_capture(row: dict[str, Any], row_index: int) -> Capture:
    request = first_mapping(row.get("request"), row.get("decision_request"))
    response = first_mapping(row.get("response"), row.get("decision_response"), row.get("result"))
    if response is None and isinstance(row.get("answers"), dict):
        response = row
    state = first_mapping(
        row.get("state"),
        request.get("state") if request else None,
        response.get("state") if response else None,
        row.get("input_state"),
    )
    alert_id = None
    for container in (row, request, response):
        if container and isinstance(container.get("alert_id"), str) and container.get("alert_id"):
            alert_id = container["alert_id"]
            break
    if alert_id is None and state:
        try:
            alert = state_alert(state)
            if isinstance(alert.get("id"), str):
                alert_id = alert["id"]
        except (ValueError, TypeError):
            pass
    raw_arm = row.get("arm", (request or {}).get("arm"))
    arm = str(raw_arm) if raw_arm is not None else ""
    status = row.get("status") or row.get("outcome")
    latency = row.get("latency_ms", (response or {}).get("latency_ms"))
    if (
        not isinstance(latency, (int, float))
        or isinstance(latency, bool)
        or not math.isfinite(float(latency))
        or float(latency) < 0.0
    ):
        latency = None
    native_features = first_mapping(row.get("native_features"), row.get("features"))
    capture_source = row.get("source") or (request or {}).get("source")
    return Capture(
        alert_id=alert_id,
        arm=arm,
        status_hint=str(status) if isinstance(status, str) else None,
        state=state,
        response=response,
        native_features=native_features,
        latency_ms=float(latency) if latency is not None else None,
        error_kind=row.get("error_kind") if isinstance(row.get("error_kind"), str) else None,
        error=row.get("error") if isinstance(row.get("error"), str) else None,
        run_id=row.get("run_id") if isinstance(row.get("run_id"), str) else None,
        row_index=row_index,
        capture_schema=row.get("capture_schema") if isinstance(row.get("capture_schema"), str) else None,
        source_name=str(capture_source) if isinstance(capture_source, str) and capture_source else None,
    )


def load_states(paths: Iterable[Path]) -> dict[tuple[str, str], dict[str, Any]]:
    states: dict[tuple[str, str], dict[str, Any]] = {}
    for path in paths:
        for index, row in enumerate(read_jsonl(path), 1):
            state = row.get("state")
            if not isinstance(state, dict):
                raise ValueError(f"{path}:{index}: state row has no object state")
            alert_id = row.get("alert_id")
            if not isinstance(alert_id, str) or not alert_id:
                try:
                    alert_id = state_alert(state).get("id")
                except (ValueError, TypeError):
                    alert_id = None
            if not isinstance(alert_id, str) or not alert_id:
                raise ValueError(f"{path}:{index}: state row has no alert_id")
            raw_arm = row.get("arm")
            arm = str(raw_arm) if raw_arm is not None else ""
            if arm not in VALID_ARMS:
                raise ValueError(f"{path}:{index}: invalid or missing arm {arm!r}")
            key = (alert_id, arm)
            if key in states:
                raise ValueError(f"{path}:{index}: duplicate state for {alert_id}/{arm}")
            states[key] = state
    return states


def minimal_features(alert_id: str) -> dict[str, Any]:
    digest = sha256_text(f"systemone-eval-missing-feature:{alert_id}")
    return {
        "alert_id": alert_id,
        "source": "unknown",
        "rule_id": None,
        "rule_name": None,
        "severity_rank": None,
        "time": None,
        "correlation_key": digest,
        "content_hash": digest,
        "guard_detected": False,
        "guard_score": 0.0,
        "facts": [],
    }


def valid_native_features(value: dict[str, Any], alert_id: str) -> dict[str, Any] | None:
    if not isinstance(value, dict):
        return None
    if value.get("alert_id") != alert_id:
        return None
    required = ("source", "correlation_key", "content_hash")
    if any(not isinstance(value.get(key), str) or not value.get(key) for key in required):
        return None
    features = copy.deepcopy(value)
    for nullable_string in ("rule_id", "rule_name"):
        if features.get(nullable_string) is not None and not isinstance(features.get(nullable_string), str):
            return None
    features.setdefault("rule_id", None)
    features.setdefault("rule_name", None)
    features.setdefault("severity_rank", None)
    features.setdefault("time", None)
    if "guard_detected" in features and not isinstance(features["guard_detected"], bool):
        return None
    features["guard_detected"] = bool(features.get("guard_detected", False))
    if isinstance(features.get("guard_score"), bool):
        return None
    try:
        features["guard_score"] = float(features.get("guard_score", 0.0))
    except (TypeError, ValueError):
        return None
    if not math.isfinite(features["guard_score"]) or not 0.0 <= features["guard_score"] <= 1.0:
        return None
    severity = features.get("severity_rank")
    if severity is not None and (
        not isinstance(severity, int) or isinstance(severity, bool) or not 0 <= severity <= 5
    ):
        return None
    if features.get("time") is not None:
        normalized_time = parse_time(features.get("time"))
        if normalized_time is None:
            return None
        features["time"] = normalized_time
    facts = features.get("facts")
    if not isinstance(facts, list):
        features["facts"] = []
    else:
        for fact in facts:
            if (
                not isinstance(fact, dict)
                or "value" not in fact
                or any(not isinstance(fact.get(key), str) for key in ("source", "entity", "key"))
            ):
                return None
    return features


def features_for_capture(
    capture: Capture,
    states: dict[tuple[str, str], dict[str, Any]],
    warnings: list[str],
    *,
    source_name: str = "generic",
) -> tuple[dict[str, Any], dict[str, Any] | None, str]:
    alert_id = capture.alert_id or f"missing-alert-id-row-{capture.row_index}"
    state = capture.state
    if state is None:
        state = states.get((alert_id, capture.arm))
    supplied = valid_native_features(capture.native_features or {}, alert_id)
    if supplied is not None:
        return supplied, state, "native_features"
    if capture.native_features is not None:
        warnings.append(f"row_{capture.row_index}:invalid_native_features")
    if state is not None:
        try:
            features, feature_warnings = derive_features(
                state,
                alert_id=alert_id,
                arm=capture.arm,
                source_name=capture.source_name or source_name,
            )
            warnings.extend(f"row_{capture.row_index}:{warning}" for warning in feature_warnings)
            warnings.append(f"row_{capture.row_index}:features_derived_not_native")
            return features, state, "derived_from_state"
        except (ValueError, TypeError) as error:
            warnings.append(f"row_{capture.row_index}:state_feature_derivation_failed:{error}")
    else:
        warnings.append(f"row_{capture.row_index}:missing_exact_state")
    warnings.append(f"row_{capture.row_index}:synthetic_missing_features")
    return minimal_features(alert_id), state, "synthetic_missing_features"


def record_error(
    capture: Capture,
    features: dict[str, Any],
    state: dict[str, Any] | None,
    *,
    status: str,
    error_kind: str,
    error: str,
    run_id: str,
    model: str | None = None,
    shadow_mode: bool = True,
    include_policy: bool = True,
) -> dict[str, Any]:
    return {
        "schema": SCORED_SCHEMA,
        "arm": capture.arm,
        "status": status,
        "error_kind": error_kind,
        "error": error,
        "features": features,
        "raw_answers": {},
        "effective_answers": {},
        "policy": provider_error_policy(shadow_mode) if include_policy else None,
        "latency_ms": capture.latency_ms or 0.0,
        "latency_unknown": capture.latency_ms is None,
        "usage": {
            "input_tokens": 0,
            "output_tokens": 0,
            "cost_complete": True,
            "unpriced_tokens": 0,
            "unknown_cost_calls": 0,
        },
        "model": model,
        "state_bytes": usage_state_bytes(state),
        "charged_usd": 0.0,
        "run_id": capture.run_id or run_id,
    }


def convert_capture(
    capture: Capture,
    specs: dict[str, dict[str, Any]],
    states: dict[tuple[str, str], dict[str, Any]],
    policy: PolicySet,
    *,
    provider: str,
    fallback_model: str | None,
    fallback_version: str | None,
    run_id: str,
    warnings: list[str],
    shared_facts: dict[str, list[dict[str, Any]]] | None = None,
    source_name: str = "generic",
    feature_provenance: list[tuple[int, str]] | None = None,
) -> dict[str, Any]:
    if capture.arm not in VALID_ARMS:
        raise ValueError(f"row {capture.row_index}: invalid arm {capture.arm!r}")
    if capture.capture_schema and capture.capture_schema != CAPTURE_SCHEMA:
        warnings.append(f"row_{capture.row_index}:unknown_capture_schema:{capture.capture_schema}")
    if capture.alert_id is None:
        warnings.append(f"row_{capture.row_index}:missing_alert_id")
    features, state, provenance = features_for_capture(capture, states, warnings, source_name=source_name)
    if feature_provenance is not None:
        feature_provenance.append((capture.row_index, provenance))
    alert_id = features["alert_id"]
    if (
        capture.arm == "unenriched"
        and valid_native_features(capture.native_features or {}, alert_id) is None
        and not features.get("facts")
        and shared_facts
        and shared_facts.get(alert_id)
    ):
        # Native scoring computes AlertFeatures once from the enriched
        # preparation, so both arms carry the same fact availability metadata
        # even though only the enriched decision input contains those facts.
        features["facts"] = copy.deepcopy(shared_facts[alert_id])
        warnings.append(f"row_{capture.row_index}:unenriched_facts_backfilled_from_enriched_capture")

    if capture.status_hint == "skipped":
        return record_error(
            capture,
            features,
            state,
            status="skipped",
            error_kind=capture.error_kind or "skipped",
            error=capture.error or "decision was not attempted",
            run_id=run_id,
            shadow_mode=policy.shadow_mode,
            include_policy=False,
        )
    if capture.response is None:
        return record_error(
            capture,
            features,
            state,
            status="provider_error",
            error_kind=capture.error_kind or "missing_output",
            error=capture.error or "no decision response captured for this alert/arm",
            run_id=run_id,
            shadow_mode=policy.shadow_mode,
        )

    try:
        parsed = parse_envelope(capture.response, specs)
    except ContractError as error:
        return record_error(
            capture,
            features,
            state,
            status="provider_error",
            error_kind="schema",
            error=str(error),
            run_id=run_id,
            shadow_mode=policy.shadow_mode,
        )

    warnings.extend(f"row_{capture.row_index}:{warning}" for warning in parsed.warnings)
    raw_answers = parsed.answers
    effective_answers = copy.deepcopy(raw_answers)
    injection_answer = raw_answers.get("is_prompt_injection")
    model_probability = None
    if isinstance(injection_answer, dict) and injection_answer.get("type") == "noul":
        probability = injection_answer.get("probability")
        if isinstance(probability, (int, float)):
            model_probability = float(probability)
    floored = injection_probability_floor(model_probability, float(features.get("guard_score", 0.0)))
    if floored is not None and float(features.get("guard_score", 0.0)) > 0.0:
        effective_answers["is_prompt_injection"] = {
            "type": "noul",
            "probability": floored,
            "confidence": 0.95,
        }

    model_name = parsed.model or fallback_model
    model = qualified_model(provider, model_name, parsed.version or fallback_version)
    # Policy inputs belong to the arm's model-visible evaluation. Feature
    # metadata intentionally carries enriched fact availability on both arms
    # for native run analysis, but the unenriched policy decision must not use
    # those facts. Exact native-feature-only captures fall back to feature
    # facts for the enriched arm because no separate evaluation-fact object is
    # available in v1.
    if capture.arm == "enriched":
        policy_facts = fact_lites(state, "enriched") if state is not None else list(features.get("facts", []))
    else:
        policy_facts = []
    policy_outcome = policy.evaluate(effective_answers, policy_facts)
    return {
        "schema": SCORED_SCHEMA,
        "arm": capture.arm,
        "status": "scored",
        "error_kind": None,
        "error": None,
        "features": features,
        "raw_answers": raw_answers,
        "effective_answers": effective_answers,
        "policy": policy_outcome,
        "latency_ms": capture.latency_ms or 0.0,
        "latency_unknown": capture.latency_ms is None,
        "usage": parsed.usage,
        "model": model,
        "state_bytes": usage_state_bytes(state),
        "charged_usd": 0.0,
        "run_id": capture.run_id or run_id,
    }


def convert_captures(
    rows: Iterable[dict[str, Any]],
    labels: Iterable[dict[str, Any]],
    *,
    arms: list[str],
    specs: dict[str, dict[str, Any]] | None = None,
    states: dict[tuple[str, str], dict[str, Any]] | None = None,
    policy: PolicySet | None = None,
    provider: str = "local",
    fallback_model: str | None = None,
    fallback_version: str | None = None,
    run_id: str = "systemone-eval-conversion",
    source_name: str = "generic",
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Convert rows and synthesize fail-open records for missing outputs."""

    specs = specs or load_question_specs()
    states = states or {}
    policy = policy or load_default_policy(POLICY_PATH)
    input_rows = list(rows)
    labels = list(labels)
    if not labels:
        raise ValueError("at least one label row is required")
    label_ids: list[str] = []
    for index, label in enumerate(labels, 1):
        alert_id = label.get("alert_id")
        if not isinstance(alert_id, str) or not alert_id:
            raise ValueError(f"labels row {index} has no nonempty string alert_id")
        label_ids.append(alert_id)
    if len(label_ids) != len(set(label_ids)):
        raise ValueError("labels contain duplicate alert_id values")
    expected_ids = sorted(set(label_ids))
    warnings: list[str] = []
    records: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    malformed_rows = 0
    captures: list[Capture] = []
    feature_provenance: list[tuple[int, str]] = []

    for index, row in enumerate(input_rows, 1):
        try:
            captures.append(extract_capture(row, index))
        except (AttributeError, TypeError, ValueError) as error:
            malformed_rows += 1
            warnings.append(f"row_{index}:capture_error:{type(error).__name__}")

    shared_facts: dict[str, list[dict[str, Any]]] = {}
    shared_fact_digests: dict[str, str] = {}
    for capture in captures:
        if capture.arm != "enriched" or capture.alert_id is None:
            continue
        facts: list[dict[str, Any]] = []
        if capture.native_features is not None and valid_native_features(capture.native_features, capture.alert_id):
            native_facts = capture.native_features.get("facts")
            if isinstance(native_facts, list):
                facts = copy.deepcopy(native_facts)
        else:
            state = capture.state or states.get((capture.alert_id, capture.arm))
            if state is not None:
                facts = fact_lites(state, "enriched")
        if not facts:
            continue
        digest = sha256_json(facts)
        prior = shared_fact_digests.setdefault(capture.alert_id, digest)
        if prior != digest:
            warnings.append(f"{capture.alert_id}:conflicting_enriched_fact_captures")
        shared_facts.setdefault(capture.alert_id, facts)

    missing_alert_rows = [capture.row_index for capture in captures if capture.alert_id is None]
    if missing_alert_rows:
        raise ValueError(
            "decision capture is missing alert_id on row(s) "
            + ", ".join(str(index) for index in missing_alert_rows[:5])
            + "; fix the serving capture rather than guessing attribution"
        )
    invalid_arms = sorted({
        (capture.alert_id or f"row-{capture.row_index}", capture.arm)
        for capture in captures
        if capture.arm not in VALID_ARMS
    })
    if invalid_arms:
        rendered = ", ".join(f"{alert_id}/{arm}" for alert_id, arm in invalid_arms[:5])
        raise ValueError(
            "decision capture contains invalid or missing arm labels; fix the serving capture "
            f"rather than attributing rows to a guessed arm: {rendered}"
        )
    out_of_scope = sorted({
        (capture.alert_id or f"row-{capture.row_index}", capture.arm)
        for capture in captures
        if capture.arm not in arms
    })
    if out_of_scope:
        rendered = ", ".join(f"{alert_id}/{arm}" for alert_id, arm in out_of_scope[:5])
        raise ValueError(
            "decision capture contains rows outside the requested --arms set; "
            f"convert all captured arms or prefilter the capture: {rendered}"
        )
    unexpected_alerts = sorted({capture.alert_id for capture in captures if capture.alert_id not in expected_ids})
    if unexpected_alerts:
        raise ValueError(
            "decision capture contains alerts outside the label denominator; prefilter the capture: "
            + ", ".join(str(alert_id) for alert_id in unexpected_alerts[:5])
        )

    for capture in captures:
        index = capture.row_index
        if capture.alert_id is None:
            malformed_rows += 1
        key = (capture.alert_id or f"missing-alert-id-row-{index}", capture.arm)
        seen.add(key)
        try:
            records.append(
                convert_capture(
                    capture,
                    specs,
                    states,
                    policy,
                    provider=provider,
                    fallback_model=fallback_model,
                    fallback_version=fallback_version,
                    run_id=run_id,
                    warnings=warnings,
                    shared_facts=shared_facts,
                    source_name=source_name,
                    feature_provenance=feature_provenance,
                )
            )
        except (ValueError, TypeError) as error:
            malformed_rows += 1
            fallback = Capture(
                alert_id=key[0],
                arm=capture.arm if capture.arm in VALID_ARMS else "unenriched",
                status_hint=None,
                state=None,
                response=None,
                native_features=None,
                latency_ms=None,
                error_kind="capture_schema",
                error=str(error),
                run_id=None,
                row_index=index,
            )
            records.append(
                record_error(
                    fallback,
                    minimal_features(key[0]),
                    None,
                    status="provider_error",
                    error_kind="capture_schema",
                    error=str(error),
                    run_id=run_id,
                    shadow_mode=policy.shadow_mode,
                )
            )

    missing_outputs = []
    for alert_id in expected_ids:
        for arm in arms:
            if (alert_id, arm) in seen:
                continue
            missing_outputs.append({"alert_id": alert_id, "arm": arm})
            capture = Capture(
                alert_id=alert_id,
                arm=arm,
                status_hint=None,
                state=states.get((alert_id, arm)),
                response=None,
                native_features=None,
                latency_ms=None,
                error_kind="missing_output",
                error="no SystemOne decision output was captured for this expected alert/arm",
                run_id=None,
                row_index=0,
            )
            synthetic_warnings: list[str] = []
            features, state, provenance = features_for_capture(capture, states, synthetic_warnings, source_name=source_name)
            feature_provenance.append((0, provenance))
            if arm == "unenriched" and not features.get("facts") and shared_facts.get(alert_id):
                features["facts"] = copy.deepcopy(shared_facts[alert_id])
                synthetic_warnings.append("unenriched_facts_backfilled_from_enriched_capture")
            warnings.extend(f"missing:{warning}" for warning in synthetic_warnings)
            records.append(
                record_error(
                    capture,
                    features,
                    state,
                    status="provider_error",
                    error_kind="missing_output",
                    error=capture.error,
                    run_id=run_id,
                    shadow_mode=policy.shadow_mode,
                )
            )

    arm_order = {"unenriched": 0, "enriched": 1}

    def sort_key(record: dict[str, Any]) -> tuple[str, int, str]:
        return (
            record["features"]["alert_id"],
            arm_order.get(record["arm"], 99),
            record["arm"],
        )

    records.sort(key=sort_key)
    coverage = score_coverage(records, specs.keys())
    expected_set = set(expected_ids)
    extra_ids = sorted(
        {
            record["features"]["alert_id"]
            for record in records
            if record["features"]["alert_id"] not in expected_set
        }
    )
    status_counts: dict[str, int] = {}
    scored_rows = 0
    cost_reported_rows = 0
    cost_incomplete_rows = 0
    latency_unknown_rows = 0
    model_present_rows = 0
    for record in records:
        status = str(record.get("status"))
        status_counts[status] = status_counts.get(status, 0) + 1
        if record.get("model"):
            model_present_rows += 1
        if record.get("latency_unknown"):
            latency_unknown_rows += 1
        if status == "scored":
            scored_rows += 1
            usage = record.get("usage") if isinstance(record.get("usage"), dict) else {}
            if usage.get("cost_usd") is not None:
                cost_reported_rows += 1
            if usage.get("cost_complete") is False:
                cost_incomplete_rows += 1
    provenance_counts: dict[str, int] = {}
    for _, provenance in feature_provenance:
        provenance_counts[provenance] = provenance_counts.get(provenance, 0) + 1
    model_counts: dict[str, int] = {}
    for record in records:
        model = record.get("model") or "<missing>"
        model_counts[model] = model_counts.get(model, 0) + 1
    audit = {
        "schema": CONVERSION_AUDIT_SCHEMA,
        "converter": CONVERTER_VERSION,
        "capture_contract": CAPTURE_SCHEMA,
        "decision_rows": len(input_rows),
        "labels": len(labels),
        "expected_alert_ids": len(expected_ids),
        "arms": arms,
        "records": len(records),
        "status_counts": dict(sorted(status_counts.items())),
        "missing_outputs": missing_outputs,
        "unexpected_alert_ids": extra_ids,
        "malformed_rows": malformed_rows,
        "score_coverage": coverage,
        "feature_provenance": dict(sorted(provenance_counts.items())),
        "model_identity_counts": dict(sorted(model_counts.items())),
        "model_present_rows": model_present_rows,
        "usage_cost": {
            "scored_rows": scored_rows,
            "cost_reported_rows": cost_reported_rows,
            "cost_incomplete_rows": cost_incomplete_rows,
            "cost_reported_fraction_of_scored": cost_reported_rows / scored_rows if scored_rows else None,
        },
        "latency_unknown_rows": latency_unknown_rows,
        "warnings": sorted(set(warnings)),
    }
    return records, audit


def parse_arms(text: str) -> list[str]:
    arms = []
    for part in text.split(","):
        arm = part.strip()
        if arm not in VALID_ARMS:
            raise ValueError(f"unknown arm {arm!r}")
        if arm not in arms:
            arms.append(arm)
    if not arms:
        raise ValueError("at least one arm is required")
    return arms


def label_rows(path: Path) -> list[dict[str, Any]]:
    return list(read_jsonl(path))


def write_run(
    records: list[dict[str, Any]],
    audit: dict[str, Any],
    *,
    out: Path,
    labels_path: Path,
    decisions_path: Path,
    states_paths: list[Path],
    arms: list[str],
    split: str,
    evidence_class: str,
    run_id: str,
    source_name: str,
    analysis_arguments: dict[str, Any] | None = None,
    fact_rules_path: Path | None = None,
    copy_labels: bool = True,
) -> None:
    if out.exists() and any(out.iterdir()):
        raise ValueError(f"output directory must be new or empty: {out}")
    out.mkdir(parents=True, exist_ok=True)
    write_jsonl(out / "scored.jsonl", records)
    audit["input_digests"] = {
        "decisions_sha256": file_sha256(decisions_path),
        "labels_sha256": file_sha256(labels_path),
        "states_sha256": {str(path): file_sha256(path) for path in states_paths},
    }
    write_json(out / "conversion-audit.json", audit)
    copied_labels = out / "labels.jsonl"
    if copy_labels:
        copied_labels.write_bytes(labels_path.read_bytes())

    selected = sorted({record["features"]["alert_id"] for record in records})
    models = sorted({record["model"] for record in records if record.get("model")})
    status_counts: dict[str, int] = {}
    for record in records:
        status = str(record.get("status"))
        status_counts[status] = status_counts.get(status, 0) + 1
    entries = [("decisions.jsonl", file_sha256(decisions_path))]
    entries.extend((f"states/{path.name}", file_sha256(path)) for path in states_paths)
    started = utc_now()
    arguments = {
        "split": split,
        "evidence_class": evidence_class,
        "decisions": str(decisions_path),
        "labels": str(labels_path),
        "source": source_name,
    }
    arguments.update(analysis_arguments or {})
    fact_rules_sha256 = file_sha256(fact_rules_path) if fact_rules_path else None
    fact_rules_text = str(fact_rules_path) if fact_rules_path else None
    invocation = {
        "run_id": run_id,
        "arguments": arguments,
        "started_at": started,
        "finished_at": started,
        "records": {"total": len(records), "by_status": status_counts},
        "run_cost_usd": 0.0,
        "budget_exhausted": False,
        "provenance": {
            "arms": arms,
            "evidence_class": evidence_class,
            "provider": "configured",
            "converter": CONVERTER_VERSION,
            "source": source_name,
            "fact_rules_sha256": fact_rules_sha256,
            "fact_rules_path": fact_rules_text,
        },
        "selected_alert_ids": selected,
    }
    manifest = {
        "schema": RUN_MANIFEST_SCHEMA,
        "run_id": run_id,
        "status": "completed",
        "cli_version": CONVERTER_VERSION,
        "binary_commit": "unknown",
        "binary_dirty": None,
        "workdir_git_commit": None,
        "workdir_git_dirty": None,
        "git": {"commit": None, "dirty": None},
        "command": "systemone-eval-convert",
        "source": source_name,
        "arguments": arguments,
        "provider": "configured",
        "config_sha256": None,
        "enrichment_sha256": {},
        "corpus": {
            "sha256": corpus_digest(entries, file_sha256(labels_path)),
            "file_count": len(entries),
            "labels_sha256": file_sha256(labels_path),
        },
        "pack_sha256": file_sha256(PACK_PATH),
        "policy_sha256": file_sha256(POLICY_PATH),
        "policy_source": "packaged",
        "fact_rules_sha256": fact_rules_sha256,
        "fact_rules_path": fact_rules_text,
        "models_observed": models,
        "arms": arms,
        "started_at": started,
        "finished_at": started,
        "records": {"total": len(records), "by_status": status_counts},
        "run_records": {"total": len(records), "by_status": status_counts},
        "prior_records": 0,
        "truncated_lines_discarded": 0,
        "run_cost_usd": 0.0,
        "prior_cost_usd": 0.0,
        "budget": {"max_cost_usd": None, "assumed_usd_per_mtok": 0.0},
        "budget_exhausted": False,
        "evidence_class": evidence_class,
        "input": {"conversion_audit": "conversion-audit.json"},
        "resume_forced": False,
        "resume_provenance": None,
        "invocations": [invocation],
    }
    write_json(out / "manifest.json", manifest)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--decisions", type=Path, required=True, help="SystemOne decision capture JSONL")
    parser.add_argument("--labels", type=Path, required=True, help="benchmark labels/dispositions JSONL")
    parser.add_argument("--states", type=Path, action="append", default=[], help="exact state JSONL keyed by alert_id/arm")
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--arms", default="unenriched", help="comma-separated: unenriched[,enriched]")
    parser.add_argument("--provider", default="local")
    parser.add_argument("--source", default="generic", help="native ingest/source label recorded in scored features")
    parser.add_argument("--model", default=None, help="fallback model name when the response omits one")
    parser.add_argument("--model-version", default=None, help="fallback model version/revision when the response omits one")
    parser.add_argument("--run-id", default="systemone-eval-conversion")
    parser.add_argument("--split", choices=("stratified", "predefined", "temporal"), default="stratified")
    parser.add_argument("--calibration-fraction", type=float, default=0.5)
    parser.add_argument("--split-seed", type=int, default=20261212)
    parser.add_argument("--split-repeats", type=int, default=0)
    parser.add_argument("--bootstrap", type=int, default=2000)
    parser.add_argument("--bootstrap-seed", type=int, default=None)
    parser.add_argument("--target-recall", type=float, action="append", default=None, help="repeatable; default 0.99,0.90,0.95,1.0")
    parser.add_argument("--dedupe-window", default="15m")
    parser.add_argument("--dedupe", choices=("on", "off"), default="on")
    parser.add_argument("--uncertainty-confidence", type=float, default=None)
    parser.add_argument("--fact-rules", type=Path, default=None, help="deterministic baseline fact-rules YAML; defaults to eval/baselines file when present")
    parser.add_argument("--no-fact-rules", action="store_true", help="record no deterministic baseline fact rules")
    parser.add_argument("--evidence-class", choices=("synthetic", "benchmark", "replay", "integration", "operational"), default="benchmark")
    parser.add_argument("--no-copy-labels", action="store_true")
    args = parser.parse_args(argv)

    try:
        arms = parse_arms(args.arms)
        rows = list(read_jsonl(args.decisions))
        labels = label_rows(args.labels)
        states = load_states(args.states)
        if args.no_fact_rules and args.fact_rules is not None:
            raise ValueError("--fact-rules and --no-fact-rules are mutually exclusive")
        if not 0.0 < args.calibration_fraction < 1.0:
            raise ValueError("--calibration-fraction must be within (0, 1)")
        if args.split_repeats < 0 or args.bootstrap < 0 or args.split_seed < 0:
            raise ValueError("split/bootstrap seeds and counts must be nonnegative")
        target_recalls = args.target_recall if args.target_recall is not None else []
        if any(not 0.0 <= value <= 1.0 for value in target_recalls):
            raise ValueError("--target-recall values must be within [0, 1]")
        if args.uncertainty_confidence is not None and not 0.0 <= args.uncertainty_confidence <= 1.0:
            raise ValueError("--uncertainty-confidence must be within [0, 1]")
        fact_rules_path = None
        if not args.no_fact_rules:
            fact_rules_path = args.fact_rules or (DEFAULT_FACT_RULES if DEFAULT_FACT_RULES.exists() else None)
            if fact_rules_path is not None:
                if not fact_rules_path.exists():
                    raise ValueError(f"fact-rules file does not exist: {fact_rules_path}")
                fact_rules_path = fact_rules_path.resolve()
        analysis_arguments = {
            "calibration_fraction": args.calibration_fraction,
            "split_seed": args.split_seed,
            "split_repeats": args.split_repeats,
            "bootstrap": args.bootstrap,
            "bootstrap_seed": args.bootstrap_seed,
            "target_recall": target_recalls,
            "dedupe_window": args.dedupe_window,
            "dedupe": args.dedupe,
            "uncertainty_confidence": args.uncertainty_confidence,
            "fact_rules": str(args.fact_rules) if args.fact_rules else None,
        }
        records, audit = convert_captures(
            rows,
            labels,
            arms=arms,
            states=states,
            provider=args.provider,
            fallback_model=args.model,
            fallback_version=args.model_version,
            run_id=args.run_id,
            source_name=args.source,
        )
        audit["decision_rows"] = len(rows)
        write_run(
            records,
            audit,
            out=args.out,
            labels_path=args.labels,
            decisions_path=args.decisions,
            states_paths=args.states,
            arms=arms,
            split=args.split,
            evidence_class=args.evidence_class,
            run_id=args.run_id,
            source_name=args.source,
            analysis_arguments=analysis_arguments,
            fact_rules_path=fact_rules_path,
            copy_labels=not args.no_copy_labels,
        )
    except (OSError, ValueError, json.JSONDecodeError) as error:
        print(f"systemone-eval convert: {error}", file=sys.stderr)
        return 2

    labels_arg = args.out / "labels.jsonl" if not args.no_copy_labels else args.labels
    print(f"wrote {len(records)} records to {args.out / 'scored.jsonl'}")
    print("analyze with:")
    print(
        "  cargo run -p triage-cli --bin 1triage -- analyze "
        f"--scored {args.out / 'scored.jsonl'} --labels {labels_arg} "
        f"--manifest {args.out / 'manifest.json'} --out {args.out}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
