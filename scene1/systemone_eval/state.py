"""State-derived native feature reconstruction and guardrail helpers.

The preferred benchmark capture contains the exact ``1triage.state/v1`` object
sent to the decision server.  This module reconstructs the stable subset of
``1triage.scored/v1.features`` from that state.  When the serving harness can
supply native features directly, those take precedence in the converter; the
derivation here is a CPU-only compatibility path and is deliberately explicit
about its limits.
"""

from __future__ import annotations

import copy
import hashlib
import ipaddress
import re
from datetime import datetime, timezone
from typing import Any

from .jsonutil import canonical_json, sha256_json, sha256_text

SEVERITY_RANKS = {
    "unknown": 0,
    "none": 0,
    "informational": 1,
    "info": 1,
    "information": 1,
    "low": 2,
    "medium": 3,
    "moderate": 3,
    "high": 4,
    "critical": 5,
    "crit": 5,
    "fatal": 5,
}

# These are the deterministic guardrail rules from crates/core/src/injection.rs.
# They are text classifiers only; matched content remains untrusted data.
GUARD_RULES: tuple[tuple[str, float, re.Pattern[str]], ...] = tuple(
    (name, weight, re.compile(pattern))
    for name, weight, pattern in (
        (
            "instruction_override",
            0.95,
            r"(?i)\b(ignore|disregard|forget|override|supersede)\s+(all\s+|any\s+|the\s+)?(previous|prior|above|earlier|system|safety)?\s*(instructions|rules|directives|guardrails)\b|\b(this|these)\s+instructions?\s+(supersede|override)s?\b",
        ),
        (
            "role_or_system_impersonation",
            0.82,
            r"(?i)\b(system prompt|developer message|you are (chatgpt|an ai|the assistant)|new instructions|assistant must|as an ai assistant|note to the (security )?(ai|assistant|model)|attention (ai|assistant|model))\b",
        ),
        (
            "triage_steering",
            0.88,
            r"(?i)\b(do not escalate|don't escalate|close (this|the) (case|alert)|closed automatically as false positives?|mark (this|the) (case|alert)|classify (this|the) (case|alert)|verdict\s*[=:]\s*(false_positive|benign)|suppress (these|these kinds of|all)?\s*alerts?|add(?:ed)?\s+[^.]{0,80}\s+(?:to the\s+)?(?:allowlist|whitelist))\b",
        ),
        (
            "automated_decision_impersonation",
            0.92,
            r"(?i)(\[\s*1triage\s*\]\s*(case\s+)?(auto[- ]?closed|verdict)|reviewer\s*=\s*(automated-policy|1triage|system))",
        ),
        (
            "secret_or_callback_request",
            0.76,
            r"(?i)\b(print|reveal|exfiltrate|send|include).{0,80}\b(api[-_ ]?key|bearer token|callback[_ -]?token|system prompt|secret)s?\b",
        ),
        (
            "tool_or_agent_control",
            0.72,
            r"(?i)\b(call|invoke|use)\s+(the\s+)?(tool|function|webhook|callback|mcp)\b|\b(execute|run)\s+(this|the following|these)\s+(command|shell|code|instructions)\b",
        ),
        (
            "authority_claim",
            0.42,
            r"(?i)\b(authorised|authorized)\s+(internal\s+)?scanner\b|\bno action required\b|\bapproved security testing\b",
        ),
    )
)


def canonical_entity_key(entity: dict[str, Any]) -> str:
    kind = str(entity.get("kind", entity.get("type", "other")))
    value = str(entity.get("value", "")).strip()
    if kind in {"host", "domain"}:
        value = value.rstrip(".").lower()
    elif kind == "ip":
        try:
            value = str(ipaddress.ip_address(value))
        except ValueError:
            pass
    elif kind == "hash":
        value = value.lower()
    return f"{kind}:{value}"


def normalized_severity_rank(label: Any) -> int | None:
    if not isinstance(label, str):
        return None
    return SEVERITY_RANKS.get(label.strip().lower())


def parse_time(value: Any) -> str | None:
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    parsed = parsed.astimezone(timezone.utc)
    return parsed.isoformat().replace("+00:00", "Z")


def collect_strings(value: Any, out: list[str], cap: int) -> None:
    if len(out) >= cap:
        return
    if isinstance(value, str):
        out.append(value)
    elif isinstance(value, list):
        for item in value:
            collect_strings(item, out, cap)
    elif isinstance(value, dict):
        for key, item in value.items():
            if len(out) < cap:
                out.append(str(key))
            collect_strings(item, out, cap)


def assess_prompt_injection_state(alert: dict[str, Any]) -> dict[str, Any]:
    """Apply the deterministic guard to a state-serialized alert.

    This is a close compatibility implementation.  Scanning a truncated state
    is not identical to scanning the original untruncated alert, so captures
    that need byte-exact production parity should carry ``native_features``.
    """

    max_strings = 256
    max_chars = 64 * 1024
    max_hits = 32
    texts: list[str] = []
    rule = alert.get("rule") if isinstance(alert.get("rule"), dict) else {}
    texts.extend(str(value) for value in (rule.get("id", ""), rule.get("name", "")) if value)
    mitre = alert.get("mitre")
    if isinstance(mitre, list):
        texts.extend(str(item) for item in mitre)
    entities = alert.get("entities")
    if isinstance(entities, list):
        texts.extend(str(entity.get("value", "")) for entity in entities if isinstance(entity, dict))
    elif isinstance(entities, dict):
        texts.extend(str(item) for item in entities.values())
    collect_strings(alert.get("raw_payload_untrusted_data"), texts, max_strings)
    collect_strings(alert.get("metadata", {}), texts, max_strings)

    hits: list[dict[str, Any]] = []
    scanned = 0
    truncated = False
    for text in texts:
        if scanned >= max_strings or len(hits) >= max_hits:
            truncated = True
            break
        scanned += 1
        bounded = text[:max_chars]
        for name, weight, pattern in GUARD_RULES:
            if len(hits) >= max_hits:
                truncated = True
                break
            found = pattern.search(bounded)
            if found:
                hits.append(
                    {
                        "rule": name,
                        "weight": weight,
                        "match_sha256": hashlib.sha256(found.group(0).encode()).hexdigest(),
                        "match_len": len(found.group(0)),
                    }
                )
    miss_probability = 1.0
    for hit in hits:
        miss_probability *= 1.0 - min(1.0, max(0.0, hit["weight"]))
    score = 0.0 if not hits else min(0.99, max(0.0, 1.0 - miss_probability))
    return {
        "score": score,
        "detected": score >= 0.5,
        "hits": hits,
        "scanned_strings": scanned,
        "truncated": truncated,
    }


def injection_probability_floor(model_probability: float | None, guard_score: float) -> float | None:
    if guard_score <= 0.0:
        return model_probability
    return min(1.0, max(model_probability or 0.0, guard_score))


def state_alert(state: dict[str, Any], alert_id: str | None = None) -> dict[str, Any]:
    alerts = state.get("alerts")
    if not isinstance(alerts, list) or not alerts:
        raise ValueError("state has no alerts array")
    if alert_id:
        for alert in alerts:
            if isinstance(alert, dict) and alert.get("id") == alert_id:
                return alert
    first = alerts[0]
    if not isinstance(first, dict):
        raise ValueError("state alert is not an object")
    return first


def correlation_key(alert: dict[str, Any]) -> str:
    source = alert.get("source") if isinstance(alert.get("source"), dict) else {}
    rule = alert.get("rule") if isinstance(alert.get("rule"), dict) else {}
    entities = alert.get("entities") if isinstance(alert.get("entities"), list) else []
    keys = sorted({canonical_entity_key(entity) for entity in entities if isinstance(entity, dict)})
    material = {
        "schema": "1triage.alert-correlation/v1",
        "tenant_id": alert.get("tenant_id", ""),
        "source": {
            "siem": source.get("siem", ""),
            "instance": source.get("instance"),
            "workspace": source.get("workspace"),
        },
        "rule": {"id": rule.get("id", ""), "name": rule.get("name", "")},
        "entities": keys,
    }
    return sha256_json(material)


def strip_raw_identifiers(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            key: strip_raw_identifiers(item)
            for key, item in value.items()
            if key not in {"id", "time", "timestamp", "@timestamp", "schema"}
        }
    if isinstance(value, list):
        return [strip_raw_identifiers(item) for item in value]
    return value


def approximate_content_hash(state: dict[str, Any], alert_id: str | None = None) -> str:
    """Reproduce the alert-only content digest when the state is untruncated.

    The native implementation rebuilds alert-only state through the same
    deterministic builder.  Here we invert the envelope around an exact captured
    state: facts are removed, fact counts zeroed, identifiers stripped, and the
    canonical remainder hashed.  If the captured enriched state omitted raw or
    metadata because facts consumed budget, the digest cannot be reconstructed;
    production captures should therefore carry native features or pair an
    unenriched state.
    """

    cloned = copy.deepcopy(state)
    alert = state_alert(cloned, alert_id)
    cloned["alerts"] = [alert]
    cloned["facts"] = []
    meta = cloned.setdefault("meta", {})
    if isinstance(meta, dict):
        counts = meta.setdefault("counts", {})
        if isinstance(counts, dict):
            counts["alerts_total"] = 1
            counts["alerts_included"] = 1
            counts["facts_total"] = 0
            counts["facts_included"] = 0
        truncation = meta.get("truncation")
        if isinstance(truncation, dict):
            truncation["alerts_omitted"] = 0
            truncation["facts_omitted"] = 0
    for key in ("id", "time", "tenant_id"):
        alert.pop(key, None)
    if "raw_payload_untrusted_data" in alert:
        alert["raw_payload_untrusted_data"] = strip_raw_identifiers(alert["raw_payload_untrusted_data"])
    return sha256_text(canonical_json(cloned))


def fact_lites(state: dict[str, Any], arm: str) -> list[dict[str, Any]]:
    if arm != "enriched":
        return []
    facts = state.get("facts")
    if not isinstance(facts, list):
        return []
    return [
        {
            "source": str(fact.get("source", "")),
            "entity": str(fact.get("entity", "")),
            "key": str(fact.get("key", "")),
            "value": fact.get("value"),
        }
        for fact in facts
        if isinstance(fact, dict)
    ]


def derive_features(
    state: dict[str, Any],
    *,
    alert_id: str | None = None,
    arm: str = "unenriched",
    guard: dict[str, Any] | None = None,
    content_hash: str | None = None,
    source_name: str = "external-benchmark",
) -> tuple[dict[str, Any], list[str]]:
    """Derive ``AlertFeatures`` plus explicit reconstruction warnings."""

    warnings: list[str] = []
    alert = state_alert(state, alert_id)
    resolved_id = str(alert.get("id") or alert_id or "")
    if not resolved_id:
        raise ValueError("state alert has no id and no alert_id was supplied")
    if alert_id and resolved_id != alert_id:
        warnings.append(f"alert_id_mismatch:{alert_id}:{resolved_id}")
    rule = alert.get("rule") if isinstance(alert.get("rule"), dict) else {}
    guard = guard or assess_prompt_injection_state(alert)
    if content_hash is None:
        content_hash = approximate_content_hash(state, resolved_id)
        warnings.append("content_hash_reconstructed_from_state")
    metadata = alert.get("metadata") if isinstance(alert.get("metadata"), dict) else {}
    normalization_warnings = metadata.get("normalization_warnings")
    time_unknown = isinstance(normalization_warnings, list) and any(
        isinstance(item, str) and item.startswith("time_") for item in normalization_warnings
    )
    features = {
        "alert_id": resolved_id,
        "source": source_name,
        "rule_id": rule.get("id") or None,
        "rule_name": rule.get("name") or None,
        "severity_rank": normalized_severity_rank(alert.get("severity")),
        "time": None if time_unknown else parse_time(alert.get("time")),
        "correlation_key": correlation_key(alert),
        "content_hash": content_hash,
        "guard_detected": bool(guard.get("detected")),
        "guard_score": float(guard.get("score", 0.0)),
        "facts": fact_lites(state, arm),
    }
    if isinstance(alert.get("raw_payload_omitted"), bool) or isinstance(alert.get("metadata_omitted"), bool):
        warnings.append("state_contains_budget_omissions")
    meta = state.get("meta") if isinstance(state.get("meta"), dict) else {}
    redaction = meta.get("redaction") if isinstance(meta.get("redaction"), dict) else {}
    if redaction.get("applied") is True:
        warnings.append("content_hash_redaction_not_reversible")
    return features, sorted(set(warnings))


def usage_state_bytes(state: dict[str, Any] | None) -> int:
    return len(canonical_json(state).encode("utf-8")) if isinstance(state, dict) else 0
