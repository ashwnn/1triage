"""Convert WitFoo Precinct6 telemetry into weakly supervised SystemOne rows.

This is a prototype ingestion path for the Apache-2.0 v2.1.0 small release of
``witfoo/precinct6-cybersecurity``.  The upstream labels are automated incident
correlation labels, not analyst truth, so conversion deliberately emits soft
answers and low row weights.  Answer-bearing upstream fields are used only for
labels, splitting, and provenance; they are never copied into model-visible
evidence.
"""
from __future__ import annotations

import argparse
import hashlib
import heapq
import json
import math
import re
import urllib.request
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from uuid import UUID

import pyarrow.parquet as pq

from build_data import Row, canonical
from systemone_data import (
    deterministic_split,
    render_native_rows,
    row_stats,
    rows_to_systemone,
    systemone_questions,
    write_rows,
)

DATASET = "witfoo-precinct6"
REPO_ID = "witfoo/precinct6-cybersecurity"
REVISION_TAG = "v2.1.0"
REVISION_COMMIT = "5d6d476eabaf9c74a37baa7a6b90e715eb73b9ea"
MAIN_REVISION_AT_INSPECTION = "96311c2e29611d8ddbf1c0d59f531f6a362b8233"
PARQUET_CONVERT_REVISION_AT_INSPECTION = "49e996331f2dd2001ae650fb04cd765214e4b5a9"

RESOLVE = f"https://huggingface.co/datasets/{REPO_ID}/resolve/{REVISION_TAG}/"
FILES = {
    "signals/signals.parquet": "20d01fd225636e9b95a30bfe88c3c6faeb49e8595d4e784c96ea7fa62c6a746c",
    "signals/incident_signals.parquet": "378f0a3fe6ad22a46215c66440d1e33fbb41a68668319678d96b400d8de404c6",
    "graph/nodes.parquet": "8615ca94964b5537340e37efbfb3709ad7c57da278d322a9f62c66ac0105ecfe",
}
LIVE_TABLE = "signals/signals.parquet"
INCIDENT_TABLE = "signals/incident_signals.parquet"
GRAPH_NODES_TABLE = "graph/nodes.parquet"

# These columns carry the upstream answer, post-incident state, rule outcome, or
# correlation provenance.  They may inform weak labels/groups, but copying any
# of them into evidence would leak or contaminate the answer.
ANSWER_LEAKING_FIELDS = frozenset({
    "label_binary",
    "label_confidence",
    "attack_techniques",
    "attack_tactics",
    "defense_techniques",
    "mo_name",
    "suspicion_score",
    "lifecycle_stage",
    "disposition",
    "disposition_category",
    "is_false_positive",
    "status_name",
    "incident_ids",
    "matched_rules",
    "set_roles",
    "origin",
    "timestamp_source",
    # Tenant/row identifiers are used for sampling, grouping, and provenance
    # only; they encode corpus-partition priors rather than alert evidence.
    "org_id",
    "organization",
    "workspace",
    "artifact_id",
})

SIGNAL_COLUMNS = [
    "timestamp", "event_time", "timestamp_source", "origin", "org_id", "artifact_id",
    "message_type", "stream_name", "pipeline", "src_ip", "dst_ip", "src_port",
    "dst_port", "protocol", "src_host", "dst_host", "username", "action",
    "severity", "vendor_code", "message_sanitized", "label_binary", "label_confidence",
    "attack_techniques", "attack_tactics", "defense_techniques", "mo_name",
    "suspicion_score", "lifecycle_stage", "disposition", "disposition_category",
    "is_false_positive", "status_name", "incident_ids", "matched_rules", "set_roles",
    "product_name", "vendor_name",
]
COUNT_COLUMNS = ["timestamp", "event_time", "origin", "org_id", "stream_name", "artifact_id", "label_binary"]

# Deliberately uncertain mappings.  They encode the correlation tier as weak
# evidence about the distribution over triage outcomes rather than as truth.
LABEL_POLICY = {
    ("live", "malicious"): {
        "weight": 0.45,
        "verdict": {"malicious": 0.55, "suspicious": 0.30, "cannot_tell": 0.15},
        "is_malicious": 0.60,
        "needs_human": 0.85,
        "needs_more_context": 0.60,
    },
    ("incident_lead", "malicious"): {
        "weight": 0.25,
        "verdict": {"malicious": 0.45, "suspicious": 0.35, "cannot_tell": 0.20},
        "is_malicious": 0.50,
        "needs_human": 0.80,
        "needs_more_context": 0.70,
    },
    ("live", "suspicious"): {
        "weight": 0.30,
        "verdict": {"suspicious": 0.40, "false_positive": 0.25, "cannot_tell": 0.25,
                    "benign_authorized": 0.10},
        "is_malicious": 0.25,
        "needs_human": 0.60,
        "needs_more_context": 0.70,
    },
    ("live", "benign"): {
        "weight": 0.15,
        "verdict": {"false_positive": 0.30, "benign_authorized": 0.30,
                    "cannot_tell": 0.30, "suspicious": 0.10},
        "is_malicious": 0.05,
        "needs_human": 0.20,
        "needs_more_context": 0.40,
    },
}

SEVERITY_SOFT_TARGETS = {
    "critical": {"High": 0.35, "Critical": 0.65},
    "alert": {"Medium": 0.30, "High": 0.50, "Critical": 0.20},
    "error": {"Medium": 0.45, "High": 0.40, "Critical": 0.15},
    "warning": {"Low": 0.25, "Medium": 0.60, "High": 0.15},
    "notice": {"Informational": 0.45, "Low": 0.50, "Medium": 0.05},
    "informational": {"Informational": 0.75, "Low": 0.25},
    "info": {"Informational": 0.75, "Low": 0.25},
    "debug": {"Informational": 0.90, "Low": 0.10},
    "start": {"Informational": 0.90, "Low": 0.10},
}

CANONICAL_SEVERITY = {
    "critical": "critical",
    "alert": "high",
    "error": "high",
    "warning": "medium",
    "notice": "low",
    "informational": "informational",
    "info": "informational",
    "debug": "informational",
    "start": "informational",
}

MITRE_TACTICS = {
    "TA0043": "reconnaissance",
    "TA0042": "resource_development",
    "TA0001": "initial_access",
    "TA0002": "execution",
    "TA0003": "persistence",
    "TA0004": "privilege_escalation",
    "TA0005": "defense_evasion",
    "TA0006": "credential_access",
    "TA0007": "discovery",
    "TA0008": "lateral_movement",
    "TA0009": "collection",
    "TA0011": "command_and_control",
    "TA0010": "exfiltration",
    "TA0040": "impact",
}

ISO_MESSAGE_TIME = re.compile(r'"@timestamp"\s*:\s*"([^"\\]+)"')
SLASH_MESSAGE_TIME = re.compile(r"\b(20\d\d)/(\d{2})/(\d{2})\s+(\d{2}):(\d{2}):(\d{2})\b")
SYSLOG_MESSAGE_TIME = re.compile(
    r"\b(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+(\d{1,2})\s+"
    r"(?:(20\d\d)\s+)?(\d{2}):(\d{2}):(\d{2})\b")
MERAKI_FLOW_TIME = re.compile(r"\b1\s+(\d{10}(?:\.\d+)?)\s+\S+\s+flows\b")
MONTHS = {name: index for index, name in enumerate(
    ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), 1)}
IP_LIKE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
ORG_MARKER = re.compile(r"\bORG-\d{4}\b")


def sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def parse_json_array(value):
    if isinstance(value, list):
        return value
    if not isinstance(value, str) or not value.strip():
        return []
    try:
        parsed = json.loads(value)
    except json.JSONDecodeError:
        return []
    return parsed if isinstance(parsed, list) else []


def nonempty(value):
    return isinstance(value, str) and bool(value.strip())


def redact_org_markers(value):
    """Redact tenant identifiers while preserving surrounding telemetry text."""
    if isinstance(value, str):
        return ORG_MARKER.sub("<org>", value)
    if isinstance(value, list):
        return [redact_org_markers(item) for item in value]
    if isinstance(value, dict):
        return {key: redact_org_markers(item) for key, item in value.items()}
    return value


def valid_epoch(value):
    return isinstance(value, (int, float)) and math.isfinite(value) and 946684800 <= value <= 1893456000


def iso_from_epoch(epoch):
    return datetime.fromtimestamp(float(epoch), tz=timezone.utc).isoformat()


def epoch_from_iso(value):
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.timestamp()


def infer_syslog_year(month, day, hour, minute, second, reference_epoch):
    reference = datetime.fromtimestamp(reference_epoch, tz=timezone.utc)
    candidate = datetime(reference.year, month, day, hour, minute, second, tzinfo=timezone.utc)
    if (candidate - reference).days > 180:
        candidate = candidate.replace(year=candidate.year - 1)
    elif (reference - candidate).days > 180:
        candidate = candidate.replace(year=candidate.year + 1)
    return candidate.timestamp()


def embedded_message_time(message, reference_epoch):
    """Extract explicit device time from common text formats.

    Most WitFoo device timestamps do not carry a timezone.  They are therefore
    treated as approximate UTC values only for historical incident leads, where
    the upstream row timestamp is the much later correlation time.  The method
    is recorded in provenance and never represented as exact source truth.
    """
    if not nonempty(message) or not valid_epoch(reference_epoch):
        return None, None
    match = ISO_MESSAGE_TIME.search(message)
    if match:
        try:
            return epoch_from_iso(match.group(1)), "embedded_iso"
        except ValueError:
            pass
    match = SLASH_MESSAGE_TIME.search(message)
    if match:
        try:
            year, month, day, hour, minute, second = map(int, match.groups())
            return datetime(year, month, day, hour, minute, second,
                            tzinfo=timezone.utc).timestamp(), "embedded_slash_utc_assumed"
        except ValueError:
            pass
    match = MERAKI_FLOW_TIME.search(message)
    if match:
        epoch = float(match.group(1))
        if valid_epoch(epoch):
            return epoch, "embedded_epoch"
    match = SYSLOG_MESSAGE_TIME.search(message)
    if match:
        month_name, day_text, year_text, hour, minute, second = match.groups()
        try:
            month = MONTHS[month_name]
            day = int(day_text)
            hour = int(hour)
            minute = int(minute)
            second = int(second)
            if year_text:
                epoch = datetime(int(year_text), month, day, hour, minute, second,
                                 tzinfo=timezone.utc).timestamp()
            else:
                epoch = infer_syslog_year(month, day, hour, minute, second, reference_epoch)
            if valid_epoch(epoch):
                return epoch, "embedded_syslog_utc_assumed"
        except (ValueError, KeyError):
            pass
    return None, None


def timeuuid_epoch(value):
    """Extract the generation time embedded in a RFC4122 version-1 timeuuid."""
    if not nonempty(value):
        return None
    try:
        parsed = UUID(str(value).strip())
    except (ValueError, AttributeError, TypeError):
        return None
    if parsed.version != 1:
        return None
    epoch = (parsed.time - 0x01B21DD213814000) / 10_000_000
    return epoch if valid_epoch(epoch) else None


def event_time(record):
    """Return (epoch, method) using conservative WitFoo timestamp semantics."""
    upstream = record.get("timestamp")
    origin = record.get("origin")
    explicit = record.get("event_time")
    if valid_epoch(explicit):
        return float(explicit), "event_time"
    if origin == "incident_lead":
        embedded, method = embedded_message_time(record.get("message_sanitized"), upstream)
        if embedded is not None:
            return embedded, method
        artifact_epoch = timeuuid_epoch(record.get("artifact_id"))
        if artifact_epoch is not None:
            return artifact_epoch, "artifact_timeuuid_approx"
    if valid_epoch(upstream):
        method = "live_ingest_time" if origin == "live" else "correlation_time_fallback"
        return float(upstream), method
    raise ValueError(f"WitFoo row {record.get('artifact_id')!r} has no usable timestamp")


def truncate_message(message, max_chars):
    if message is None:
        return "", False, 0
    message = str(message)
    if max_chars <= 0 or len(message) <= max_chars:
        return message, False, len(message)
    if max_chars < 128:
        return message[:max_chars], True, len(message)
    head = max_chars * 2 // 3
    tail = max_chars - head
    marker = f"\n[1triage: truncated {len(message) - max_chars} chars from untrusted message]\n"
    return message[:head] + marker + message[-tail:], True, len(message)


def add_entity(entities, seen, kind, value):
    if nonempty(value) and (kind, value) not in seen:
        seen.add((kind, value))
        entities.append({"kind": kind, "value": value.strip()})


def host_or_ip_entities(record):
    entities = []
    seen = set()
    for value in (record.get("src_ip"), record.get("dst_ip")):
        add_entity(entities, seen, "ip", value)
    for value in (record.get("src_host"), record.get("dst_host")):
        if nonempty(value) and IP_LIKE.fullmatch(value.strip()):
            add_entity(entities, seen, "ip", value)
        else:
            add_entity(entities, seen, "host", value)
    add_entity(entities, seen, "user", record.get("username"))
    return entities


def empty_value(value):
    return (value is None or value == "" or value == [] or value == {}
            or (isinstance(value, float) and math.isnan(value)))


def prune_empty(value):
    if isinstance(value, dict):
        pruned = {}
        for key, item in value.items():
            item = prune_empty(item)
            if not empty_value(item):
                pruned[key] = item
        return pruned
    if isinstance(value, list):
        pruned = []
        for item in value:
            item = prune_empty(item)
            if not empty_value(item):
                pruned.append(item)
        return pruned
    return value


def raw_evidence(record, max_message_chars=4096):
    """Build model-visible evidence with every answer-bearing upstream field removed."""
    message, truncated, original_chars = truncate_message(record.get("message_sanitized"), max_message_chars)
    network = {
        "src_ip": record.get("src_ip"),
        "dst_ip": record.get("dst_ip"),
        "src_port": record.get("src_port"),
        "dst_port": record.get("dst_port"),
        "protocol": record.get("protocol"),
    }
    event = {
        "type": record.get("message_type"),
        "action": record.get("action"),
        "severity": record.get("severity"),
        "vendor_code": record.get("vendor_code"),
    }
    telemetry_source = {
        "stream": record.get("stream_name"),
        "pipeline": record.get("pipeline"),
        "product": record.get("product_name"),
        "vendor": record.get("vendor_name"),
    }
    evidence = {
        "message": message,
        "event": event,
        "network": network,
        "hosts": {"src": record.get("src_host"), "dst": record.get("dst_host")},
        "identity": {"username": record.get("username")},
        "telemetry_source": telemetry_source,
    }
    if truncated:
        evidence["message_truncation"] = {
            "original_chars": original_chars,
            "encoding": "head-marker-tail",
        }
    evidence = prune_empty(evidence)
    forbidden = evidence_keys(evidence) & ANSWER_LEAKING_FIELDS
    if forbidden:
        raise ValueError(f"answer-bearing field leaked into evidence: {sorted(forbidden)}")
    return evidence


def evidence_keys(value, prefix=""):
    keys = set()
    if isinstance(value, dict):
        for key, item in value.items():
            keys.add(str(key))
            keys.update(evidence_keys(item, prefix + str(key) + "."))
    elif isinstance(value, list):
        for item in value:
            keys.update(evidence_keys(item, prefix))
    return keys


def normalize_severity(value):
    if not nonempty(value):
        return "informational"
    return CANONICAL_SEVERITY.get(value.strip().casefold(), "informational")


def severity_soft_target(value):
    if not nonempty(value):
        return None
    return SEVERITY_SOFT_TARGETS.get(value.strip().casefold())


def tactic_soft_target(encoded_tactics):
    tactics = []
    for tactic in parse_json_array(encoded_tactics):
        mapped = MITRE_TACTICS.get(str(tactic))
        if mapped and mapped not in tactics:
            tactics.append(mapped)
    if not tactics:
        return None
    mass = 0.65 / len(tactics)
    target = {tactic: mass for tactic in tactics}
    target["cannot_tell"] = 0.35
    return target


def apply_disposition_adjustments(labels, weight, record):
    """Use rare analyst dispositions conservatively without making hard truth."""
    category = str(record.get("disposition_category") or "").casefold()
    disposition = str(record.get("disposition") or "").casefold()
    if record.get("is_false_positive") is True or category == "false-positive" or disposition == "false positive":
        labels.update({
            "verdict": {"false_positive": 0.60, "cannot_tell": 0.25,
                        "benign_authorized": 0.10, "suspicious": 0.05},
            "is_malicious": 0.05,
            "needs_human": 0.30,
            "needs_more_context": 0.50,
        })
        labels.pop("attack_tactic", None)
        return labels, min(0.35, weight + 0.05)
    if category == "dismissed" or disposition == "dismissed":
        labels.update({
            "verdict": {"false_positive": 0.40, "cannot_tell": 0.35,
                        "benign_authorized": 0.15, "suspicious": 0.10},
            "is_malicious": 0.15,
            "needs_human": 0.40,
            "needs_more_context": 0.60,
        })
        labels.pop("attack_tactic", None)
        return labels, min(0.35, weight + 0.05)
    if category == "confirmed-malicious" or disposition in {"resolved", "confirmed", "investigating"}:
        labels.update({
            "verdict": {"malicious": 0.70, "suspicious": 0.20, "cannot_tell": 0.10},
            "is_malicious": 0.70,
            "needs_human": 0.90,
            "needs_more_context": 0.45,
        })
        return labels, min(0.60, weight + 0.15)
    return labels, weight


def weak_labels(record):
    key = (record.get("origin"), record.get("label_binary"))
    policy = LABEL_POLICY.get(key)
    if policy is None:
        return {}, 0.0
    labels = {
        "verdict": dict(policy["verdict"]),
        "is_malicious": policy["is_malicious"],
        "needs_human": policy["needs_human"],
        "needs_more_context": policy["needs_more_context"],
    }
    severity = severity_soft_target(record.get("severity"))
    if severity is not None:
        labels["severity"] = severity
    tactic = tactic_soft_target(record.get("attack_tactics"))
    if tactic is not None:
        labels["attack_tactic"] = tactic
    return apply_disposition_adjustments(labels, policy["weight"], record)


def concise_metadata_text(value, fallback, max_chars=160):
    if not nonempty(value):
        return fallback
    text = re.sub(r"[\x00-\x1f\x7f]+", " ", str(value)).strip()
    return (text or fallback)[:max_chars]


def rule_identity(record):
    stream = re.sub(r"[^A-Za-z0-9_.-]+", "_", record.get("stream_name") or "unknown").strip("_") or "unknown"
    message_type = re.sub(r"[^A-Za-z0-9_.-]+", "_", record.get("message_type") or "event").strip("_") or "event"
    product = concise_metadata_text(
        record.get("product_name") or record.get("stream_name"), "WitFoo telemetry", 96)
    event_type = concise_metadata_text(record.get("message_type"), "security event", 64)
    title = f"{product} {event_type}"
    return f"witfoo.{stream}.{message_type}", title


def time_bucket(epoch, origin):
    dt = datetime.fromtimestamp(epoch, tz=timezone.utc)
    if origin == "incident_lead":
        return dt.strftime("%Y-%m")
    return dt.strftime("%Y-%m-%d")


def selection_epoch(timestamp, event_time_value, origin, artifact):
    if valid_epoch(event_time_value):
        return float(event_time_value)
    if origin == "incident_lead":
        artifact_time = timeuuid_epoch(artifact)
        if artifact_time is not None:
            return artifact_time
    return timestamp if valid_epoch(timestamp) else 0


def stratum_key_values(timestamp, origin, label, org, stream, event_time_value=None, artifact=None):
    epoch = selection_epoch(timestamp, event_time_value, origin, artifact)
    return (
        origin or "unknown",
        label or "unknown",
        org or "unknown",
        time_bucket(epoch, origin),
        stream or "unknown",
    )


def stratum_key(record):
    return stratum_key_values(
        record.get("timestamp"),
        record.get("origin"),
        record.get("label_binary"),
        record.get("org_id"),
        record.get("stream_name"),
        record.get("event_time"),
        record.get("artifact_id"),
    )


def scan_signal_counts(path):
    counts = Counter()
    stats = {
        "rows": 0,
        "labels": Counter(),
        "organizations": Counter(),
        "org_labels": Counter(),
        "time_min": None,
        "time_max": None,
        "strata": {},
    }
    positions = {name: index for index, name in enumerate(COUNT_COLUMNS)}
    parquet = pq.ParquetFile(path)
    for batch in parquet.iter_batches(batch_size=50000, columns=COUNT_COLUMNS):
        columns = [batch.column(index).to_pylist() for index in range(len(COUNT_COLUMNS))]
        for values in zip(*columns):
            timestamp = values[positions["timestamp"]]
            origin = values[positions["origin"]]
            org = values[positions["org_id"]]
            stream = values[positions["stream_name"]]
            label = values[positions["label_binary"]]
            stats["rows"] += 1
            label = label or "unknown"
            org = org or "unknown"
            stats["labels"][label] += 1
            stats["organizations"][org] += 1
            stats["org_labels"][f"{org}|{label}"] += 1
            epoch = timestamp
            if valid_epoch(epoch):
                stats["time_min"] = epoch if stats["time_min"] is None else min(stats["time_min"], epoch)
                stats["time_max"] = epoch if stats["time_max"] is None else max(stats["time_max"], epoch)
            key = stratum_key_values(
                epoch, origin, label, org, stream,
                values[positions["event_time"]], values[positions["artifact_id"]])
            counts[key] += 1
    stats["strata"] = {"|".join(key): count for key, count in sorted(counts.items())}
    return counts, stats


def stable_allocation_order(key, salt):
    encoded = json.dumps(list(key), separators=(",", ":"), default=str)
    return int(hashlib.sha256(f"{salt}|{encoded}".encode()).hexdigest()[:16], 16)


def allocate_capped_strata(counts, total, max_stream_fraction, max_org_fraction,
                           max_time_fraction, salt):
    """Capped proportional integer allocation over org/time/stream strata.

    The heap allocates the next row to the stratum furthest below its upstream
    proportional share, while hard marginal caps prevent one organization,
    telemetry stream, or time bucket from dominating the pilot.  If those caps
    make the requested total impossible, the shortfall is returned unchanged
    rather than relaxing a cap.
    """
    counts = {key: int(count) for key, count in counts.items() if count > 0}
    allocation = {key: 0 for key in counts}
    if not counts or total <= 0:
        return allocation
    target = min(int(total), sum(counts.values()))
    stream_cap = max(1, int(total * max_stream_fraction))
    org_cap = max(1, int(total * max_org_fraction))
    time_cap = max(1, int(total * max_time_fraction))
    stream_used = Counter()
    org_used = Counter()
    time_used = Counter()
    heap = []
    for key in counts:
        tie = stable_allocation_order(key, salt)
        heapq.heappush(heap, (0.0, tie, key))
    assigned = 0
    while assigned < target and heap:
        _, tie, key = heapq.heappop(heap)
        if allocation[key] >= counts[key]:
            continue
        org = key[2]
        bucket = key[3]
        stream = key[4]
        if (stream_used[stream] >= stream_cap or org_used[org] >= org_cap
                or time_used[bucket] >= time_cap):
            continue
        allocation[key] += 1
        stream_used[stream] += 1
        org_used[org] += 1
        time_used[bucket] += 1
        assigned += 1
        if allocation[key] < counts[key]:
            heapq.heappush(heap, (allocation[key] / counts[key], tie, key))
    return allocation


def grouped_strata(counts):
    grouped = defaultdict(dict)
    for key, count in counts.items():
        grouped[(key[0], key[1])][key] = count
    return grouped


def selection_allocations(live_counts, incident_counts, max_rows=5000, incident_fraction=0.10,
                          malicious_fraction=0.08, suspicious_fraction=0.24,
                          max_stream_fraction=0.35, max_org_fraction=0.45,
                          max_time_fraction=0.35, salt="witfoo-v2.1.0-pilot"):
    """Compute capped proportional org/class/time/stream allocations."""
    live_grouped = grouped_strata(live_counts)
    incident_grouped = grouped_strata(incident_counts)
    incident_target = round(max_rows * incident_fraction) if incident_grouped else 0
    live_target = max_rows - incident_target
    malicious_target = round(live_target * malicious_fraction)
    suspicious_target = round(live_target * suspicious_fraction)
    benign_target = live_target - malicious_target - suspicious_target
    targets = {
        ("incident_lead", "malicious"): incident_target,
        ("live", "malicious"): malicious_target,
        ("live", "suspicious"): suspicious_target,
        ("live", "benign"): benign_target,
    }
    allocations = {}
    for key, target in targets.items():
        source = incident_grouped if key[0] == "incident_lead" else live_grouped
        if target and key in source:
            # Live labels are rare and arrive in a few bursts, so cap live
            # time buckets. Historical incident leads already provide the
            # only long time span; capping their months would invert rather
            # than preserve the upstream production-time distribution.
            time_cap = max_time_fraction if key[0] == "live" else 1.0
            allocations[key] = allocate_capped_strata(
                source[key], target, max_stream_fraction, max_org_fraction,
                time_cap, salt + "|" + "|".join(key))
        else:
            allocations[key] = {}
    selected = sum(sum(values.values()) for values in allocations.values())
    shortfall = max_rows - selected
    if shortfall > 0 and ("live", "benign") in live_grouped:
        allocations[("live", "benign")] = allocate_capped_strata(
            live_grouped[("live", "benign")], benign_target + shortfall,
            max_stream_fraction, max_org_fraction, max_time_fraction, salt + "|live|benign")
    flat = {}
    for allocation in allocations.values():
        flat.update(allocation)
    return flat, targets


def selection_priority(salt, key):
    material = json.dumps([list(key[0]), key[1]], separators=(",", ":"), ensure_ascii=True)
    return int(hashlib.sha256(f"{salt}|{material}".encode()).hexdigest()[:16], 16)


def record_from_batch(batch, index):
    return {
        name: batch.column(column_index)[index].as_py()
        for column_index, name in enumerate(SIGNAL_COLUMNS)
    }


def sort_and_dedupe_selected(selected):
    selected.sort(key=lambda item: (
        item[3].get("timestamp") if valid_epoch(item[3].get("timestamp")) else 0,
        item[3].get("org_id") or "",
        item[2] or "",
    ))
    deduped = []
    seen = set()
    for item in selected:
        identity = (item[3].get("origin"), item[2])
        if identity in seen:
            continue
        seen.add(identity)
        deduped.append(item)
    return deduped


def select_stratified_records(live_path, incident_path, allocations, salt, batch_size=50000):
    """Select lowest deterministic hash rows while decoding wide rows only once.

    Each stratum keeps a bounded heap of winning artifact candidates.  Only
    current winners are materialized as Python dictionaries; evicted candidates
    are discarded immediately.
    """
    heaps = {}
    rowmap = {}
    sequence = 0
    positions = {name: SIGNAL_COLUMNS.index(name) for name in COUNT_COLUMNS}
    for path in (Path(live_path), Path(incident_path)):
        if not path.exists():
            continue
        parquet = pq.ParquetFile(path)
        for batch in parquet.iter_batches(batch_size=batch_size, columns=SIGNAL_COLUMNS):
            columns = {name: batch.column(index).to_pylist()
                       for name, index in positions.items()}
            row_count = len(columns["artifact_id"])
            for index in range(row_count):
                sequence += 1
                timestamp = columns["timestamp"][index]
                origin = columns["origin"][index]
                org = columns["org_id"][index]
                stream = columns["stream_name"][index]
                artifact = columns["artifact_id"][index] or f"row-{sequence}"
                label = columns["label_binary"][index]
                key = stratum_key_values(
                    timestamp, origin, label, org, stream,
                    columns["event_time"][index], artifact)
                cap = allocations.get(key, 0)
                if not cap:
                    continue
                identity = (origin or "unknown", artifact)
                priority = selection_priority(salt, (key, artifact))
                entry = (-priority, identity, sequence)
                heap = heaps.setdefault(key, [])
                if len(heap) < cap:
                    heapq.heappush(heap, entry)
                    rowmap[identity] = record_from_batch(batch, index)
                elif priority < -heap[0][0]:
                    evicted = heapq.heapreplace(heap, entry)
                    rowmap.pop(evicted[1], None)
                    rowmap[identity] = record_from_batch(batch, index)
    selected = []
    missing = []
    for key, heap in heaps.items():
        for neg_priority, identity, _ in heap:
            record = rowmap.get(identity)
            if record is None:
                missing.append(identity)
                continue
            selected.append((key, -neg_priority, identity[1], record))
    if missing:
        raise ValueError(f"selected rows missing after stratified scan: {len(missing)}")
    return sort_and_dedupe_selected(selected)


def load_graph_incidents(path):
    """Map graph node ids to incident sets for conservative leakage grouping."""
    path = Path(path)
    if not path.exists():
        return {}
    table = pq.read_table(path, columns=["node_id", "attrs.incident_ids"])
    mapping = {}
    for node_id, incidents in zip(table.column("node_id").to_pylist(),
                                  table.column("incident_ids").to_pylist(), strict=True):
        if incidents:
            mapping[node_id] = tuple(sorted(incidents))
    return mapping


def graph_node_candidates(record):
    org = record.get("org_id") or ""
    values = []
    for value in (record.get("src_host"), record.get("dst_host"),
                  record.get("src_ip"), record.get("dst_ip")):
        if nonempty(value):
            values.extend((value.strip(), f"{org}/{value.strip()}"))
    if nonempty(record.get("username")):
        values.append(f"{org}/user:{record['username'].strip()}")
    return values


def leakage_group(record, graph_incidents=None):
    org = record.get("org_id") or "unknown"
    direct = sorted(str(item) for item in parse_json_array(record.get("incident_ids")))
    if direct:
        digest = sha256_text("|".join([org, *direct]))[:24]
        return f"witfoo:incident:{digest}", "incident"
    graph_matches = set()
    if graph_incidents:
        for candidate in graph_node_candidates(record):
            graph_matches.update(graph_incidents.get(candidate, ()))
    if graph_matches:
        digest = sha256_text("|".join([org, *sorted(graph_matches)]))[:24]
        return f"witfoo:graph-community:{digest}", "graph-community"
    epoch = record.get("timestamp") if valid_epoch(record.get("timestamp")) else 0
    entity = next((record.get(key) for key in ("src_host", "src_ip", "username", "dst_host", "dst_ip")
                   if nonempty(record.get(key))), "unattributed")
    bucket = time_bucket(epoch, record.get("origin"))
    material = "|".join((org, bucket, record.get("stream_name") or "unknown", entity))
    return "witfoo:burst:" + sha256_text(material)[:24], "org-time-entity-burst"


def assign_time_splits(items, validation_percent=15):
    """Assign newest leakage groups per organization/origin to validation."""
    partitions = defaultdict(lambda: defaultdict(list))
    for item in items:
        partition = (item["record"].get("org_id") or "unknown", item["record"].get("origin") or "unknown")
        partitions[partition][item["group"]].append(item)
    result = {}
    for partition, groups in partitions.items():
        if len(groups) < 2:
            for group in groups:
                result[group] = deterministic_split(group, validation_percent)
            continue
        stats = []
        total_rows = 0
        for group, members in groups.items():
            times = [member["epoch"] for member in members if valid_epoch(member["epoch"])]
            stats.append((max(times) if times else 0, group, len(members)))
            total_rows += len(members)
        target = max(1, round(total_rows * validation_percent / 100))
        assigned = 0
        validation_groups = set()
        for _, group, count in sorted(stats, reverse=True):
            if assigned >= target or len(validation_groups) >= len(groups) - 1:
                break
            # Indivisible incident/graph groups can be large. Do not add a
            # newer group when doing so moves further from the requested row
            # fraction than simply stopping at the older boundary.
            if validation_groups and abs(assigned + count - target) >= abs(assigned - target):
                break
            validation_groups.add(group)
            assigned += count
        for _, group, _ in stats:
            result[group] = "validation" if group in validation_groups else "train"
    return result


def assign_splits(items, validation_percent=15, split_mode="time", validation_org=None):
    if validation_org:
        return {item["group"]: ("validation" if item["record"].get("org_id") == validation_org else "train")
                for item in items}
    if split_mode == "group-hash":
        return {item["group"]: deterministic_split(item["group"], validation_percent) for item in items}
    if split_mode == "time":
        return assign_time_splits(items, validation_percent)
    raise ValueError(f"unknown split mode {split_mode!r}")


def witfoo_payload(record, epoch, max_message_chars):
    entities = host_or_ip_entities(record)
    rule_id, title = rule_identity(record)
    artifact = record.get("artifact_id") or sha256_text(json.dumps(record, sort_keys=True, default=str))[:32]
    # Do not expose the upstream timeuuid: it is both a row identifier and a
    # covert timestamp. A stable keyed-shape id is enough for dedupe/audit.
    external_id = "witfoo-" + sha256_text("witfoo-artifact|" + artifact)[:32]
    payload = canonical(
        external_id,
        iso_from_epoch(epoch),
        title,
        normalize_severity(record.get("severity")),
        entities,
        raw_evidence(record, max_message_chars),
    )
    payload["source"] = "witfoo"
    payload["rule"] = {"id": rule_id, "name": title}
    payload["metadata"] = prune_empty({
        "collector": "witfoo-precinct6",
        "product": record.get("product_name"),
        "vendor": record.get("vendor_name"),
    })
    return redact_org_markers(payload)


def ensure_files(cache):
    cache = Path(cache)
    for relative, expected_sha256 in FILES.items():
        path = cache / relative
        if path.exists() and hashlib.sha256(path.read_bytes()).hexdigest() == expected_sha256:
            continue
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_suffix(path.suffix + ".part")
        digest = hashlib.sha256()
        with urllib.request.urlopen(RESOLVE + relative, timeout=180) as response, temporary.open("wb") as handle:
            while chunk := response.read(1024 * 1024):
                digest.update(chunk)
                handle.write(chunk)
        if digest.hexdigest() != expected_sha256:
            temporary.unlink(missing_ok=True)
            raise ValueError(f"sha256 mismatch for {relative}: {digest.hexdigest()}")
        temporary.replace(path)
    return {relative: str(cache / relative) for relative in FILES}


def convert_selected_records(selected, state_bin, graph_incidents=None, max_message_chars=4096,
                             validation_percent=15, split_mode="time", validation_org=None):
    items = []
    for stratum, priority, artifact, record in selected:
        epoch, time_method = event_time(record)
        group, group_method = leakage_group(record, graph_incidents)
        items.append({
            "record": record,
            "stratum": stratum,
            "artifact": artifact,
            "epoch": epoch,
            "time_method": time_method,
            "group": group,
            "group_method": group_method,
        })
    split_by_group = assign_splits(items, validation_percent, split_mode, validation_org)
    rows = []
    label_stats = Counter()
    for item in items:
        record = item["record"]
        labels, weight = weak_labels(record)
        if not labels:
            label_stats["rows_without_labels"] += 1
            continue
        payload = witfoo_payload(record, item["epoch"], max_message_chars)
        split = split_by_group[item["group"]]
        family = re.sub(r"[^a-z0-9_.-]+", "_", (record.get("stream_name") or "unknown").casefold())
        rows.append(Row(
            DATASET,
            family,
            iso_from_epoch(item["epoch"]),
            "witfoo",
            payload,
            labels,
            scene=item["group"],
            split=split,
            weight=weight,
        ))
        label_stats[f"labels_{record.get('origin')}_{record.get('label_binary')}"] += 1
        if "severity" not in labels:
            label_stats["severity_missing"] += 1
        if "attack_tactic" not in labels:
            label_stats["attack_tactic_missing"] += 1
    questions = systemone_questions()
    rendered = render_native_rows(rows, Path(state_bin))
    converted = rows_to_systemone(rows, rendered, questions)
    if len(converted) != len(rows):
        raise ValueError(f"conversion dropped rows: {len(rows)} inputs, {len(converted)} outputs")
    for output, source_row, item in zip(converted, rows, items, strict=True):
        record = item["record"]
        output["provenance"]["witfoo"] = {
            "upstream_repo": REPO_ID,
            "upstream_revision": REVISION_COMMIT,
            "upstream_tag": REVISION_TAG,
            "artifact_sha256": sha256_text(item["artifact"]),
            "org_id": record.get("org_id"),
            "origin": record.get("origin"),
            "weak_label": record.get("label_binary"),
            "label_weight": source_row.weight,
            "label_definition": "automated_precinct_correlation_not_analyst_truth",
            "stratum": "|".join(item["stratum"]),
            "time_method": item["time_method"],
            "group_method": item["group_method"],
        }
    return converted, dict(label_stats), items


def percentile(sorted_values, fraction):
    if not sorted_values:
        return None
    return sorted_values[min(len(sorted_values) - 1, int((len(sorted_values) - 1) * fraction))]


def token_statistics(rows, tokenizer_path):
    from tokenizers import Tokenizer

    from systemone.common import Question, hypotheses, render_state

    tokenizer = Tokenizer.from_file(str(tokenizer_path))
    state_counts = []
    for row in rows:
        state_counts.append(len(tokenizer.encode(render_state(row["state"]), add_special_tokens=False).ids))
    hypothesis_counts = []
    for question in rows[0]["questions"].values() if rows else []:
        texts, _ = hypotheses(Question(**question))
        hypothesis_counts.extend(
            len(tokenizer.encode(text, add_special_tokens=False).ids) for text in texts)
    ordered = sorted(state_counts)
    return {
        "tokenizer": "systemonedev/kenning-large-v0.6 tokenizer.json",
        "state_tokens": {
            "min": ordered[0] if ordered else 0,
            "p50": percentile(ordered, 0.50),
            "p90": percentile(ordered, 0.90),
            "p95": percentile(ordered, 0.95),
            "p99": percentile(ordered, 0.99),
            "max": ordered[-1] if ordered else 0,
            "mean": round(sum(ordered) / len(ordered), 1) if ordered else 0,
        },
        "hypothesis_tokens_max": max(hypothesis_counts) if hypothesis_counts else 0,
    }


def counter_json(counter):
    return dict(sorted(counter.items()))


def scan_stats_json(stats):
    return {
        "rows": stats["rows"],
        "labels": counter_json(stats["labels"]),
        "organizations": counter_json(stats["organizations"]),
        "org_labels": counter_json(stats["org_labels"]),
        "time_min": iso_from_epoch(stats["time_min"]) if stats["time_min"] else None,
        "time_max": iso_from_epoch(stats["time_max"]) if stats["time_max"] else None,
        "strata_count": len(stats["strata"]),
    }


def build_witfoo_systemone(cache, state_bin, max_rows=5000, incident_fraction=0.10,
                           malicious_fraction=0.08, suspicious_fraction=0.24,
                           max_stream_fraction=0.35, max_org_fraction=0.45,
                           max_time_fraction=0.35,
                           max_message_chars=4096, validation_percent=15,
                           split_mode="time", validation_org=None,
                           salt="witfoo-v2.1.0-pilot", tokenizer_path=None):
    paths = ensure_files(cache)
    live_counts, live_scan = scan_signal_counts(paths[LIVE_TABLE])
    incident_counts, incident_scan = scan_signal_counts(paths[INCIDENT_TABLE])
    allocations, targets = selection_allocations(
        live_counts, incident_counts, max_rows=max_rows, incident_fraction=incident_fraction,
        malicious_fraction=malicious_fraction, suspicious_fraction=suspicious_fraction,
        max_stream_fraction=max_stream_fraction, max_org_fraction=max_org_fraction,
        max_time_fraction=max_time_fraction, salt=salt)
    selected = select_stratified_records(paths[LIVE_TABLE], paths[INCIDENT_TABLE], allocations, salt)
    graph_incidents = load_graph_incidents(paths[GRAPH_NODES_TABLE])
    rows, label_stats, items = convert_selected_records(
        selected,
        state_bin,
        graph_incidents=graph_incidents,
        max_message_chars=max_message_chars,
        validation_percent=validation_percent,
        split_mode=split_mode,
        validation_org=validation_org,
    )
    selected_counts = Counter()
    org_counts = Counter()
    time_buckets = Counter()
    group_methods = Counter()
    stream_counts = Counter()
    time_counts = Counter()
    weights = Counter()
    for stratum, _, _, record in selected:
        selected_counts[f"{record.get('origin')}|{record.get('label_binary')}"] += 1
        org_counts[f"{record.get('org_id')}|{record.get('origin')}|{record.get('label_binary')}"] += 1
        stream_counts[f"{record.get('origin')}|{record.get('label_binary')}|{record.get('stream_name') or 'unknown'}"] += 1
        time_counts[f"{stratum[0]}|{stratum[1]}|{stratum[3]}"] += 1
        time_buckets["|".join(stratum)] += 1
    for item in items:
        group_methods[item["group_method"]] += 1
    for row in rows:
        weights[str(row.get("weight", 1.0))] += 1
    stats = row_stats(rows)
    stats.update({
        "label_rows": label_stats,
        "row_weights": counter_json(weights),
        "selected_by_origin_label": counter_json(selected_counts),
        "selected_by_org_origin_label": counter_json(org_counts),
        "selected_by_stream_origin_label": counter_json(stream_counts),
        "selected_by_time_origin_label": counter_json(time_counts),
        "selected_time_strata": len(time_buckets),
        "group_methods": counter_json(group_methods),
    })
    if tokenizer_path:
        stats["token_statistics"] = token_statistics(rows, tokenizer_path)
    report = {
        "source": {
            "repo_id": REPO_ID,
            "tag": REVISION_TAG,
            "tag_commit": REVISION_COMMIT,
            "main_at_inspection": MAIN_REVISION_AT_INSPECTION,
            "parquet_convert_at_inspection": PARQUET_CONVERT_REVISION_AT_INSPECTION,
            "license": "Apache-2.0",
            "file_sha256": FILES,
        },
        "upstream_scan": {
            "live": scan_stats_json(live_scan),
            "incident_leads": scan_stats_json(incident_scan),
        },
        "selection": {
            "max_rows": max_rows,
            "incident_fraction": incident_fraction,
            "live_malicious_fraction": malicious_fraction,
            "live_suspicious_fraction": suspicious_fraction,
            "max_stream_fraction": max_stream_fraction,
            "max_org_fraction": max_org_fraction,
            "max_time_fraction": max_time_fraction,
            "time_cap_scope": "live_rows_only",
            "class_targets": {"|".join(key): value for key, value in targets.items()},
            "allocated_strata": len(allocations),
            "allocated_rows": sum(allocations.values()),
            "selected_rows": len(selected),
            "salt_sha256_16": sha256_text(salt)[:16],
        },
        "conversion": {
            "max_message_chars": max_message_chars,
            "validation_percent": validation_percent,
            "split_mode": split_mode,
            "validation_org": validation_org,
            "stripped_upstream_fields": sorted(ANSWER_LEAKING_FIELDS),
            "tenant_identifier_redaction": "ORG-\\d{4} -> <org>",
            "label_policy": {
                "|".join(key): value for key, value in LABEL_POLICY.items()
            },
        },
        "rows": stats,
    }
    return rows, report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    build = sub.add_parser("build", help="build a capped WitFoo SystemOne pilot")
    build.add_argument("--cache", type=Path, default=Path("target/witfoo-prototype/cache/v2.1.0"))
    build.add_argument("--out", type=Path, required=True)
    build.add_argument("--report", type=Path, required=True)
    build.add_argument("--state-bin", type=Path,
                       default=Path("target/scene1-native/release/scene1-state"))
    build.add_argument("--max-rows", type=int, default=5000)
    build.add_argument("--incident-fraction", type=float, default=0.10)
    build.add_argument("--live-malicious-fraction", type=float, default=0.08)
    build.add_argument("--live-suspicious-fraction", type=float, default=0.24)
    build.add_argument("--max-stream-fraction", type=float, default=0.35)
    build.add_argument("--max-org-fraction", type=float, default=0.45)
    build.add_argument("--max-time-fraction", type=float, default=0.35)
    build.add_argument("--max-message-chars", type=int, default=4096)
    build.add_argument("--validation-percent", type=int, default=15)
    build.add_argument("--split-mode", choices=("time", "group-hash"), default="time")
    build.add_argument("--validation-org")
    build.add_argument("--salt", default="witfoo-v2.1.0-pilot")
    build.add_argument("--tokenizer", type=Path,
                       help="optional tokenizer.json for rendered-state token statistics")
    args = parser.parse_args()
    if args.command == "build":
        if not 0 <= args.incident_fraction < 1:
            parser.error("--incident-fraction must be in [0, 1)")
        if not 0 <= args.live_malicious_fraction < 1 or not 0 <= args.live_suspicious_fraction < 1:
            parser.error("live class fractions must be in [0, 1)")
        if args.live_malicious_fraction + args.live_suspicious_fraction >= 1:
            parser.error("live malicious+suspicious fractions must leave benign mass")
        if not 0 < args.max_stream_fraction <= 1:
            parser.error("--max-stream-fraction must be in (0, 1]")
        if not 0 < args.max_org_fraction <= 1 or not 0 < args.max_time_fraction <= 1:
            parser.error("org/time fraction caps must be in (0, 1]")
        rows, report = build_witfoo_systemone(
            args.cache,
            args.state_bin,
            max_rows=args.max_rows,
            incident_fraction=args.incident_fraction,
            malicious_fraction=args.live_malicious_fraction,
            suspicious_fraction=args.live_suspicious_fraction,
            max_stream_fraction=args.max_stream_fraction,
            max_org_fraction=args.max_org_fraction,
            max_time_fraction=args.max_time_fraction,
            max_message_chars=args.max_message_chars,
            validation_percent=args.validation_percent,
            split_mode=args.split_mode,
            validation_org=args.validation_org,
            salt=args.salt,
            tokenizer_path=args.tokenizer,
        )
        write_rows(args.out, rows)
        output_sha256 = hashlib.sha256(args.out.read_bytes()).hexdigest()
        report["output"] = {
            "path": str(args.out),
            "rows": len(rows),
            "sha256": output_sha256,
        }
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(json.dumps({"rows": len(rows), "output_sha256": output_sha256,
                          "report": str(args.report)}, indent=2))


if __name__ == "__main__":
    main()
