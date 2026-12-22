"""Microsoft GUIDE incident conversion for SystemOne training rows.

GUIDE rows are evidence rows, not incidents.  This module aggregates the
upstream train evidence stream into bounded incident summaries, removes
outcome/remediation/split fields from model inputs, and assigns validation by
organization so tenant-specific incident correlations cannot straddle splits.

The converter is deliberately conservative about semantics: GUIDE supervises
verdict/maliciousness only.  It does not invent severity, human-review,
prompt-injection, context-needs, or MITRE-tactic targets that the upstream
labels do not measure.
"""
import csv
import hashlib
import io
import json
import zipfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from build_data import Row, canonical
from contract import dumps

GUIDE_DATASET = "microsoft-guide"
GUIDE_NAME = "Microsoft Security Incident Prediction (GUIDE)"
GUIDE_URL = "https://www.kaggle.com/datasets/Microsoft/microsoft-security-incident-prediction"
GUIDE_DOWNLOAD_URL = "https://www.kaggle.com/api/v1/datasets/download/Microsoft/microsoft-security-incident-prediction"
GUIDE_LICENSE = "CDLA-Permissive-2.0"
GUIDE_LICENSE_URL = "https://cdla.dev/permissive-2-0/"
GUIDE_ZIP_SHA256 = "23ea64ee8f950c77142935064b3e515f3be1e17120bc229233d932ed4a079ed3"
GUIDE_RETRIEVED_AT = "2026-12-22"
# Absolute upstream timestamps are privacy-noised and can act as incident
# fingerprints.  The model input keeps only relative offsets/spans; this fixed
# anchor makes that representation explicit.
GUIDE_TIME_ANCHOR = "1970-01-01T00:00:00+00:00"
GUIDE_CITATION = (
    "Scott Freitas, Jovan Kalajdjieski, Amir Gharib, and Robert McCann. "
    "AI-Driven Guided Response for Security Operation Centers with Microsoft "
    "Copilot for Security. Companion Proceedings of the ACM on Web Conference "
    "2025, pp. 191-200. https://doi.org/10.1145/3701716.3715209"
)

# Dominant values verified against the upstream train split.  Each occurs at or
# near 100% on rows whose EntityType makes the field irrelevant.  Low numeric
# IDs such as 0/1 are not treated as sentinels because the upstream schema does
# not establish them as missing-value placeholders.
GUIDE_SENTINELS = {
    "DeviceId": "98799",
    "Sha256": "138268",
    "IpAddress": "360606",
    "Url": "160396",
    "AccountSid": "441377",
    "AccountUpn": "673934",
    "AccountObjectId": "425863",
    "AccountName": "453297",
    "DeviceName": "153085",
    "NetworkMessageId": "529644",
    "RegistryKey": "1631",
    "RegistryValueName": "635",
    "RegistryValueData": "860",
    "ApplicationId": "2251",
    "ApplicationName": "3421",
    "OAuthApplicationId": "881",
    "FileName": "289573",
    "FolderPath": "117668",
    "ResourceIdName": "3586",
    "OSFamily": "5",
    "OSVersion": "66",
    "CountryCode": "242",
    "State": "1445",
    "City": "10630",
}

# Opaque entity identifiers are re-keyed incident-locally.  This preserves
# equality structure inside one incident without training the model to memorize
# upstream random IDs across incidents.
GUIDE_LOCAL_ID_FIELDS = {
    "DeviceId": "device",
    "Sha256": "sha",
    "IpAddress": "ip",
    "Url": "url",
    "AccountSid": "sid",
    "AccountUpn": "upn",
    "AccountObjectId": "entra-account",
    "AccountName": "account",
    "DeviceName": "host",
    "NetworkMessageId": "message",
    "EmailClusterId": "mail-cluster",
    "RegistryKey": "registry-key",
    "RegistryValueName": "registry-value",
    "RegistryValueData": "registry-data",
    "ApplicationId": "app",
    "ApplicationName": "app-name",
    "OAuthApplicationId": "oauth-app",
    "FileName": "file",
    "FolderPath": "folder",
    "ResourceIdName": "resource",
}

GUIDE_CATEGORICAL_FIELDS = {
    "ThreatFamily": "threat_family",
    "ResourceType": "resource_type",
    "Roles": "roles",
    "OSFamily": "os_family_id",
    "OSVersion": "os_version_id",
    "AntispamDirection": "antispam_direction",
    "SuspicionLevel": "suspicion_level",
    "LastVerdict": "last_verdict",
    "CountryCode": "country_code_id",
    "State": "state_id",
    "City": "city_id",
}

GUIDE_FIELD_LABELS = {
    "DeviceId": "device_id",
    "Sha256": "sha256_id",
    "IpAddress": "ip_id",
    "Url": "url_id",
    "AccountSid": "account_sid_id",
    "AccountUpn": "account_upn_id",
    "AccountObjectId": "account_object_id",
    "AccountName": "account_name_id",
    "DeviceName": "device_name_id",
    "NetworkMessageId": "network_message_id",
    "EmailClusterId": "email_cluster_id",
    "RegistryKey": "registry_key_id",
    "RegistryValueName": "registry_value_name_id",
    "RegistryValueData": "registry_value_data_id",
    "ApplicationId": "application_id",
    "ApplicationName": "application_name_id",
    "OAuthApplicationId": "oauth_application_id",
    "FileName": "file_name_id",
    "FolderPath": "folder_path_id",
    "ResourceIdName": "resource_id",
}

# Preferred fields for the identity of the EntityType itself.  Other surviving
# fields remain as supporting attributes.  Entity types without a public
# identifier column (for example CloudLogonRequest) are counted structurally
# but are not assigned an artificial identity.
GUIDE_PRIMARY_ENTITY_FIELDS = {
    "Ip": ("IpAddress",),
    "Url": ("Url",),
    "User": ("AccountUpn", "AccountObjectId", "AccountSid", "AccountName"),
    "Mailbox": ("AccountUpn", "AccountObjectId", "AccountSid", "AccountName"),
    "SecurityGroup": ("AccountUpn", "AccountObjectId", "AccountSid", "AccountName"),
    "Machine": ("DeviceName", "DeviceId"),
    "IoTDevice": ("DeviceName", "DeviceId"),
    "File": ("Sha256", "FileName"),
    "Process": ("FileName", "Sha256"),
    "MailMessage": ("NetworkMessageId", "AccountUpn"),
    "MailCluster": ("EmailClusterId",),
    "CloudApplication": ("ApplicationId", "ApplicationName"),
    "OAuthApplication": ("OAuthApplicationId", "ApplicationId", "ApplicationName"),
    "RegistryKey": ("RegistryKey",),
    "RegistryValue": ("RegistryValueName", "RegistryKey"),
    "AzureResource": ("ResourceIdName",),
    "AmazonResource": ("ResourceIdName",),
    "GoogleCloudResource": ("ResourceIdName",),
    "Blob": ("ResourceIdName",),
    "BlobContainer": ("ResourceIdName",),
    "Container": ("ResourceIdName",),
    "ContainerImage": ("ResourceIdName",),
    "ContainerRegistry": ("ResourceIdName",),
    "KubernetesCluster": ("ResourceIdName",),
    "KubernetesNamespace": ("ResourceIdName",),
    "KubernetesPod": ("ResourceIdName",),
}

# Upstream fields that must never appear in model input.  Identifier columns are
# also excluded because incident-level aggregation makes them semantically
# useless and tenant/incident memorization harmful.  Organization, incident, and
# alert IDs are retained only in row provenance/group keys.
GUIDE_NEVER_INPUT_FIELDS = {
    "Id",
    "OrgId",
    "IncidentId",
    "AlertId",
    "IncidentGrade",
    "ActionGrouped",
    "ActionGranular",
    "Usage",
    "QueueRank",
    "Rank",
}

GUIDE_ANALYSIS_FIELDS = {"SuspicionLevel", "LastVerdict"}

GUIDE_REQUIRED_COLUMNS = {
    "Id", "OrgId", "IncidentId", "AlertId", "Timestamp", "DetectorId", "AlertTitle",
    "Category", "MitreTechniques", "IncidentGrade", "ActionGrouped", "ActionGranular",
    "EntityType", "EvidenceRole", *GUIDE_LOCAL_ID_FIELDS, *GUIDE_CATEGORICAL_FIELDS,
}


def stable_hash(text):
    return hashlib.sha256(text.encode()).hexdigest()


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def incident_key(org_id, incident_id):
    return f"{org_id}:{incident_id}"


def selection_digest(key):
    return stable_hash("guide-incident-sample-v1:" + key)


def selected_incident(key, sample_modulus):
    if sample_modulus <= 1:
        return True
    return int(selection_digest(key)[:12], 16) % sample_modulus == 0


def org_split(org_id, validation_percent=15):
    digest = stable_hash("guide-org-split-v1:" + str(org_id))
    return "validation" if int(digest[:8], 16) % 100 < validation_percent else "train"


def clean_guide_value(field, value, sentinel_counts=None):
    if value is None or value == "":
        return None
    if GUIDE_SENTINELS.get(field) == value:
        if sentinel_counts is not None:
            sentinel_counts[field] += 1
        return None
    return value


def local_identifier(field, value, local_ids):
    key = (field, value)
    if key not in local_ids:
        prefix = GUIDE_LOCAL_ID_FIELDS[field]
        local_ids[key] = f"{prefix}-{len(local_ids) + 1}"
    return local_ids[key]


def guide_verdict_targets(grade):
    """Map customer incident grades onto the 1triage verdict ontology.

    The distributions are ontology-bridging weak supervision, not measured
    customer confidence.  TP is predominantly malicious.  BP is non-malicious
    but security-relevant activity, which is closest to benign authorized
    activity in the 1triage ontology while retaining some false-positive mass
    because upstream BP does not prove organizational authorization.  FP is
    predominantly a detection artifact.  BP is never mapped to malicious.
    """
    if grade == "TruePositive":
        return {
            "verdict": {"malicious": 0.9, "suspicious": 0.1},
            "is_malicious": 0.9,
        }
    if grade == "BenignPositive":
        return {
            "verdict": {"benign_authorized": 0.8, "false_positive": 0.2},
            "is_malicious": 0.05,
        }
    if grade == "FalsePositive":
        return {
            "verdict": {"false_positive": 0.9, "benign_authorized": 0.1},
            "is_malicious": 0.02,
        }
    return {}


def empty_incident(org_id, incident_id):
    return {
        "org_id": org_id,
        "incident_id": incident_id,
        "rows": 0,
        "grades": Counter(),
        "action_rows": 0,
        "min_time": None,
        "max_time": None,
        "alerts": {},
        "categories": Counter(),
        "entity_types": Counter(),
        "evidence_roles": Counter(),
        "detectors": Counter(),
        "titles": Counter(),
        "techniques": Counter(),
        "suspicion_levels": Counter(),
        "last_verdicts": Counter(),
        "sentinel_values": Counter(),
        "local_ids": {},
    }


def empty_alert(alert_id):
    return {
        "alert_id": alert_id,
        "rows": 0,
        "first_time": None,
        "last_time": None,
        "detectors": Counter(),
        "titles": Counter(),
        "categories": Counter(),
        "techniques": Counter(),
        "entity_types": Counter(),
        "evidence_roles": Counter(),
        "suspicion_levels": Counter(),
        "last_verdicts": Counter(),
        "entities": [],
        "entity_keys": set(),
        "deduplicated_rows": 0,
        "omitted_entities": 0,
    }


def parse_timestamp(value):
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return parsed.replace(tzinfo=parsed.tzinfo or timezone.utc).astimezone(timezone.utc)
    except (TypeError, ValueError):
        return None


def update_time(container, timestamp):
    if timestamp is None:
        return
    if container["first_time"] is None or timestamp < container["first_time"]:
        container["first_time"] = timestamp
    if container["last_time"] is None or timestamp > container["last_time"]:
        container["last_time"] = timestamp


def update_incident_time(incident, timestamp):
    if timestamp is None:
        return
    if incident["min_time"] is None or timestamp < incident["min_time"]:
        incident["min_time"] = timestamp
    if incident["max_time"] is None or timestamp > incident["max_time"]:
        incident["max_time"] = timestamp


def split_techniques(value):
    if not value:
        return []
    output = []
    for item in value.split(";"):
        item = item.strip()
        if item and item not in output:
            output.append(item)
    return output


def modal(counter):
    if not counter:
        return None
    return sorted(counter.items(), key=lambda item: (-item[1], str(item[0])))[0][0]


def normalize_categorical_value(value):
    """Collapse redacted free-text placeholders without treating them as missing."""
    if value.startswith("DomainPII_"):
        return "redacted-domain-pii"
    return value


def extract_evidence_attributes(row, local_ids, sentinel_counts, include_analysis_verdicts=True):
    original = {}
    attributes = {}
    for field, prefix in GUIDE_LOCAL_ID_FIELDS.items():
        value = clean_guide_value(field, row.get(field), sentinel_counts)
        if value is None:
            continue
        original[field] = value
        attributes[GUIDE_FIELD_LABELS[field]] = local_identifier(field, value, local_ids)
    for field, label in GUIDE_CATEGORICAL_FIELDS.items():
        if not include_analysis_verdicts and field in GUIDE_ANALYSIS_FIELDS:
            continue
        value = clean_guide_value(field, row.get(field), sentinel_counts)
        if value is None:
            continue
        original[field] = value
        attributes[label] = normalize_categorical_value(value)
    return original, attributes


def primary_entity(entity_type, original, local_ids):
    for field in GUIDE_PRIMARY_ENTITY_FIELDS.get(entity_type, ()):
        value = original.get(field)
        if value is not None:
            return field, local_identifier(field, value, local_ids)
    return None, None


def update_incident(incident, row, max_entities_retained_per_alert=32, include_analysis_verdicts=True):
    incident["rows"] += 1
    grade = row.get("IncidentGrade") or ""
    if grade:
        incident["grades"][grade] += 1
    if row.get("ActionGrouped") or row.get("ActionGranular"):
        # Counted only as an upstream sparsity statistic.  It is never copied
        # into model input or targets because it is post-decision behavior.
        incident["action_rows"] += 1

    timestamp = parse_timestamp(row.get("Timestamp"))
    update_incident_time(incident, timestamp)
    category = row.get("Category") or "unknown"
    entity_type = row.get("EntityType") or "unknown"
    evidence_role = row.get("EvidenceRole") or "unknown"
    detector = row.get("DetectorId") or "unknown"
    title = row.get("AlertTitle") or "unknown"
    techniques = split_techniques(row.get("MitreTechniques"))
    incident["categories"][category] += 1
    incident["entity_types"][entity_type] += 1
    incident["evidence_roles"][evidence_role] += 1
    incident["detectors"][detector] += 1
    incident["titles"][title] += 1
    incident["techniques"].update(techniques)

    alert_id = row.get("AlertId") or "missing-alert"
    alert = incident["alerts"].setdefault(alert_id, empty_alert(alert_id))
    alert["rows"] += 1
    update_time(alert, timestamp)
    alert["detectors"][detector] += 1
    alert["titles"][title] += 1
    alert["categories"][category] += 1
    alert["techniques"].update(techniques)
    alert["entity_types"][entity_type] += 1
    alert["evidence_roles"][evidence_role] += 1

    if include_analysis_verdicts:
        if row.get("SuspicionLevel"):
            incident["suspicion_levels"][row["SuspicionLevel"]] += 1
            alert["suspicion_levels"][row["SuspicionLevel"]] += 1
        if row.get("LastVerdict"):
            incident["last_verdicts"][row["LastVerdict"]] += 1
            alert["last_verdicts"][row["LastVerdict"]] += 1

    original, attributes = extract_evidence_attributes(
        row, incident["local_ids"], incident["sentinel_values"], include_analysis_verdicts)
    primary_field, primary = primary_entity(entity_type, original, incident["local_ids"])
    key_material = (
        entity_type,
        evidence_role,
        primary or "",
        tuple(sorted(attributes.items())),
    )
    key = json.dumps(key_material, sort_keys=True, separators=(",", ":"))
    if key in alert["entity_keys"]:
        alert["deduplicated_rows"] += 1
        return
    alert["entity_keys"].add(key)
    if len(alert["entities"]) >= max_entities_retained_per_alert:
        alert["omitted_entities"] += 1
        return
    entry = {"type": entity_type, "role": evidence_role}
    if primary:
        entry["entity"] = primary
    supporting = dict(attributes)
    if primary_field in GUIDE_FIELD_LABELS:
        supporting.pop(GUIDE_FIELD_LABELS[primary_field], None)
    if supporting:
        entry["fields"] = supporting
    alert["entities"].append(entry)


def iter_guide_csv_values(zip_path, member="GUIDE_Train.csv"):
    """Yield `(header, values)` while avoiding per-row dict construction.

    Most upstream rows are rejected by deterministic incident sampling.  Keeping
    them as csv.reader values until after that decision materially reduces scan
    cost on the multi-million-row train file.
    """
    with zipfile.ZipFile(zip_path) as archive, archive.open(member) as raw:
        text = io.TextIOWrapper(raw, encoding="utf-8", newline="")
        reader = csv.reader(text)
        header = next(reader)
        for values in reader:
            yield header, values


def as_datetime(value):
    if isinstance(value, datetime):
        return value
    return datetime.fromisoformat(value)


def seconds_between(first, last):
    if not first or not last:
        return 0
    try:
        start = as_datetime(first)
        end = as_datetime(last)
        return max(0, int((end - start).total_seconds()))
    except (TypeError, ValueError):
        return 0


def sorted_counter(counter, limit=None):
    items = sorted(counter.items(), key=lambda item: (-item[1], str(item[0])))
    if limit:
        items = items[:limit]
    return dict(items)


def entity_representation_key(entity):
    role_rank = {"Impacted": 0, "Related": 1}.get(entity.get("role"), 2)
    return (
        role_rank,
        0 if entity.get("entity") else 1,
        str(entity.get("type", "")),
        str(entity.get("entity", "")),
        json.dumps(entity.get("fields", {}), sort_keys=True, separators=(",", ":")),
    )


def finalize_alert(alert, incident_start, max_entities_per_alert):
    first_offset = 0
    if incident_start and alert["first_time"]:
        first_offset = seconds_between(incident_start, alert["first_time"])
    retained = sorted(alert["entities"], key=entity_representation_key)
    entities = retained[:max_entities_per_alert]
    output = {
        "detector_id": "detector-" + str(modal(alert["detectors"]) or "unknown"),
        "alert_title_id": "title-" + str(modal(alert["titles"]) or "unknown"),
        "category": modal(alert["categories"]) or "unknown",
        "evidence_rows": alert["rows"],
        "unique_evidence_rows": len(alert["entity_keys"]),
        "duplicate_evidence_rows_removed": alert["deduplicated_rows"],
        "entities_retained_before_representation_cap": len(retained),
        "entities_represented": len(entities),
        "first_evidence_offset_seconds": first_offset,
        "evidence_span_seconds": seconds_between(alert["first_time"], alert["last_time"]),
        "entity_types": sorted_counter(alert["entity_types"]),
        "evidence_roles": sorted_counter(alert["evidence_roles"]),
        "entities": entities,
    }
    techniques = sorted(alert["techniques"])
    if techniques:
        output["mitre_techniques"] = techniques[:12]
        if len(techniques) > 12:
            output["mitre_techniques_omitted"] = len(techniques) - 12
    if alert["suspicion_levels"]:
        output["suspicion_levels"] = sorted_counter(alert["suspicion_levels"])
    if alert["last_verdicts"]:
        output["automated_last_verdicts"] = sorted_counter(alert["last_verdicts"])
    if alert["omitted_entities"]:
        output["entities_omitted_by_retention_cap"] = alert["omitted_entities"]
    representation_omitted = len(retained) - len(entities)
    if representation_omitted:
        output["entities_omitted_by_representation_cap"] = representation_omitted
        output["entity_cap"] = max_entities_per_alert
    omitted_entities = len(alert["entity_keys"]) - len(entities)
    if omitted_entities:
        output["entities_omitted_by_cap"] = omitted_entities
    return output


def shared_entities(incident, cap=20):
    appearances = {}
    for alert_index, alert in enumerate(incident["alerts"].values()):
        seen_in_alert = set()
        for entity in alert["entities"]:
            value = entity.get("entity")
            if not value or value in seen_in_alert:
                continue
            seen_in_alert.add(value)
            item = appearances.setdefault(value, {
                "entity": value,
                "type": entity["type"],
                "alerts": set(),
                "roles": Counter(),
            })
            item["alerts"].add(alert_index)
            item["roles"][entity["role"]] += 1
    shared = []
    for item in appearances.values():
        if len(item["alerts"]) < 2:
            continue
        roles = sorted_counter(item["roles"])
        shared.append({
            "entity": item["entity"],
            "type": item["type"],
            "alert_count": len(item["alerts"]),
            "roles": roles,
        })
    shared.sort(key=lambda item: (-item["alert_count"], item["entity"]))
    return shared[:cap], len(shared)


def incident_grade(incident):
    grades = {grade: count for grade, count in incident["grades"].items() if grade}
    if len(grades) != 1:
        return None, len(grades) > 1
    return next(iter(grades)), False


def guide_incident_payload(incident, max_alerts=10, max_entities_per_alert=8,
                           include_analysis_verdicts=True, shared_entity_cap=20):
    alerts = sorted(
        incident["alerts"].values(),
        key=lambda alert: (alert["first_time"] or "", modal(alert["detectors"]) or "",
                           modal(alert["titles"]) or "", alert["alert_id"]),
    )
    included = alerts[:max_alerts]
    alert_summaries = [
        finalize_alert(alert, incident["min_time"], max_entities_per_alert)
        for alert in included
    ]
    shared, shared_total = shared_entities(incident, cap=shared_entity_cap)
    detector_counts = Counter(
        "detector-" + str(modal(alert["detectors"]) or "unknown") for alert in alerts)
    title_counts = Counter(
        "title-" + str(modal(alert["titles"]) or "unknown") for alert in alerts)
    techniques = sorted(incident["techniques"])
    summary = {
        "schema": "guide-incident-summary/v2",
        "source": "Microsoft Defender XDR anonymized incident metadata",
        "entity_identifier_meaning": "incident-local opaque placeholders; equality matters, literal values do not",
        "triage_time_boundary": "detection and evidence metadata only; outcome, remediation, queue, split, organization, incident, alert identifiers, and absolute timestamps removed",
        "evidence_rows_total": incident["rows"],
        "alerts_total": len(alerts),
        "alerts_included": len(included),
        "alerts_omitted_by_cap": max(0, len(alerts) - len(included)),
        "incident_span_seconds": seconds_between(incident["min_time"], incident["max_time"]),
        "timestamp_representation": "relative offsets/spans only; absolute privacy-noised timestamps and calendar-derived features omitted",
        "distinct_detectors": len(incident["detectors"]),
        "distinct_alert_titles": len(incident["titles"]),
        "distinct_entity_types": len(incident["entity_types"]),
        "distinct_mitre_techniques": len(techniques),
        "alert_title_counts": sorted_counter(title_counts, 8),
        "detector_counts": sorted_counter(detector_counts, 8),
        "categories": sorted_counter(incident["categories"], 10),
        "entity_types": sorted_counter(incident["entity_types"], 12),
        "evidence_roles": sorted_counter(incident["evidence_roles"]),
        "shared_entities": shared,
        "shared_entities_total": shared_total,
    }
    if len(techniques) > 12:
        summary["mitre_techniques"] = techniques[:12]
        summary["mitre_techniques_omitted"] = len(techniques) - 12
    elif techniques:
        summary["mitre_techniques"] = techniques
    if include_analysis_verdicts:
        if incident["suspicion_levels"]:
            summary["suspicion_levels"] = sorted_counter(incident["suspicion_levels"])
        if incident["last_verdicts"]:
            summary["automated_last_verdicts"] = sorted_counter(incident["last_verdicts"])
    return {
        "summary": summary,
        "evidence_alerts": alert_summaries,
    }


def compact_json_bytes(value):
    return len(json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode("utf-8"))


def representation_ladder(max_alerts, max_entities_per_alert):
    candidates = [
        (max_alerts, max_entities_per_alert, 20),
        (min(8, max_alerts), min(6, max_entities_per_alert), 20),
        (min(6, max_alerts), min(4, max_entities_per_alert), 16),
        (min(4, max_alerts), min(3, max_entities_per_alert), 12),
        (min(2, max_alerts), min(2, max_entities_per_alert), 8),
        (min(1, max_alerts), min(1, max_entities_per_alert), 4),
        (0, 0, 0),
    ]
    output = []
    for candidate in candidates:
        if candidate not in output:
            output.append(candidate)
    return output


def fit_guide_incident_payload(incident, max_alerts=10, max_entities_per_alert=8,
                               include_analysis_verdicts=True, raw_budget_bytes=5120):
    """Fit the derived incident payload beneath the production state budget.

    The Rust state renderer omits an over-budget raw payload wholesale.  This
    ladder instead trades detail down deterministically, preserving at least the
    incident-level aggregate representation for unusually large incidents.
    """
    chosen = None
    for alert_cap, entity_cap, shared_cap in representation_ladder(max_alerts, max_entities_per_alert):
        payload = guide_incident_payload(
            incident, max_alerts=alert_cap, max_entities_per_alert=entity_cap,
            include_analysis_verdicts=include_analysis_verdicts, shared_entity_cap=shared_cap)
        summary = payload["summary"]
        summary["representation_caps"] = {
            "alerts": alert_cap,
            "entities_per_alert": entity_cap,
            "shared_entities": shared_cap,
            "raw_budget_bytes": raw_budget_bytes,
        }
        if compact_json_bytes(payload) <= raw_budget_bytes:
            chosen = payload
            break
    if chosen is None:
        # The final ladder entry is aggregate-only and normally far below the
        # budget.  Keep it even if a pathological incident still exceeds the
        # target; the state renderer remains the final deterministic guard.
        chosen = payload
    return chosen


def incident_to_payload(incident, max_alerts=10, max_entities_per_alert=8,
                        include_analysis_verdicts=True, raw_budget_bytes=5120):
    at = GUIDE_TIME_ANCHOR
    title = "Microsoft Defender XDR correlated incident"
    raw = fit_guide_incident_payload(
        incident, max_alerts=max_alerts, max_entities_per_alert=max_entities_per_alert,
        include_analysis_verdicts=include_analysis_verdicts, raw_budget_bytes=raw_budget_bytes)
    payload = canonical("guide-anonymized-incident", at, title, None, [], raw)
    payload["source"] = "microsoft-defender-xdr"
    payload["rule"] = {
        "id": "microsoft-defender-xdr-correlated-incident",
        "name": title,
        "description": "Anonymized incident-level detection and evidence summary",
    }
    techniques = sorted(incident["techniques"])
    if techniques:
        payload["rule"]["mitre"] = {"techniques": techniques[:20]}
    payload["metadata"] = {
        "guide_representation": "incident-local rekeyed entity structure",
        "upstream_privacy_note": "upstream identifiers are anonymized and timestamps are noised",
    }
    return payload


def incident_to_row(incident, validation_percent=15, max_alerts=10, max_entities_per_alert=8,
                    include_analysis_verdicts=True, raw_budget_bytes=5120,
                    zip_sha256=GUIDE_ZIP_SHA256,
                    retrieved_at=GUIDE_RETRIEVED_AT, upstream_member="GUIDE_Train.csv"):
    grade, conflict = incident_grade(incident)
    labels = guide_verdict_targets(grade) if grade and not conflict else {}
    key = incident_key(incident["org_id"], incident["incident_id"])
    group = "guide:" + key
    payload = incident_to_payload(
        incident, max_alerts=max_alerts, max_entities_per_alert=max_entities_per_alert,
        include_analysis_verdicts=include_analysis_verdicts, raw_budget_bytes=raw_budget_bytes)
    at = GUIDE_TIME_ANCHOR
    family = modal(incident["categories"]) or "unknown"
    provenance = {
        "upstream_dataset": GUIDE_NAME,
        "upstream_url": GUIDE_URL,
        "upstream_file": upstream_member,
        "upstream_split": "train" if upstream_member == "GUIDE_Train.csv" else "test",
        "license": GUIDE_LICENSE,
        "license_url": GUIDE_LICENSE_URL,
        "attribution": "Microsoft Security AI Research; cite Freitas et al. 2025 when using GUIDE",
        "citation": GUIDE_CITATION,
        "retrieved_at": retrieved_at,
        "zip_sha256": zip_sha256,
        "incident_key": key,
        "org_split_group": "guide-org:" + str(incident["org_id"]),
        "conversion_schema": "guide-incident-summary/v2",
        "input_boundary": "detection/evidence metadata only; outcomes, remediation, queue labels, upstream split labels, org/incident/alert identifiers, and absolute timestamps removed",
        "label_mapping": "TP->malicious-leaning soft verdict; BP->non-malicious benign/false-positive soft verdict; FP->false-positive-leaning soft verdict",
        "upstream_evidence_rows": incident["rows"],
        "analysis_verdicts_included": include_analysis_verdicts,
    }
    row = Row(
        GUIDE_DATASET,
        family,
        at,
        "microsoft-defender-xdr",
        payload,
        labels,
        scene=group,
        split=org_split(incident["org_id"], validation_percent),
        weight=1.0,
    )
    row.provenance = provenance
    return row


def aggregate_guide_incidents(zip_path, member="GUIDE_Train.csv", sample_modulus=147,
                              max_incidents=5000, max_scan_rows=None,
                              max_entities_retained_per_alert=32, include_analysis_verdicts=True):
    """Scan GUIDE CSV rows and aggregate deterministic hash-sampled incidents.

    This prototype keeps selected incidents in memory.  The default modulus and
    cap are sized for a <=5,000-row pilot from upstream train.  Full-corpus
    conversion should either raise the memory budget deliberately or be replaced
    by a disk-backed/sharded aggregation implementation.
    """
    incidents = {}
    stats = Counter()
    columns = []
    for header, values in iter_guide_csv_values(zip_path, member):
        if not columns:
            columns = list(header)
            missing_columns = sorted(GUIDE_REQUIRED_COLUMNS - set(header))
            if missing_columns:
                raise ValueError(f"GUIDE CSV is missing required columns: {missing_columns}")
            org_index = header.index("OrgId")
            incident_index = header.index("IncidentId")
        stats["evidence_rows_scanned"] += 1
        if len(values) != len(header):
            stats["malformed_rows_skipped"] += 1
            continue
        org_id = values[org_index]
        upstream_incident_id = values[incident_index]
        key = incident_key(org_id, upstream_incident_id)
        if not selected_incident(key, sample_modulus):
            stats["evidence_rows_not_sampled"] += 1
        else:
            stats["evidence_rows_selected"] += 1
            row = dict(zip(header, values))
            incident = incidents.setdefault(key, empty_incident(org_id, upstream_incident_id))
            update_incident(
                incident, row,
                max_entities_retained_per_alert=max_entities_retained_per_alert,
                include_analysis_verdicts=include_analysis_verdicts)
        if max_scan_rows and stats["evidence_rows_scanned"] >= max_scan_rows:
            stats["scan_truncated"] = 1
            break
    ordered_keys = sorted(incidents, key=lambda key: (selection_digest(key), key))
    if max_incidents and len(ordered_keys) > max_incidents:
        stats["sampled_incidents_trimmed"] = len(ordered_keys) - max_incidents
        ordered_keys = ordered_keys[:max_incidents]
    selected = {key: incidents[key] for key in ordered_keys}
    stats["incidents_sampled_before_trim"] = len(incidents)
    stats["incidents_selected"] = len(selected)
    stats["columns_json"] = json.dumps(columns, separators=(",", ":"))
    return selected, stats


def guide_rows(zip_path, member="GUIDE_Train.csv", sample_modulus=147, max_incidents=5000,
               validation_percent=15, max_scan_rows=None, max_alerts=10,
               max_entities_per_alert=8, max_entities_retained_per_alert=32,
               raw_budget_bytes=5120, include_analysis_verdicts=True,
               retrieved_at=GUIDE_RETRIEVED_AT):
    actual_zip_sha256 = sha256_file(zip_path)
    incidents, stats = aggregate_guide_incidents(
        zip_path, member=member, sample_modulus=sample_modulus,
        max_incidents=max_incidents, max_scan_rows=max_scan_rows,
        max_entities_retained_per_alert=max_entities_retained_per_alert,
        include_analysis_verdicts=include_analysis_verdicts)
    rows = []
    skipped = Counter()
    sentinel_counts = Counter()
    for key in sorted(incidents):
        incident = incidents[key]
        sentinel_counts.update(incident["sentinel_values"])
        stats["upstream_rows_with_remediation_actions"] += incident["action_rows"]
        grade, conflict = incident_grade(incident)
        if conflict:
            skipped["grade_conflict"] += 1
            continue
        if not grade:
            skipped["unlabeled"] += 1
            continue
        if not guide_verdict_targets(grade):
            skipped["unsupported_grade"] += 1
            continue
        row = incident_to_row(
            incident, validation_percent=validation_percent, max_alerts=max_alerts,
            max_entities_per_alert=max_entities_per_alert,
            include_analysis_verdicts=include_analysis_verdicts,
            raw_budget_bytes=raw_budget_bytes,
            zip_sha256=actual_zip_sha256, retrieved_at=retrieved_at, upstream_member=member)
        caps = row.payload["raw"]["summary"]["representation_caps"]
        if caps["alerts"] != max_alerts or caps["entities_per_alert"] != max_entities_per_alert:
            stats["representation_adapted"] += 1
        rows.append(row)
    stats["converted_rows"] = len(rows)
    stats.update({f"skipped_{key}": value for key, value in skipped.items()})
    stats["sentinel_counts_json"] = json.dumps(dict(sorted(sentinel_counts.items())), separators=(",", ":"))
    stats["sample_modulus"] = sample_modulus
    stats["max_incidents"] = max_incidents
    stats["validation_percent"] = validation_percent
    stats["max_alerts"] = max_alerts
    stats["max_entities_per_alert"] = max_entities_per_alert
    stats["max_entities_retained_per_alert"] = max_entities_retained_per_alert
    stats["raw_budget_bytes"] = raw_budget_bytes
    stats["include_analysis_verdicts"] = int(include_analysis_verdicts)
    stats["zip_sha256"] = actual_zip_sha256
    stats["pinned_zip_sha256"] = GUIDE_ZIP_SHA256
    stats["pinned_zip_match"] = int(actual_zip_sha256 == GUIDE_ZIP_SHA256)
    return rows, stats


def recursive_strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, child in value.items():
            yield str(key)
            yield from recursive_strings(child)
    elif isinstance(value, list):
        for child in value:
            yield from recursive_strings(child)


def leakage_scan_state(state):
    """Return forbidden upstream outcome/split/action artifacts visible in state."""
    hits = []
    forbidden_values = {
        "TruePositive", "BenignPositive", "FalsePositive",
        "ContainAccount", "IsolateDevice", "Stop Virtual Machines",
        "update stsrefreshtokenvalidfrom timestamp.", "account password changed",
        "change user password.", "isolateresponse", "account disabled",
        "disable account.", "reset user password.", "forcepasswordresetremediation",
        "quarantinefile", "msecidentitiesconfirmusercompromised", "disableuser",
        "msecidentitiessuspenduser", "delete virtualmachines", "account deleted",
        "delete user.", "set force change user password.",
    }
    for text in recursive_strings(state):
        # Match upstream field capitalization exactly.  In particular, GUIDE's
        # row-level `Id` must not be confused with the canonical envelope's
        # lowercase `id`, which is a legitimate generic schema field.
        if text in GUIDE_NEVER_INPUT_FIELDS or text in forbidden_values:
            hits.append(text)
    return sorted(set(hits))
