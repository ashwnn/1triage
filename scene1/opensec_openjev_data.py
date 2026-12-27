"""Prototype ingestion for OpenSec Triage and Open-Jev SystemOne rows.

This module is additive: it does not change the existing Scene1/domain corpus
builders. It downloads only pinned upstream revisions into a gitignored cache,
converts train-split rows, and writes portable SystemOne JSONL under target/.

OpenSec validation/test and Open-Jev calibration/validation/test/OOD rows are
not converted. They remain upstream evaluation lanes even though their labels
are public. Internal validation rows are instead assigned by deterministic,
group-disjoint splitting of upstream train rows.
"""
from __future__ import annotations

import argparse
import copy
import gzip
import hashlib
import json
import math
import re
from collections import Counter, defaultdict
from pathlib import Path
from urllib.request import urlopen

from build_data import Row, UNTIMED, canonical
from systemone_data import (audit_benchmark_overlap, deterministic_split,
                            render_native_rows, row_dumps, rows_to_systemone,
                            sha256_json, systemone_questions, validate_rows,
                            write_rows)

OPENSEC_REPO = "tegridydev/opensec-triage"
OPENSEC_REVISION = "b9a5d6fb80b329b19efc5c25087b76a804c0a324"
OPENSEC_LICENSE = "CC-BY-4.0"
OPENSEC_DATASET = "opensec-triage"

OPENJEV_REPO = "ZefanCai/Open-Jev"
OPENJEV_REVISION = "c67699e13d0ae25e35b77165a4b6b079bedc8aba"
OPENJEV_LICENSE = "CC0-1.0"
OPENJEV_DATASET = "openjev"
OPENJEV_CONFIG = "release-v2-redistributable"

OPENSEC_FILES = {
    "research": {
        "path": "metadata/train.jsonl",
        "cache": "opensec-research-train.jsonl",
        "sha256": "8848eaf1525d8db17ea46158600d0e549988068df93247a4852e0b251d7bea06",
        "rows": 40000,
    },
    "model_trainer": {
        "path": "model_trainer/metadata/train.jsonl",
        "cache": "opensec-model-train.jsonl",
        "sha256": "21006d5da5e15be8d33d2b5489d74bdb1e11da9d1ddc0162b3e9c33f30ea3393",
        "rows": 3360,
    },
    "edge_trainer_metadata": {
        "path": "edge_trainer/metadata/train.jsonl",
        "cache": "opensec-edge-train.jsonl",
        "sha256": "062c39e4fa3a20c0489c692135d8e43310f5d6637d55c8c5606edeaba2e385fd",
        "rows": 6720,
    },
    "edge_trainer_data": {
        "path": "edge_trainer/data/train.jsonl",
        "cache": "opensec-edge-data-train.jsonl",
        "sha256": "c82967805fd79337aa73a17bbc17df26ee3e28ee894876d7337a58fbd55c55db",
        "rows": 6720,
    },
}

OPENJEV_TRAIN_FILE = {
    "path": f"raw/{OPENJEV_CONFIG}/train.jsonl.gz",
    "cache": "openjev-train.jsonl.gz",
    "sha256": "e67c8aa8b31f341981d78c4da5fc07a195a6d1357ee37ca9d7fc5b2135d3fde5",
    "rows": 79116,
}

OPENSEC_UPSTREAM_SPLITS = {
    "research": {"train": 40000, "validation": 5000, "test": 5000},
    "model_trainer": {"train": 3360, "validation": 420, "test": 420},
    "edge_trainer": {"train": 6720, "validation": 840, "test": 840},
}
OPENJEV_UPSTREAM_SPLITS = {"train": 79116, "calibration": 4672, "validation": 3723,
                           "test": 10356, "ood": 15701}

OPENSEC_LABELS = [
    "malicious", "suspicious", "benign", "expected_admin",
    "authorised_testing", "misconfiguration", "unknown",
]

# Exact ontology mappings only. OpenSec `misconfiguration` has no faithful
# production verdict: the event really happened, so false_positive is too narrow,
# but it also is not necessarily authorised benign work. Those rows retain the
# original seven-way auxiliary label instead of receiving an invented verdict.
OPENSEC_VERDICT_MAP = {
    "malicious": "malicious",
    "suspicious": "suspicious",
    "benign": "benign_authorized",
    "expected_admin": "benign_authorized",
    "authorised_testing": "benign_authorized",
    "unknown": "cannot_tell",
}
OPENSEC_IS_MALICIOUS = {
    "malicious": 1.0,
    "benign": 0.0,
    "expected_admin": 0.0,
    "authorised_testing": 0.0,
    "misconfiguration": 0.0,
}

# Pilot composition is deliberately small. It is large enough to exercise every
# conversion path and label boundary, but small enough that synthetic/template
# rows cannot dominate the security-domain corpus.
OPENSEC_DEFAULT_GROUP_CAPS = {
    "research": 120,
    "model_trainer": 60,
    "edge_trainer": 60,
}
OPENSEC_DEFAULT_WEIGHT = 0.4

OPENJEV_DEFAULT_GROUP_CAPS = {
    "workflow-controls-v1/security_incidents": 10,
    "workflow-controls-v1/agent_trace_observability": 2,
    "workflow-controls-v1/customer_service": 2,
    "workflow-controls-v1/invoice_processing": 2,
    "reasoning-control-v1": 40,
    "snake-v1": 30,
    "tic_tac_toe-v1": 30,
    "vizdoom-basic-v1": 4,
    "tile_platformer-v1": 2,
    "trex_runner-v1": 5,
    "painting-geometry-v1": 1,
}
OPENJEV_MAX_ROWS_PER_GROUP = 64
OPENJEV_SOURCE_WEIGHTS = {
    "workflow-controls-v1/security_incidents": 0.5,
    "workflow-controls-v1/agent_trace_observability": 0.35,
    "workflow-controls-v1/customer_service": 0.35,
    "workflow-controls-v1/invoice_processing": 0.35,
}
OPENJEV_DEFAULT_WEIGHT = 0.25

FORBIDDEN_BENCHMARK_PREFIXES = ("mfaks", "mfaks-injection", "oracle", "secalertbench", "halo", "wazuh-lab")


def hf_resolve_url(repo, revision, path):
    return f"https://huggingface.co/datasets/{repo}/resolve/{revision}/{path}"


def fetch_verified(url, cache, name, expected_sha256):
    """Download a pinned file if needed and verify its exact SHA-256."""
    cache = Path(cache)
    cache.mkdir(parents=True, exist_ok=True)
    path = cache / name
    if not path.exists():
        temporary = path.with_suffix(path.suffix + ".part")
        with urlopen(url, timeout=180) as response, temporary.open("wb") as handle:
            while True:
                chunk = response.read(1024 * 1024)
                if not chunk:
                    break
                handle.write(chunk)
        temporary.replace(path)
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    if digest.hexdigest() != expected_sha256:
        raise ValueError(f"sha256 mismatch for {name}: {digest.hexdigest()}")
    return path


def read_jsonl(path):
    with Path(path).open(encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


def read_jsonl_gz(path):
    with gzip.open(path, "rt", encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


def stable_rank(key, seed):
    return hashlib.sha256(f"{seed}:{key}".encode()).hexdigest()


def select_complete_groups(records, group_key, max_groups, seed):
    """Select whole upstream groups in deterministic pseudo-random order."""
    if max_groups is None:
        return list(records)
    groups = {group_key(record) for record in records}
    chosen = set(sorted(groups, key=lambda group: stable_rank(group, seed))[:max_groups])
    return [record for record in records if group_key(record) in chosen]


def group_split_report(rows):
    groups = defaultdict(set)
    for row in rows:
        groups[row.get("pair_id")].add(row.get("split"))
    return {"groups": len(groups), "mixed_split_groups": sum(len(parts) > 1 for parts in groups.values())}


def target_softness(rows):
    hard = Counter()
    soft = Counter()
    for row in rows:
        for qid, target in row.get("targets", {}).items():
            if isinstance(target, dict):
                if any(0.0 < float(value) < 1.0 for value in target.values()):
                    soft[qid] += 1
                else:
                    hard[qid] += 1
            elif isinstance(target, float) and target not in (0.0, 1.0):
                soft[qid] += 1
            else:
                hard[qid] += 1
    return {"hard_targets": dict(sorted(hard.items())), "soft_targets": dict(sorted(soft.items()))}


def summarize_systemone_rows(rows):
    datasets = defaultdict(Counter)
    targets = Counter()
    splits = Counter()
    weights = Counter()
    for row in rows:
        dataset = row.get("provenance", {}).get("dataset", "unknown")
        split = row.get("split", "unspecified")
        datasets[dataset][split] += 1
        splits[split] += 1
        targets.update(row.get("targets", {}).keys())
        weights[str(row.get("weight", 1.0))] += 1
    result = {
        "rows": len(rows),
        "splits": dict(sorted(splits.items())),
        "datasets": {key: dict(value) for key, value in sorted(datasets.items())},
        "target_counts": dict(sorted(targets.items())),
        "weights": dict(sorted(weights.items())),
    }
    result.update(group_split_report(rows))
    result.update(target_softness(rows))
    return result


# ---------------------------------------------------------------------------
# OpenSec Triage conversion


def opensec_questions():
    questions = systemone_questions()
    questions["q_opensec_disposition"] = {
        "type": "choice",
        "instructions": (
            "OpenSec auxiliary replay question: which upstream seven-way disposition "
            "best fits the supplied evidence? This preserves the source ontology; "
            "it is not an additional production policy question."
        ),
        "criteria": {label: label for label in OPENSEC_LABELS},
    }
    return questions


def opensec_labels(record):
    label = record["target"]
    if label not in OPENSEC_LABELS:
        raise ValueError(f"unknown OpenSec disposition {label!r}")
    labels = {"q_opensec_disposition": label}
    if label in OPENSEC_VERDICT_MAP:
        labels["verdict"] = OPENSEC_VERDICT_MAP[label]
    if label in OPENSEC_IS_MALICIOUS:
        labels["is_malicious"] = OPENSEC_IS_MALICIOUS[label]
    # Deliberately no severity, attack_tactic, needs_human, needs_more_context or
    # prompt-injection target. OpenSec explicitly disclaims severity/confidence
    # labels, and the other answers would be derived rather than upstream truth.
    return labels


def opensec_text(record, _config):
    # All OpenSec lanes use the same model-visible text field.
    return record["text"]


def opensec_visible_raw(record, config):
    """Keep only the model-visible upstream input, not label rationale/audit metadata.

    In all three OpenSec lanes the upstream `text` already contains the observable
    event plus the evidence shown to a model. Repeating the structured evidence
    beside it would double token cost without adding information.
    """
    return {"text": opensec_text(record, config)}


def require_visible_text(value, text, field):
    if value and str(value) not in text:
        raise ValueError(f"OpenSec {field} metadata is not visible in the upstream text")


def opensec_entities(record, config):
    entities = []
    text = record.get("text") or ""
    if config == "edge_trainer" and isinstance(record.get("observation"), dict):
        observation = record["observation"]
        for kind, key in (("host", "host"), ("user", "actor"), ("ip", "src")):
            value = observation.get(key)
            if isinstance(value, str) and value:
                require_visible_text(value, text, f"observation.{key}")
                entities.append({"kind": kind, "value": value})
        return entities

    asset = record.get("asset_id")
    actor = record.get("actor_id")
    if config == "research":
        require_visible_text(asset, text, "asset_id")
        require_visible_text(actor, text, "actor_id")
    if not asset or not actor:
        text = text or record.get("raw_event") or ""
        asset_match = re.search(r"\b[A-Z]+-ASSET-[0-9a-f]+\b|\bASSET-[0-9a-f]+\b", text)
        actor_match = re.search(r"\bprincipal-[0-9a-f]+\b", text)
        asset = asset or (asset_match.group(0) if asset_match else None)
        actor = actor or (actor_match.group(0) if actor_match else None)
    if asset:
        entities.append({"kind": "cloud_resource", "value": asset})
    if actor:
        entities.append({"kind": "user", "value": actor})
    return entities


def opensec_title(record):
    """Choose a rule title visible in the upstream text, or a neutral generic title."""
    text = str(record.get("text") or "")
    telemetry = record.get("telemetry_source")
    if telemetry and str(telemetry) in text:
        return str(telemetry)
    first = text.splitlines()[0].split(". ", 1)[0]
    for separator in (" on ", " recorded that"):
        if separator in first:
            candidate = first.split(separator, 1)[0].strip()
            if 4 <= len(candidate) <= 100:
                return candidate
    return "security audit"


def opensec_family(record, config):
    if config == "research":
        return str(record.get("domain") or record.get("behaviour") or "research")
    return str(record.get("domain") or record.get("behaviour_id") or record.get("context_id") or config)


def opensec_row(record, config, weight=OPENSEC_DEFAULT_WEIGHT):
    """Convert one upstream OpenSec train metadata row into a Row for rendering."""
    label = record["target"]
    group = record["counterfactual_group_id"]
    if record.get("split") != "train":
        raise ValueError(f"OpenSec non-train row supplied for conversion: {record.get('split')!r}")
    upstream_id = str(record.get("id") or sha256_json([config, record.get("text"), label])[:24])
    title = opensec_title(record)
    # Upstream row/variant IDs can expose counterfactual target structure and must
    # not become model input. Use a neutral hash of the visible text as the alert id;
    # the authoritative upstream id remains only in non-input provenance.
    visible_id = hashlib.sha256(str(record.get("text") or "").encode()).hexdigest()[:20]
    payload = canonical(f"alert-{visible_id}", UNTIMED, title, "informational",
                        opensec_entities(record, config), opensec_visible_raw(record, config))
    # OpenSec has no severity scale. Do not invent even a low/informational source
    # severity: the canonical envelope permits omission.
    payload.pop("severity", None)
    row = Row(
        OPENSEC_DATASET,
        opensec_family(record, config),
        UNTIMED,
        "generic",
        payload,
        opensec_labels(record),
        scene=f"opensec:{config}:{group}",
        weight=weight,
    )
    row.opensec_provenance = {
        "upstream_dataset": OPENSEC_REPO,
        "upstream_config": config,
        "upstream_revision": OPENSEC_REVISION,
        "upstream_split": "train",
        "upstream_id": upstream_id,
        "counterfactual_group_id": group,
        "license": OPENSEC_LICENSE,
        "license_lane": "publishable-permissive",
        "synthetic": True,
    }
    return row


def convert_opensec_rows(rows, rendered, questions=None):
    """Render and convert OpenSec Row objects, preserving rich provenance."""
    questions = questions or opensec_questions()
    converted = rows_to_systemone(rows, rendered, questions)
    if len(converted) != len(rows):
        raise ValueError("unexpected OpenSec conversion drop; every row should have targets")
    for output, source in zip(converted, rows, strict=True):
        provenance = getattr(source, "opensec_provenance", {})
        output["provenance"].update(provenance)
        config = provenance.get("upstream_config")
        if config == "edge_trainer":
            output["provenance"]["upstream_file"] = [
                OPENSEC_FILES["edge_trainer_metadata"]["path"],
                OPENSEC_FILES["edge_trainer_data"]["path"],
            ]
        elif config in ("research", "model_trainer"):
            output["provenance"]["upstream_file"] = OPENSEC_FILES[config]["path"]
        if "is_prompt_injection" not in source.labels:
            # rows_to_systemone treats deterministic lexical guard hits as positive
            # injection evidence. That fallback is useful for unlabelled internal
            # rows, but OpenSec has no injection annotations and its synthetic
            # evidence is not an attack corpus; do not invent either a positive or
            # negative injection target.
            output["targets"].pop("is_prompt_injection", None)
    return converted


def load_opensec_research(cache):
    spec = OPENSEC_FILES["research"]
    path = fetch_verified(hf_resolve_url(OPENSEC_REPO, OPENSEC_REVISION, spec["path"]),
                          cache, spec["cache"], spec["sha256"])
    return read_jsonl(path)


def load_opensec_model_trainer(cache):
    spec = OPENSEC_FILES["model_trainer"]
    path = fetch_verified(hf_resolve_url(OPENSEC_REPO, OPENSEC_REVISION, spec["path"]),
                          cache, spec["cache"], spec["sha256"])
    return read_jsonl(path)


def join_edge_metadata_data(metadata_records, data_records):
    if len(metadata_records) != len(data_records):
        raise ValueError("edge metadata/data row count mismatch")
    joined = []
    for index, (metadata, data) in enumerate(zip(metadata_records, data_records, strict=True)):
        if metadata["target"] != data["target"]:
            raise ValueError(f"edge metadata/data target mismatch at row {index}")
        digest = hashlib.sha256(data["text"].encode()).hexdigest()
        if digest != metadata["text_sha256"]:
            raise ValueError(f"edge metadata/data text hash mismatch at row {index}")
        joined.append(metadata | {"text": data["text"], "split": metadata.get("split", "train")})
    return joined


def load_opensec_edge_trainer(cache):
    meta_spec = OPENSEC_FILES["edge_trainer_metadata"]
    data_spec = OPENSEC_FILES["edge_trainer_data"]
    meta_path = fetch_verified(hf_resolve_url(OPENSEC_REPO, OPENSEC_REVISION, meta_spec["path"]),
                               cache, meta_spec["cache"], meta_spec["sha256"])
    data_path = fetch_verified(hf_resolve_url(OPENSEC_REPO, OPENSEC_REVISION, data_spec["path"]),
                               cache, data_spec["cache"], data_spec["sha256"])
    return join_edge_metadata_data(read_jsonl(meta_path), read_jsonl(data_path))


def load_opensec_train(cache):
    return {
        "research": load_opensec_research(cache),
        "model_trainer": load_opensec_model_trainer(cache),
        "edge_trainer": load_opensec_edge_trainer(cache),
    }


def opensec_mapping_quality(source_rows, rendered, converted):
    """Count ontology/target preservation without emitting upstream row content."""
    label_counts = Counter(row.labels["q_opensec_disposition"] for row in source_rows)
    verdict_counts = Counter()
    verdict_omitted = Counter()
    unexpected_targets = Counter()
    incorrect_mappings = Counter()
    state_schema_rows = 0
    state_notice_rows = 0
    source_severity_present = 0
    guard_hits = sum(bool(entry.get("guard")) for entry in rendered)
    injection_targets = 0
    expected_group_sizes = {"research": 5, "model_trainer": 7, "edge_trainer": 7}
    group_sizes = Counter(row.scene for row in source_rows)
    group_labels = defaultdict(set)
    for row in source_rows:
        group_labels[row.scene].add(row.labels["q_opensec_disposition"])
    complete_groups = sum(
        1 for group, size in group_sizes.items()
        if size == expected_group_sizes[group.split(":")[1]])
    full_label_groups = sum(len(labels) == len(OPENSEC_LABELS) for labels in group_labels.values())
    for source, output in zip(source_rows, converted, strict=True):
        upstream = source.labels["q_opensec_disposition"]
        verdict = output["targets"].get("verdict")
        if verdict is None:
            verdict_omitted[upstream] += 1
        else:
            verdict_counts[verdict] += 1
            if verdict != OPENSEC_VERDICT_MAP.get(upstream):
                incorrect_mappings[upstream] += 1
        for key in ("severity", "attack_tactic", "needs_human", "needs_more_context"):
            if key in output["targets"]:
                unexpected_targets[key] += 1
        if "is_prompt_injection" in output["targets"]:
            injection_targets += 1
        state = output.get("state") or {}
        if state.get("schema") == "1triage.state/v1":
            state_schema_rows += 1
        alerts = state.get("alerts") or []
        if alerts and alerts[0].get("untrusted_data_notice"):
            state_notice_rows += 1
        if alerts and "severity" in alerts[0]:
            source_severity_present += 1
    return {
        "label_counts": dict(sorted(label_counts.items())),
        "verdict_target_counts": dict(sorted(verdict_counts.items())),
        "verdict_omitted_by_upstream_label": dict(sorted(verdict_omitted.items())),
        "incorrect_verdict_mappings": dict(sorted(incorrect_mappings.items())),
        "unexpected_derived_targets": dict(sorted(unexpected_targets.items())),
        "guard_hits": guard_hits,
        "prompt_injection_targets": injection_targets,
        "production_state_schema_rows": state_schema_rows,
        "untrusted_notice_rows": state_notice_rows,
        "source_severity_present_rows": source_severity_present,
        "complete_counterfactual_groups": complete_groups,
        "full_seven_label_groups": full_label_groups,
        "counterfactual_groups": len(group_sizes),
    }


def opensec_config_weight(weight, config):
    """Resolve a uniform weight or a per-config mapping with an optional default."""
    if isinstance(weight, dict):
        return float(weight.get(config, weight.get("default", OPENSEC_DEFAULT_WEIGHT)))
    return float(weight)


def build_opensec_systemone(cache, state_bin, group_caps=None, weight=OPENSEC_DEFAULT_WEIGHT,
                            validation_percent=15):
    """Build a capped group-complete OpenSec pilot corpus."""
    group_caps = group_caps or OPENSEC_DEFAULT_GROUP_CAPS
    loaded = load_opensec_train(cache)
    source_rows = []
    selection = {}
    for config, records in loaded.items():
        selected = select_complete_groups(
            records, lambda record: record["counterfactual_group_id"],
            group_caps.get(config, 0), f"opensec:{config}")
        groups = {record["counterfactual_group_id"] for record in selected}
        selection[config] = {
            "input_rows": len(records),
            "input_groups": len({record["counterfactual_group_id"] for record in records}),
            "selected_rows": len(selected),
            "selected_groups": len(groups),
            "labels": dict(sorted(Counter(record["target"] for record in selected).items())),
        }
        config_weight = opensec_config_weight(weight, config)
        source_rows.extend(opensec_row(record, config, weight=config_weight) for record in selected)
    rendered = render_native_rows(source_rows, Path(state_bin))
    converted = convert_opensec_rows(source_rows, rendered)
    # rows_to_systemone uses the default 15%; keep the parameter explicit so the
    # pilot and tests can detect accidental changes in split behavior.
    if validation_percent != 15:
        for row in converted:
            row["split"] = deterministic_split(row["pair_id"], validation_percent)
    stats = {
        "selection": selection,
        "upstream_splits": OPENSEC_UPSTREAM_SPLITS,
        "evaluation_split_policy": "upstream validation/test excluded entirely",
        "conversion_quality": opensec_mapping_quality(source_rows, rendered, converted),
        "rows": summarize_systemone_rows(converted),
    }
    return converted, stats


# ---------------------------------------------------------------------------
# Open-Jev conversion


def openjev_license(record):
    return str((record.get("metadata") or {}).get("provenance", {}).get("license") or "")


def openjev_license_allowed(record):
    license_text = openjev_license(record)
    return license_text.startswith("CC0-1.0") and "not verified" not in license_text.casefold()


def load_openjev_train(cache):
    spec = OPENJEV_TRAIN_FILE
    path = fetch_verified(hf_resolve_url(OPENJEV_REPO, OPENJEV_REVISION, spec["path"]),
                          cache, spec["cache"], spec["sha256"])
    return read_jsonl_gz(path)


def openjev_qid(record):
    metadata = record.get("metadata") or {}
    question_id = str(metadata.get("question_id") or record.get("kind") or "question")
    source = str(record.get("source") or "openjev").split("/")[-1]
    slug = re.sub(r"[^a-z0-9]+", "_", f"{source}_{question_id}".casefold()).strip("_")[:48]
    material = [record.get("kind"), record.get("question"), record.get("options"), record.get("source"), question_id]
    digest = hashlib.sha256(row_dumps(material).encode()).hexdigest()[:10]
    return f"q_openjev_{slug}_{digest}"


def normalized_distribution(record):
    options = record.get("options")
    target = record.get("target")
    if not isinstance(options, list) or not options:
        raise ValueError(f"Open-Jev row {record.get('id')} has no options")
    if not isinstance(target, list) or len(target) != len(options):
        raise ValueError(f"Open-Jev row {record.get('id')} target/options length mismatch")
    string_options = [str(option) for option in options]
    if len(set(string_options)) != len(string_options):
        raise ValueError(f"Open-Jev row {record.get('id')} has duplicate stringified options")
    values = [float(value) for value in target]
    if any(not math.isfinite(value) or value < 0.0 for value in values):
        raise ValueError(f"Open-Jev row {record.get('id')} has negative or non-finite target mass")
    total = sum(values)
    if not math.isfinite(total) or total <= 0.0:
        raise ValueError(f"Open-Jev row {record.get('id')} has empty target mass")
    return options, [value / total for value in values]


def openjev_model_state(record):
    """Return the upstream model-visible state minus nonsemantic identity metadata.

    Open-Jev explicitly permits `state` as input but forbids identities. Every
    reasoning-control state carries a top-level hexadecimal `record_id` audit
    key that is never part of the reasoning problem; remove only that key.
    Task-content identifiers inside workflow/entity records are left intact
    because questions and evidence can refer to them.
    """
    state = copy.deepcopy(record["state"])
    redactions = []
    if record.get("source") == "reasoning-control-v1" and isinstance(state, dict) and "record_id" in state:
        state.pop("record_id")
        redactions.append("record_id")
    return state, redactions


def openjev_question_target(record):
    """Convert one typed Open-Jev row without flattening soft distributions."""
    kind = record.get("kind")
    options, probabilities = normalized_distribution(record)
    question = {"type": kind, "instructions": str(record["question"])}
    if kind == "noul":
        lowered = [str(option).casefold() for option in options]
        if "yes" not in lowered or "no" not in lowered or len(options) != 2:
            raise ValueError(f"Open-Jev noul row {record.get('id')} lacks yes/no options")
        target = probabilities[lowered.index("yes")]
    elif kind == "choice":
        # Open-Jev options are already the complete model-visible answer text.
        # Keep them as keys with empty descriptions so hypotheses contain each
        # option once rather than duplicating long answer strings.
        question["criteria"] = {str(option): "" for option in options}
        target = {str(option): probabilities[index] for index, option in enumerate(options)}
    elif kind == "score":
        question["criteria"] = [str(option) for option in options]
        target = {str(index): probabilities[index] for index in range(len(options))}
    else:
        raise ValueError(f"unsupported Open-Jev kind {kind!r}")
    return question, target


def openjev_weight(record, source_weights=None, default_weight=OPENJEV_DEFAULT_WEIGHT):
    source_weights = source_weights or OPENJEV_SOURCE_WEIGHTS
    return float(source_weights.get(record.get("source"), default_weight))


def convert_openjev_record(record, source_weights=None, default_weight=OPENJEV_DEFAULT_WEIGHT):
    if record.get("split") != "train":
        raise ValueError(f"Open-Jev non-train row supplied for conversion: {record.get('split')!r}")
    if not openjev_license_allowed(record):
        raise ValueError(f"Open-Jev row {record.get('id')} is outside the verified CC0 lane")
    question, target = openjev_question_target(record)
    qid = openjev_qid(record)
    group = str(record["group_id"])
    metadata = record.get("metadata") or {}
    state, state_redactions = openjev_model_state(record)
    state_hash = sha256_json(state)
    return {
        "state": state,
        "questions": {qid: question},
        "targets": {qid: target},
        "pair_id": f"openjev:{record.get('source')}:{group}",
        "split": deterministic_split(f"openjev:{record.get('source')}:{group}"),
        "weight": openjev_weight(record, source_weights, default_weight),
        "provenance": {
            "dataset": OPENJEV_DATASET,
            "source": record.get("source"),
            "kind": record.get("kind"),
            "license": OPENJEV_LICENSE,
            "upstream_license_note": openjev_license(record),
            "license_lane": "publishable-permissive",
            "upstream_dataset": OPENJEV_REPO,
            "upstream_config": OPENJEV_CONFIG,
            "upstream_revision": OPENJEV_REVISION,
            "upstream_file": OPENJEV_TRAIN_FILE["path"],
            "upstream_file_sha256": OPENJEV_TRAIN_FILE["sha256"],
            "upstream_split": "train",
            "upstream_id": record.get("id"),
            "upstream_group_id": group,
            "question_id": metadata.get("question_id"),
            "model_state_redactions": state_redactions,
            "synthetic": True,
            "leakage_group": f"openjev:{record.get('source')}:{group}",
            "state_sha256": state_hash,
        },
    }


def cap_group_records(records, max_rows_per_group):
    if max_rows_per_group is None or len(records) <= max_rows_per_group:
        return list(records)
    indexed = list(enumerate(records))
    chosen = sorted(indexed, key=lambda item: stable_rank(str(item[1].get("id")), "openjev-row-cap"))[:max_rows_per_group]
    chosen_indices = {index for index, _ in chosen}
    return [record for index, record in indexed if index in chosen_indices]


def select_openjev_pilot(records, group_caps=None, max_rows_per_group=OPENJEV_MAX_ROWS_PER_GROUP):
    """Select license-clean train groups with per-source caps."""
    group_caps = group_caps or OPENJEV_DEFAULT_GROUP_CAPS
    license_counts = Counter()
    eligible = []
    for record in records:
        if record.get("split") != "train":
            license_counts["non_train_excluded"] += 1
            continue
        if openjev_license_allowed(record):
            eligible.append(record)
            license_counts["eligible_cc0"] += 1
        else:
            license_counts["excluded_unclear_license"] += 1
    by_source = defaultdict(list)
    for record in eligible:
        by_source[record["source"]].append(record)
    selected = []
    source_stats = {}
    for source, source_records in sorted(by_source.items()):
        cap = group_caps.get(source, 0)
        groups = defaultdict(list)
        for record in source_records:
            groups[record["group_id"]].append(record)
        chosen_groups = set(sorted(groups, key=lambda group: stable_rank(group, f"openjev:{source}"))[:cap])
        rows = []
        for group in sorted(chosen_groups):
            rows.extend(cap_group_records(groups[group], max_rows_per_group))
        # Restore upstream row order while retaining only selected rows.
        chosen_ids = {record["id"] for record in rows}
        rows = [record for record in source_records if record["id"] in chosen_ids]
        selected.extend(rows)
        source_stats[source] = {
            "input_rows": len(source_records),
            "input_groups": len(groups),
            "selected_rows": len(rows),
            "selected_groups": len(chosen_groups),
            "kinds": dict(sorted(Counter(record["kind"] for record in rows).items())),
        }
    return selected, {"license_counts": dict(sorted(license_counts.items())), "sources": source_stats}


def merge_openjev_state_rows(rows):
    """Merge typed questions that share the exact same group/state into one row.

    Open-Jev workflow groups often ask many independent questions about one case.
    Keeping those questions together matches the existing multitask SystemOne
    contract and avoids serializing the same large state dozens of times. The
    training loader still expands every targeted question independently.
    """
    merged = []
    by_key = {}
    for row in rows:
        provenance = row["provenance"]
        key = (row["pair_id"], provenance["state_sha256"])
        qid, target = next(iter(row["targets"].items()))
        upstream_id = provenance["upstream_id"]
        question_id = provenance.get("question_id")
        kind = provenance.get("kind")
        if key not in by_key:
            combined = copy.deepcopy(row)
            combined_provenance = combined["provenance"]
            combined_provenance.pop("kind", None)
            combined_provenance.pop("question_id", None)
            combined_provenance["upstream_ids"] = [upstream_id]
            combined_provenance["upstream_row_count"] = 1
            combined_provenance["question_upstream_ids"] = {qid: [upstream_id]}
            combined_provenance["question_ids"] = {qid: question_id}
            combined_provenance["kinds"] = [kind] if kind is not None else []
            by_key[key] = combined
            merged.append(combined)
            continue
        combined = by_key[key]
        combined_provenance = combined["provenance"]
        if qid in combined["targets"]:
            if combined["targets"][qid] != target:
                raise ValueError(f"conflicting duplicate Open-Jev target for {qid} on one state")
        else:
            combined["questions"][qid] = row["questions"][qid]
            combined["targets"][qid] = target
            combined_provenance["question_upstream_ids"][qid] = []
            combined_provenance["question_ids"][qid] = question_id
        combined_provenance["upstream_ids"].append(upstream_id)
        combined_provenance["upstream_row_count"] += 1
        combined_provenance["question_upstream_ids"][qid].append(upstream_id)
        if kind is not None and kind not in combined_provenance["kinds"]:
            combined_provenance["kinds"].append(kind)
            combined_provenance["kinds"].sort()
    return merged


def convert_openjev_records(records, source_weights=None, default_weight=OPENJEV_DEFAULT_WEIGHT):
    rows = [convert_openjev_record(record, source_weights, default_weight) for record in records]
    return merge_openjev_state_rows(rows)


def soft_distribution(values):
    return any(0.0 < float(value) < 1.0 for value in values)


def openjev_target_fidelity(records, converted):
    """Count exact target preservation without emitting row-level upstream data."""
    by_id = {}
    for row in converted:
        for qid, upstream_ids in (row["provenance"].get("question_upstream_ids") or {}).items():
            for upstream_id in upstream_ids:
                by_id[upstream_id] = (row, qid)
    total = 0
    exact = 0
    soft = 0
    soft_preserved = 0
    max_abs_error = 0.0
    record_id_redactions = 0
    kind_counts = Counter()
    for record in records:
        found = by_id.get(record["id"])
        if found is None:
            continue
        row, qid = found
        total += 1
        kind_counts[record["kind"]] += 1
        if "record_id" in (row.get("provenance") or {}).get("model_state_redactions", []):
            record_id_redactions += 1
        options, probabilities = normalized_distribution(record)
        target = row["targets"][qid]
        if record["kind"] == "noul":
            lowered = [str(option).casefold() for option in options]
            expected = probabilities[lowered.index("yes")]
            error = abs(float(target) - expected)
            input_soft = 0.0 < expected < 1.0
            output_soft = isinstance(target, float) and 0.0 < target < 1.0
            errors = [error]
        elif record["kind"] == "choice":
            expected = {str(option): probabilities[index] for index, option in enumerate(options)}
            errors = [abs(float(target.get(key, 0.0)) - value) for key, value in expected.items()]
            input_soft = soft_distribution(expected.values())
            output_soft = isinstance(target, dict) and soft_distribution(target.values())
        else:
            expected = {str(index): probabilities[index] for index in range(len(options))}
            errors = [abs(float(target.get(key, 0.0)) - value) for key, value in expected.items()]
            input_soft = soft_distribution(expected.values())
            output_soft = isinstance(target, dict) and soft_distribution(target.values())
        row_error = max(errors, default=0.0)
        max_abs_error = max(max_abs_error, row_error)
        if row_error <= 1e-12:
            exact += 1
        if input_soft:
            soft += 1
            if output_soft and row_error <= 1e-12:
                soft_preserved += 1
    return {
        "rows_checked": total,
        "exact_rows": exact,
        "exact_fraction": (exact / total) if total else 1.0,
        "max_abs_error": max_abs_error,
        "nondegenerate_soft_rows": soft,
        "nondegenerate_soft_rows_preserved": soft_preserved,
        "record_id_redactions": record_id_redactions,
        "kind_counts": dict(sorted(kind_counts.items())),
    }


def openjev_train_integrity(records):
    """Count exact model-state sharing across source/group boundaries in train."""
    eligible = [record for record in records
                if record.get("split") == "train" and openjev_license_allowed(record)]
    state_groups = defaultdict(set)
    for record in eligible:
        state, _ = openjev_model_state(record)
        state_groups[sha256_json(state)].add((record["source"], record["group_id"]))
    cross_group_states = sum(len(groups) > 1 for groups in state_groups.values())
    return {
        "eligible_train_rows": len(eligible),
        "unique_model_states": len(state_groups),
        "states_in_multiple_source_groups": cross_group_states,
    }


def build_openjev_systemone(cache, group_caps=None, max_rows_per_group=OPENJEV_MAX_ROWS_PER_GROUP,
                            source_weights=None, default_weight=OPENJEV_DEFAULT_WEIGHT):
    records = load_openjev_train(cache)
    selected, selection = select_openjev_pilot(records, group_caps, max_rows_per_group)
    converted = convert_openjev_records(selected, source_weights, default_weight)
    stats = {
        "selection": selection,
        "upstream_splits": OPENJEV_UPSTREAM_SPLITS,
        "evaluation_split_policy": "upstream calibration/validation/test/ood excluded entirely",
        "license_filter": "only provenance license strings in the verified CC0-1.0 lane; customer-control-v1 excluded because upstream question-description licensing is unverified",
        "conversion_quality": openjev_target_fidelity(selected, converted),
        "train_integrity": openjev_train_integrity(records),
        "upstream_decision_rows": len(selected),
        "question_target_count": sum(len(row["targets"]) for row in converted),
        "duplicate_question_targets_merged": len(selected) - sum(len(row["targets"]) for row in converted),
        "merged_duplicate_state_rows": len(selected) - len(converted),
        "rows": summarize_systemone_rows(converted),
    }
    return converted, stats


# ---------------------------------------------------------------------------
# Pilot driver and audit helpers


def scan_forbidden_benchmark_names(rows):
    hits = []
    keys = ("dataset", "source", "leakage_group", "upstream_dataset", "upstream_config")
    for row in rows:
        provenance = row.get("provenance") or {}
        values = [str(provenance.get(key, "")) for key in keys]
        for prefix in FORBIDDEN_BENCHMARK_PREFIXES:
            if any(value == prefix or value.startswith(prefix + ":") for value in values):
                hits.append({"pair_id": row.get("pair_id"), "prefix": prefix})
    return hits


def file_sha256(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def artifact_manifest(paths):
    return {Path(path).name: {"sha256": file_sha256(path), "bytes": Path(path).stat().st_size}
            for path in paths}


def compact_validation(report):
    return {
        "rows": report["rows"],
        "error_count": report["error_count"],
        "warning_count": report["warning_count"],
        "errors": report["errors"][:10],
        "warnings": report["warnings"][:10],
        "datasets": report["datasets"],
        "typed_target_counts": report["typed_target_counts"],
        "soft_target_rows_total": sum(report["soft_target_rows"].values()),
        "mixed_split_groups": report["mixed_split_groups"],
        "licenses": report["licenses"],
    }


def build_pilot(out_dir, cache, state_bin):
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    opensec_rows, opensec_stats = build_opensec_systemone(cache, state_bin)
    openjev_rows, openjev_stats = build_openjev_systemone(cache)
    opensec_path = out_dir / "opensec-systemone.jsonl"
    openjev_path = out_dir / "openjev-systemone.jsonl"
    write_rows(opensec_path, opensec_rows)
    write_rows(openjev_path, openjev_rows)
    forbidden_hits = scan_forbidden_benchmark_names(opensec_rows + openjev_rows)
    validation_full = {
        "opensec": validate_rows(opensec_path),
        "openjev": validate_rows(openjev_path),
    }
    validation_path = out_dir / "validation-report.json"
    validation_path.write_text(json.dumps(validation_full, indent=2, sort_keys=True) + "\n",
                               encoding="utf-8")
    try:
        benchmark_overlap = audit_benchmark_overlap(opensec_path)
        benchmark_overlap_error = None
    except Exception as exc:  # audit is useful but should not hide conversion output
        benchmark_overlap = None
        benchmark_overlap_error = f"{type(exc).__name__}: {exc}"
    report = {
        "schema": "scene1-opensec-openjev-ingestion/v1",
        "source_revisions": {
            OPENSEC_REPO: OPENSEC_REVISION,
            OPENJEV_REPO: OPENJEV_REVISION,
        },
        "source_files": {
            "opensec": {key: {"path": value["path"], "sha256": value["sha256"], "rows": value["rows"]}
                         for key, value in OPENSEC_FILES.items()},
            "openjev": dict(OPENJEV_TRAIN_FILE),
        },
        "license_assessment": {
            "opensec": "CC-BY-4.0; use and redistribution permitted with attribution, license notice, and indication that rows were converted/filtered",
            "openjev": "CC0-1.0 redistributable stream only; customer-control-v1 rows excluded because their TypeSafe-documentation question wording has no verified license; Wikispeedia is already excluded upstream",
        },
        "opensec": opensec_stats,
        "openjev": openjev_stats,
        "validation": {name: compact_validation(result)
                       for name, result in validation_full.items()},
        "benchmark_contamination": {
            "forbidden_prefix_hits": forbidden_hits,
            "hit_count": len(forbidden_hits),
        },
        "benchmark_overlap": benchmark_overlap,
        "benchmark_overlap_error": benchmark_overlap_error,
        "benchmark_overlap_scope": "OpenSec production-state raw payloads; Open-Jev rows are non-alert typed task states and yield no raw alert payloads for this audit. The existing audit scans project fixtures plus any local oracle/halo/secalertbench/mfaks-injection fixtures; in this run HALO was absent and mfaks clean windows are outside that enumerator",
        "artifacts": artifact_manifest([opensec_path, openjev_path, validation_path]),
    }
    report_path = out_dir / "conversion-report.json"
    report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    # Keep final hashes in a separate manifest to avoid a recursive report hash.
    manifest = {"artifacts": artifact_manifest([opensec_path, openjev_path, validation_path, report_path])}
    (out_dir / "artifact-hashes.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n",
                                                   encoding="utf-8")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    pilot = sub.add_parser("build-pilot", help="build capped OpenSec/Open-Jev pilot JSONL artifacts")
    pilot.add_argument("--out-dir", type=Path, required=True)
    pilot.add_argument("--cache", type=Path, default=Path("target/opensec-openjev-cache"))
    pilot.add_argument("--state-bin", type=Path,
                       default=Path("target/scene1-native/release/scene1-state"))

    opensec = sub.add_parser("build-opensec", help="build capped OpenSec SystemOne JSONL")
    opensec.add_argument("--out", type=Path, required=True)
    opensec.add_argument("--cache", type=Path, default=Path("target/opensec-openjev-cache"))
    opensec.add_argument("--state-bin", type=Path,
                         default=Path("target/scene1-native/release/scene1-state"))
    opensec.add_argument("--weight", type=float, default=OPENSEC_DEFAULT_WEIGHT)

    openjev = sub.add_parser("build-openjev", help="build capped Open-Jev SystemOne JSONL")
    openjev.add_argument("--out", type=Path, required=True)
    openjev.add_argument("--cache", type=Path, default=Path("target/opensec-openjev-cache"))
    openjev.add_argument("--default-weight", type=float, default=OPENJEV_DEFAULT_WEIGHT)

    args = parser.parse_args()
    if args.command == "build-pilot":
        report = build_pilot(args.out_dir, args.cache, args.state_bin)
        print(json.dumps({"out_dir": str(args.out_dir), "rows": {
            "opensec": report["opensec"]["rows"]["rows"],
            "openjev": report["openjev"]["rows"]["rows"],
        }}, indent=2))
    elif args.command == "build-opensec":
        rows, stats = build_opensec_systemone(args.cache, args.state_bin, weight=args.weight)
        write_rows(args.out, rows)
        print(json.dumps(stats, indent=2))
    elif args.command == "build-openjev":
        rows, stats = build_openjev_systemone(args.cache, default_weight=args.default_weight)
        write_rows(args.out, rows)
        print(json.dumps(stats, indent=2))


if __name__ == "__main__":
    main()
