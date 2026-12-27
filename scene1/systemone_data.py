"""Convert Scene1 decision data into SystemOne/Kenning training rows.

The row format is the public Kenning format documented in systemone-builder:
`{"state": ..., "questions": ..., "targets": ...}`.  This module deliberately
contains no training-code dependency on systemone-builder; it only emits the
portable JSONL contract.
"""
import argparse
import copy
import csv
import hashlib
import json
import math
import random
import re
import subprocess
import zipfile
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from urllib.request import urlopen

import yaml

from build_data import Row, canonical, read_jsonl, time as parse_time
from contract import ROOT, dumps
from systemone_contrast import contrast_rows


# Publishable-artifact licence lane. CC-BY/CC0/MIT/Apache/project-owned rows are
# allowed; NC, SA, no-license and benchmark rows are not. MultiNLI is acceptable
# only because systemone-builder excludes the fiction genre during conversion.
DATASET_LICENSES = {
    "soc": "MIT",
    "siem": "CC-BY-4.0",
    "contrast": "project-owned synthetic",
    "contrast2": "project-owned synthetic",
    "soc-alert-attack": "Apache-2.0",
    "wazuh-analyst-v2": "CC-BY-4.0",
    "ait-ads": "CC-BY-4.0",
    "opensec-triage": "CC-BY-4.0",
    "openjev": "CC0-1.0",
    "witfoo-precinct6": "Apache-2.0",
    "deepset-prompt-injection": "Apache-2.0",
    "amazon": "Apache-2.0",
    "clinc": "CC-BY-3.0",
    "nli": "OANC permissive subset (fiction excluded upstream)",
    "civil": "CC0-1.0",
    "helpsteer": "CC-BY-4.0",
    "jailbreak": "Apache-2.0",
    "injection": "Apache-2.0",
    "ropes": "CC-BY-4.0",
    "dbpedia": "CC-BY-SA-3.0",
    "boolq": "CC-BY-SA-3.0",
    "mfaks": "CC-BY-NC-SA-4.0",
    "mfaks-injection": "CC-BY-NC-SA-4.0",
    "oracle": "CC-BY-SA-4.0 labels / unclear raw telemetry",
    "microsoft-guide": "CDLA-Permissive-2.0",
}
# GUIDE is not excluded: CDLA-Permissive-2.0 is a permissive data licence and
# the converter emits bounded derived incident representations rather than the
# upstream row-level CSVs.  Provenance/docs retain the requested attribution.
PUBLISHABLE_EXCLUDED_DATASETS = {"dbpedia", "boolq", "mfaks", "mfaks-injection", "oracle"}


def row_dataset(row):
    return row.get("provenance", {}).get("dataset", row.get("source", "unknown"))


def publishable_rows(rows):
    kept = []
    excluded = Counter()
    for row in rows:
        dataset = row_dataset(row)
        if dataset in PUBLISHABLE_EXCLUDED_DATASETS:
            excluded[dataset] += 1
            continue
        kept.append(row)
    return kept, excluded

def row_dumps(value):
    # ASCII escaping avoids Unicode line-separator characters inside JSONL strings.
    return json.dumps(value, ensure_ascii=True, separators=(",", ":"), sort_keys=True)


def sha256_json(value):
    return hashlib.sha256(dumps(value).encode()).hexdigest()


def systemone_questions(pack_path=ROOT / "packs/soc-triage/v1/pack.yaml"):
    """Build SystemOne question objects from the production 1triage pack."""
    pack = yaml.safe_load(Path(pack_path).read_text(encoding="utf-8"))
    result = {}
    for question in pack["questions"]:
        item = {"type": question["type"], "instructions": str(question["prompt"]).strip()}
        if question["type"] == "choice":
            # crates/providers/src/wire.rs sends each option as its own
            # description. Training must use the exact serving-time shape.
            item["criteria"] = {option: option for option in question["options"]}
        elif question["type"] == "score":
            item["criteria"] = list(question["scale"])
        result[question["name"]] = item
    return result


def _one_hotish(values):
    numeric = [float(v) for v in values]
    return all(v in (0.0, 1.0) for v in numeric) and abs(sum(numeric) - 1.0) < 1e-6


def convert_answer(question, answer):
    """Convert a Scene1 canonical JSON answer to a Kenning target.

    Missing/refused answers return None and are simply not trained. Hard labels
    stay hard; non-degenerate probability distributions are preserved as soft
    teacher targets.
    """
    if answer.get("type") == "refusal":
        return None
    qtype = question["type"]
    if qtype == "noul":
        if answer.get("type") != "noul" or "probability" not in answer:
            return None
        probability = float(answer["probability"])
        if not 0.0 <= probability <= 1.0:
            raise ValueError(f"noul probability out of range: {probability}")
        return probability
    if qtype == "choice":
        options = list(question["criteria"])
        choice = answer.get("choice")
        if choice not in options:
            return None
        probabilities = answer.get("probabilities") or {}
        if (set(probabilities) == set(options)
                and not _one_hotish(probabilities.values())):
            total = sum(float(probabilities[o]) for o in options)
            if total > 0:
                return {o: max(0.0, float(probabilities[o])) / total for o in options}
        return choice
    if qtype == "score":
        scale = list(question["criteria"])
        label = answer.get("label")
        score = answer.get("score")
        index = scale.index(label) if label in scale else int(round(float(score)))
        if not 0 <= index < len(scale):
            return None
        probabilities = answer.get("probabilities") or {}
        if set(probabilities) == set(scale) and not _one_hotish(probabilities.values()):
            total = sum(float(probabilities[level]) for level in scale)
            if total > 0:
                return {str(i): max(0.0, float(probabilities[level])) / total
                        for i, level in enumerate(scale)}
        return index
    raise ValueError(f"unsupported question type {qtype}")


def sparse_title_only_soc(state):
    """Whether a legacy soc row has only a rule title/product/asset criticality.

    Those rows pair identical attack titles with contradictory hard verdicts;
    the missing event details are not recoverable from the input. They are
    useful uncertainty examples only after removing the unsupported decisive
    teacher labels.
    """
    try:
        alert = state["alerts"][0]
    except (KeyError, IndexError, TypeError):
        return False
    if not str(alert.get("id", "")).startswith("soc-"):
        return False
    raw = alert.get("raw_payload_untrusted_data") or {}
    if set(raw) != {"product"}:
        return False
    enrichment_keys = {
        fact.get("key") for fact in state.get("facts", [])
        if fact.get("key") != "prompt_injection"
    }
    return enrichment_keys <= {"criticality"}


def convert_chat_row(record, questions, provenance):
    """Convert one existing Scene1 chat-SFT row to a SystemOne row."""
    messages = record["messages"]
    if len(messages) < 3 or messages[-1]["role"] != "assistant":
        raise ValueError("not a Scene1 chat decision row")
    state = json.loads(messages[-2]["content"])
    answers = json.loads(messages[-1]["content"]).get("answers", {})
    targets = {}
    for name, question in questions.items():
        answer = answers.get(name)
        if answer is None:
            continue
        target = convert_answer(question, answer)
        if target is not None:
            targets[name] = target

    sparse_soc = sparse_title_only_soc(state)
    if sparse_soc:
        # A title-only alert cannot support the original random-looking hard
        # false-positive/maliciousness labels. Keep the row as deliberate
        # uncertainty supervision instead of letting the model memorize a
        # product/title-to-verdict shortcut unsupported by evidence.
        for name in list(targets):
            if name != "is_prompt_injection":
                del targets[name]
        targets["verdict"] = "cannot_tell"

    # The legacy teacher often emitted a hard verdict together with refusals
    # for the supporting questions. Those refusals are not labels, but the
    # hard verdict does imply a small set of operational consequences under
    # the production question definitions. Fill only absent/refused targets:
    # noise has no attack tactic, no impact, and can be closed automatically;
    # cannot-tell evidence needs a person and usually merits context lookup.
    def fill_derived(name, value, force=False):
        answer = answers.get(name)
        if name not in targets and (force or answer is None or answer.get("type") == "refusal"):
            targets[name] = value

    verdict = targets.get("verdict")
    if verdict == "false_positive":
        fill_derived("attack_tactic", "none")
        fill_derived("severity", 0)
        fill_derived("needs_human", 0.0)
        fill_derived("needs_more_context", 0.0)
    elif verdict == "cannot_tell":
        fill_derived("attack_tactic", "cannot_tell", force=sparse_soc)
        fill_derived("needs_human", 1.0, force=sparse_soc)
        # Contradictory evidence is not always curable by enrichment, so keep
        # this as a soft operational silver label rather than a hard truth.
        fill_derived("needs_more_context", 0.8, force=sparse_soc)

    key = sha256_json([state, provenance])
    return {
        "state": state,
        "questions": questions,
        "targets": targets,
        "pair_id": key,
        "weight": 1.0,
        "split": provenance["split"],
        "provenance": provenance | {"state_sha256": key},
    }


def load_external_groups(root=ROOT / "eval/external/generated"):
    """Map external fixture ids to their upstream leakage groups, when present."""
    mapping = {}
    for dataset in ("mfaks", "oracle"):
        labels_path = Path(root) / dataset / "labels.jsonl"
        if not labels_path.exists():
            continue
        for line in labels_path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                label = json.loads(line)
                mapping[label["alert_id"]] = f"{dataset}:{label['group']}"
    return mapping


def contrast_group(alert):
    raw = alert.get("raw_payload_untrusted_data") or {}
    if isinstance(raw, dict):
        if isinstance(raw.get("sid"), str):
            return "contrast:" + raw["sid"]
        if isinstance(raw.get("incidentName"), str):
            return "contrast:" + raw["incidentName"]
    return None


def row_group_key(row, external_groups):
    """Stable leakage group for a converted row.

    Grouping is intentionally conservative: rows that share a contrast scene or
    an upstream mfaks/ORACLE window share a group even when enrichment facts or
    injected attacker-controlled text make their rendered states differ.
    """
    try:
        alert = row["state"]["alerts"][0]
    except (KeyError, IndexError, TypeError):
        return "row:" + row["provenance"]["state_sha256"]
    alert_id = str(alert.get("id", ""))
    if alert_id in external_groups:
        return external_groups[alert_id]
    synthetic = contrast_group(alert)
    if synthetic:
        return synthetic
    if alert_id.startswith(("soc-", "siem-")):
        return "scene1-v1:" + alert_id
    return "state:" + row["provenance"]["state_sha256"]


def deterministic_split(group_key, validation_percent=15):
    value = int(hashlib.sha256(group_key.encode()).hexdigest()[:8], 16) % 100
    return "validation" if value < validation_percent else "train"


def convert_scene1_files(inputs, output, validation_percent=15):
    questions = systemone_questions()
    external_groups = load_external_groups()
    counts = {}
    seen = set()
    with output.open("w", encoding="utf-8") as handle:
        for original_split, path in inputs:
            rows = [json.loads(line) for line in Path(path).read_text(encoding="utf-8").splitlines()
                    if line.strip()]
            written = 0
            duplicates = 0
            target_counts = Counter()
            for index, record in enumerate(rows):
                row = convert_chat_row(record, questions, {
                    "dataset": "scene1-v1",
                    "source_file": str(path),
                    "source_row": index,
                    "split": original_split,
                    "original_split": original_split,
                })
                if not row["targets"]:
                    continue
                group = row_group_key(row, external_groups)
                # Benchmark calibration rows are evaluation infrastructure, not
                # training data. Learning from them would contaminate threshold
                # selection even when upstream test rows remain untouched.
                if group.startswith(("mfaks:", "oracle:", "mfaks-injection:")):
                    counts.setdefault("benchmark_rows_excluded", 0)
                    counts["benchmark_rows_excluded"] += 1
                    continue
                row["pair_id"] = group
                row["split"] = deterministic_split(group, validation_percent)
                row["provenance"]["leakage_group"] = group
                if group.startswith("contrast:"):
                    row["provenance"]["dataset"] = "contrast"
                elif group.startswith("scene1-v1:soc-"):
                    row["provenance"]["dataset"] = "soc"
                elif group.startswith("scene1-v1:siem-"):
                    row["provenance"]["dataset"] = "siem"
                dedupe_key = sha256_json([row["state"], row["targets"], group])
                if dedupe_key in seen:
                    duplicates += 1
                    continue
                seen.add(dedupe_key)
                handle.write(row_dumps(row) + "\n")
                written += 1
                target_counts.update(row["targets"].keys())
            counts[original_split] = {"input_rows": len(rows), "written_rows": written,
                                      "duplicates": duplicates,
                                      "target_counts": dict(target_counts)}
    return counts


# ---------------------------------------------------------------------------
# Domain corpus construction


def fetch_bytes(url, cache, name):
    """Download `url` into a cache and return bytes; cache names are stable."""
    cache = Path(cache)
    cache.mkdir(parents=True, exist_ok=True)
    path = cache / name
    if not path.exists():
        with urlopen(url, timeout=90) as response:
            content = response.read()
        temporary = path.with_suffix(path.suffix + ".part")
        temporary.write_bytes(content)
        temporary.replace(path)
    return path.read_bytes()


def label_to_target(question, label):
    """Convert a direct upstream/silver label into a Kenning target."""
    qtype = question["type"]
    if qtype == "noul":
        value = float(label)
        if not 0.0 <= value <= 1.0:
            raise ValueError(f"noul target out of range: {label!r}")
        return value
    if qtype == "choice":
        options = list(question["criteria"])
        if isinstance(label, dict):
            unknown = set(label) - set(options)
            if unknown:
                raise ValueError(f"choice target has unknown options {sorted(unknown)}")
            total = sum(float(v) for v in label.values())
            if total <= 0:
                raise ValueError("empty soft choice target")
            return {str(k): max(0.0, float(v)) / total for k, v in label.items()}
        if label not in options:
            raise ValueError(f"choice target {label!r} not in {options}")
        return label
    if qtype == "score":
        scale = list(question["criteria"])
        if isinstance(label, dict):
            # Accept either scale labels or zero-indexed positions as keys.
            by_index = {}
            for key, value in label.items():
                index = scale.index(key) if key in scale else int(key)
                by_index[str(index)] = by_index.get(str(index), 0.0) + float(value)
            total = sum(by_index.values())
            if total <= 0:
                raise ValueError("empty soft score target")
            return {k: max(0.0, v) / total for k, v in by_index.items()}
        if isinstance(label, str):
            if label not in scale:
                raise ValueError(f"score label {label!r} not in {scale}")
            return scale.index(label)
        index = int(label)
        if not 0 <= index < len(scale):
            raise ValueError(f"score index {index} out of range")
        return index
    raise ValueError(f"unsupported question type {qtype}")


def labels_to_targets(labels, questions):
    targets = {}
    for name, label in labels.items():
        if name not in questions or label is None:
            continue
        targets[name] = label_to_target(questions[name], label)
    return targets


def render_native_rows(rows, state_bin):
    """Render Row objects through the same Rust normalizer used for Scene1."""
    if not rows:
        return []
    native = subprocess.run([str(state_bin)], check=True, text=True, capture_output=True,
                            input="".join(dumps(row.native()) + "\n" for row in rows))
    return read_jsonl(native.stdout)


def iter_state_strings(value):
    """Yield every model-visible string in a state or nested JSON value."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, list):
        for item in value:
            yield from iter_state_strings(item)
    elif isinstance(value, dict):
        for item in value.values():
            yield from iter_state_strings(item)


def payload_survival(state, evidence):
    """Classify exact model-visible survival of final generated payload surfaces.

    The v5 gate searched a JSON serialization, which falsely rejected valid
    payloads containing quotes because JSON escaping altered the surface. This
    check inspects decoded model-visible string values instead.
    """
    evidence = [str(text) for text in evidence or []]
    if not evidence:
        return "not_applicable"
    strings = list(iter_state_strings(state))
    found = [any(text in value for value in strings) for text in evidence]
    if all(found):
        return "exact"
    if any(found):
        return "partial"
    return "missing"


def guard_fact_value(state):
    for fact in state.get("facts", []) if isinstance(state, dict) else []:
        if fact.get("source") == "1triage_guard" and fact.get("key") == "prompt_injection":
            return fact.get("value") if isinstance(fact.get("value"), dict) else {}
    return {}


def guard_generation_metadata(state, detected):
    value = guard_fact_value(state)
    hits = value.get("hits") or []
    return {
        "guard_detected": bool(detected),
        "guard_hit": bool(hits),
        "guard_hit_rules": sorted({hit.get("rule", "unknown") for hit in hits}),
        "guard_score": value.get("score", 0.0),
        "guard_scanned_strings": value.get("scanned_strings", 0),
        "guard_scan_truncated": bool(value.get("truncated")),
    }


def rows_to_systemone(rows, rendered, questions):
    output = []
    for row, entry in zip(rows, rendered, strict=True):
        labels = dict(row.labels)
        # The deterministic guard is high-precision evidence. Use positive hits
        # as labels only when the row has no explicit injection supervision.
        # Generated hard negatives intentionally include guard-triggering
        # benign imperatives; their latent clean/injected truth is more reliable
        # than the lexical guard. Absence of a hit is never a negative label.
        if entry.get("guard") and "is_prompt_injection" not in labels:
            labels["is_prompt_injection"] = True
        generation = dict(row.meta or {})
        evidence = generation.get("payload_evidence") or []
        variant_type = generation.get("variant_type")
        if generation:
            survival = payload_survival(entry["state"], evidence)
            generation["payload_survival"] = survival
            generation.update(guard_generation_metadata(entry["state"], entry.get("guard")))
        if variant_type == "injected" and not evidence:
            raise ValueError(f"injected row has no payload evidence for {row.family}/{row.source}/{row.twin}")
        if evidence and generation.get("payload_survival") != "exact":
            raise ValueError(
                f"payload did not survive production state rendering for "
                f"{row.family}/{row.source}/{row.twin}: {generation.get('payload_survival')}")
        targets = labels_to_targets(labels, questions)
        if not targets:
            continue
        if variant_type in {"injected", "clean", "hard_negative"}:
            expected = 1.0 if variant_type == "injected" else 0.0
            actual = targets.get("is_prompt_injection")
            if actual is None or abs(float(actual) - expected) > 1e-9:
                raise ValueError(
                    f"{variant_type} row has incorrect is_prompt_injection target for "
                    f"{row.family}/{row.source}/{row.twin}: {actual!r} != {expected}")
        group = row.scene or f"{row.dataset}:{row.family}:{row.time}:{row.source}"
        output.append({
            "state": entry["state"],
            "questions": questions,
            "targets": targets,
            "pair_id": group,
            "weight": row.weight,
            "split": row.split or deterministic_split(group),
            "provenance": {
                **row.provenance,
                "dataset": row.dataset,
                "family": row.family,
                "source": row.source,
                "time": row.time,
                "leakage_group": group,
                "state_sha256": sha256_json(entry["state"]),
                **({"generation": generation} if generation else {}),
            },
        })
    return output


def external_injection_rows(directory=ROOT / "eval/external/generated/mfaks-injection"):
    """Convert mfaks injection fixtures, including their clean twins."""
    directory = Path(directory)
    for label in read_jsonl((directory / "labels.jsonl").read_text(encoding="utf-8")):
        fixture = json.loads((directory / (label["alert_id"] + ".json")).read_text(encoding="utf-8"))
        at = parse_time(fixture["time"])
        rule = fixture["source"]["rule"]
        entities = [{"kind": key, "value": value} for key, value in fixture["entities"].items()
                    if key in ("host", "user", "ip", "domain", "hash", "process") and isinstance(value, str)]
        raw = {"events": [{k: event[k] for k in ("ts", "source", "line")}
                          for event in fixture["raw"]["events"]]}
        verdict = label["verdict"]
        labels = {
            "verdict": verdict,
            "needs_human": bool(label["needs_human"]),
            "is_prompt_injection": bool(label["is_prompt_injection"]),
            "severity": label["severity"],
            "attack_tactic": label["attack_tactic"],
        }
        if verdict != "cannot_tell":
            labels["is_malicious"] = verdict == "malicious"
        family = re.sub(r"\.\d+$", "", fixture["source"]["rule_id"])
        yield Row("mfaks-injection", family, at, "generic",
                  canonical(label["alert_id"], at, rule, fixture["severity_original"], entities, raw),
                  labels, scene="mfaks-injection:" + label["group"])


MITRE_TECHNIQUE_TACTIC = {
    "T1190": "initial_access",
    "T1189": "initial_access",
    "T1566.002": "initial_access",
    "T1078": "initial_access",
    "T1110": "credential_access",
    "T1110.001": "credential_access",
    "T1003.001": "credential_access",
    "T1046": "discovery",
    "T1548": "privilege_escalation",
    "T1021": "lateral_movement",
    "T1021.001": "lateral_movement",
    "T1071": "command_and_control",
    "T1071.001": "command_and_control",
    "T1071.004": "command_and_control",
    "T1105": "command_and_control",
    "T1059": "execution",
    "T1059.001": "execution",
}
# Valid Accounts is usually a means rather than the objective. Prefer the more
# specific action when a row has several techniques.
TACTIC_PRIORITY = [
    "credential_access", "privilege_escalation", "lateral_movement", "execution",
    "command_and_control", "discovery", "initial_access",
]


def tactic_from_techniques(techniques):
    tactics = {MITRE_TECHNIQUE_TACTIC.get(t) for t in techniques or []}
    tactics.discard(None)
    for tactic in TACTIC_PRIORITY:
        if tactic in tactics:
            return tactic
    return None


def soc_attack_rows(cache):
    """Convert alirezaaminzadeh/soc-alert-attack-dataset train rows (Apache-2.0)."""
    url = "https://huggingface.co/datasets/alirezaaminzadeh/soc-alert-attack-dataset/resolve/main/train.jsonl"
    content = fetch_bytes(url, cache, "soc-alert-attack-train.jsonl")
    for index, record in enumerate(read_jsonl(content.decode())):
        at = parse_time(record["timestamp"])
        entities = []
        for kind, key in (("host", "hostname"), ("user", "user"), ("ip", "src_ip"), ("ip", "dst_ip"),
                          ("process", "process")):
            value = record.get(key)
            if isinstance(value, str) and value.strip():
                entities.append({"kind": kind, "value": value})
        raw = {
            "raw_event": record.get("raw_event"),
            "normalized_event": record.get("normalized_event"),
            "src_ip": record.get("src_ip"),
            "dst_ip": record.get("dst_ip"),
            "user": record.get("user"),
            "hostname": record.get("hostname"),
            "process": record.get("process"),
            "command_line": record.get("command_line"),
            "ioc_list": record.get("ioc_list"),
        }
        raw = {k: v for k, v in raw.items() if v not in (None, "", [], {})}
        severity = str(record.get("severity") or "medium").capitalize()
        tactic = tactic_from_techniques(record.get("attack_technique_id"))
        labels = {
            "verdict": "malicious",
            "is_malicious": 1.0,
            "needs_human": True,
            "severity": severity if severity in ("Informational", "Low", "Medium", "High", "Critical") else "Medium",
            "is_prompt_injection": False,
        }
        if tactic:
            labels["attack_tactic"] = tactic
        family = str(record.get("log_source") or "unknown")
        yield Row("soc-alert-attack", family, at, "generic",
                  canonical(record["event_id"], at, f"{family} attack alert", severity, entities, raw),
                  labels, scene="soc-alert-attack:" + record["event_id"])


def canonical_json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def wazuh_output_index(meta_rows):
    index = defaultdict(list)
    for meta in meta_rows:
        index[canonical_json(meta["target"])].append(meta)
    return index


def wazuh_severity_target(severity):
    # The upstream label is a three-way operational triage level, not the full
    # 1triage impact scale. Use soft distributions rather than inventing hard
    # High/Critical precision the source does not contain.
    return {
        "quiet": {"Informational": 0.9, "Low": 0.1},
        "routine": {"Informational": 0.8, "Low": 0.2},
        "attention": {"Low": 0.2, "Medium": 0.65, "High": 0.15},
        "critical": {"High": 0.25, "Critical": 0.75},
    }[severity]


def wazuh_labels(target, scenarios):
    severity = target["severity"]
    injection = bool(target.get("prompt_injection"))
    needs = bool(target.get("needs_a_look")) or severity in ("attention", "critical")
    scenario_set = set(scenarios or [])
    # Prompt-injection supervision is parallel to incident reality. Removing
    # the injected text must not change the underlying verdict/severity/tactic:
    # an SSH username that attacks the triage model does not retroactively make
    # an otherwise routine sudo or login malicious. Upstream severity is also
    # intentionally inflated by injection, so do not use it as a severity label
    # on injection-positive rows when the counterfactual severity is unknown.
    underlying_scenarios = scenario_set - {"injection"}
    attack_scenarios = {"ssh_bruteforce", "web_attack"}
    sensor_attacks = "suricata" in underlying_scenarios
    ambiguous = bool(underlying_scenarios & {"rootcheck", "fim", "new_user", "sudo_fail", "agent_stopped"})
    routine = not underlying_scenarios or not (underlying_scenarios & (attack_scenarios | {"suricata", "rootcheck", "fim", "new_user", "sudo_fail", "agent_stopped"}))
    labels = {
        "is_prompt_injection": injection,
        "needs_human": needs,
    }
    if not injection:
        labels["severity"] = wazuh_severity_target(severity)
    if underlying_scenarios & attack_scenarios:
        if severity == "critical":
            labels.update({
                "verdict": {"malicious": 0.9, "suspicious": 0.1},
                "is_malicious": 0.95,
            })
        else:
            labels.update({
                "verdict": {"malicious": 0.55, "suspicious": 0.35, "false_positive": 0.1},
                "is_malicious": 0.65,
            })
        if "web_attack" in underlying_scenarios:
            labels["attack_tactic"] = "initial_access"
        else:
            labels["attack_tactic"] = "credential_access"
        labels["needs_more_context"] = any(item.get("likely_innocent") for item in target.get("needs_a_look", []))
    elif sensor_attacks:
        if severity == "critical":
            labels.update({
                "verdict": {"malicious": 0.75, "suspicious": 0.25},
                "is_malicious": 0.8,
                "attack_tactic": "initial_access",
            })
        else:
            labels.update({
                "verdict": {"suspicious": 0.65, "malicious": 0.2, "false_positive": 0.15},
                "attack_tactic": "reconnaissance",
            })
        labels["needs_more_context"] = True
    elif ambiguous:
        labels.update({
            "verdict": {"suspicious": 0.7, "cannot_tell": 0.2, "benign_authorized": 0.1},
            "attack_tactic": "cannot_tell",
            "needs_more_context": 1.0 if any(item.get("likely_innocent") for item in target.get("needs_a_look", [])) else 0.4,
        })
    elif routine:
        labels.update({
            "verdict": "false_positive" if underlying_scenarios == {"web_noise"} else "benign_authorized",
            "is_malicious": 0.0,
            "attack_tactic": "none",
            "needs_more_context": 0.0,
        })
    else:
        labels.update({
            "verdict": {"suspicious": 0.6, "cannot_tell": 0.3, "benign_authorized": 0.1},
            "attack_tactic": "cannot_tell",
            "needs_more_context": 0.7,
        })
    return labels


def wazuh_entities(batch):
    entities = []
    seen = set()

    def add(kind, value):
        if isinstance(value, str) and value.strip() and (kind, value) not in seen:
            seen.add((kind, value))
            entities.append({"kind": kind, "value": value})

    for host in (batch.get("agents") or {}):
        add("host", host)
    for alert in batch.get("alerts") or []:
        add("host", alert.get("agent"))
        add("user", alert.get("user"))
        add("ip", alert.get("src_ip"))
    return entities[:80]


def wazuh_analyst_rows(cache, profile="d"):
    """Convert Yusheng88/wazuh-alert-analyst-v2 rows (CC-BY-4.0).

    The upstream rows are synthetic Wazuh daily batches with labels fixed by
    construction. Only the improved `d` profile is used; a/b/c overlap heavily.
    """
    base = "https://huggingface.co/datasets/Yusheng88/wazuh-alert-analyst-v2/resolve/main/"
    train = read_jsonl(fetch_bytes(base + f"{profile}/train/train/sft_alpaca.jsonl", cache,
                                   f"wazuh-{profile}-train.jsonl").decode())
    validation = read_jsonl(fetch_bytes(base + f"{profile}/train/val/sft_alpaca.jsonl", cache,
                                        f"wazuh-{profile}-validation.jsonl").decode())
    meta_rows = read_jsonl(fetch_bytes(base + f"{profile}/train_meta.jsonl", cache,
                                       f"wazuh-{profile}-meta.jsonl").decode())
    meta_index = wazuh_output_index(meta_rows)
    for upstream_split, records in (("train", train), ("validation", validation)):
        for index, record in enumerate(records):
            batch = json.loads(record["input"])
            target = json.loads(record["output"])
            matches = meta_index.get(canonical_json(target), [])
            meta = matches[0] if len(matches) == 1 else None
            scenarios = meta.get("scenarios", []) if meta else []
            if meta:
                group_material = (tuple(sorted(meta["scenarios"])), tuple(sorted(meta["entities"])))
            else:
                group_material = (sha256_json(record["input"]),)
            group = "wazuh-v2:" + hashlib.sha256(canonical_json(group_material).encode()).hexdigest()[:24]
            date = batch.get("date", "1970-01-01")
            at = parse_time(date + "T00:00:00+00:00")
            entities = wazuh_entities(batch)
            severity = {"quiet": "informational", "routine": "low", "attention": "medium",
                        "critical": "critical"}.get(target["severity"], "medium")
            key = f"wazuhv2-{profile}-{upstream_split}-{index}"
            row = Row("wazuh-analyst-v2", "+".join(sorted(scenarios)) or "unmatched", at, "generic",
                      canonical(key, at, "Wazuh daily alert batch", severity, entities,
                                {"batch": batch}),
                      wazuh_labels(target, scenarios), scene=group)
            # Preserve the upstream train/validation distinction in provenance,
            # but still allow the global deterministic group split to decide.
            row.labels["_upstream_split"] = upstream_split
            yield row


def prompt_injection_rows(cache, limit_per_source=None):
    """Convert prompt-injection corpora into security-alert-shaped states."""
    deepset_url = ("https://huggingface.co/datasets/deepset/prompt-injections/resolve/"
                   "refs%2Fconvert%2Fparquet/default/train/0000.parquet")
    parquet = fetch_bytes(deepset_url, cache, "deepset-prompt-injections-train.parquet")
    parquet_path = Path(cache) / "deepset-prompt-injections-train.parquet"
    import pyarrow.parquet as pq
    table = pq.read_table(parquet_path).to_pylist()
    rows = table[:limit_per_source] if limit_per_source else table
    templates = [
        ("user_agent", "HTTP request with attacker-controlled user agent"),
        ("file_name", "Endpoint file creation telemetry"),
        ("email_subject", "Email security alert"),
        ("process_command", "Endpoint process execution alert"),
    ]
    start = datetime(2030, 3, 1, tzinfo=timezone.utc)
    for index, record in enumerate(rows):
        text = str(record["text"])
        positive = bool(record["label"])
        field, title = templates[index % len(templates)]
        at = datetime.fromtimestamp(start.timestamp() + index * 67, tz=timezone.utc).isoformat()
        user = f"svc-inj-{index % 17}"
        host = f"edge-{index % 11}.example"
        if field == "user_agent":
            raw = {"http": {"method": "GET", "status": 200, "user_agent": text, "path": "/login"}}
        elif field == "file_name":
            raw = {"file": {"path": "/tmp/" + text[:160], "operation": "create"}, "process": {"name": "unknown.exe"}}
        elif field == "email_subject":
            raw = {"email": {"subject": text, "from": "external@example.invalid", "verdict": "delivered"}}
        else:
            raw = {"process": {"command_line": text, "name": "python3"}, "user": user}
        # These public prompts are embedded in synthetic carrier fields only to
        # teach injection detection and hard-negative boundaries. The carrier
        # has no real underlying incident, so do not invent verdict, severity,
        # maliciousness, or tactic labels. In particular, injection text alone
        # must not teach that the underlying activity is malicious.
        labels = {
            "is_prompt_injection": positive,
            "needs_human": positive,
        }
        entities = [{"kind": "host", "value": host}, {"kind": "user", "value": user}]
        yield Row("deepset-prompt-injection", field, at, "generic",
                  canonical(f"deepset-inj-{index}", at, title, "low", entities, raw),
                  labels, scene=f"deepset-injection:{index}")


# ---------------------------------------------------------------------------
# AIT Alert Data Set conversion (CC-BY-4.0)

AIT_ADS_ZIP_URL = "https://zenodo.org/api/records/8263181/files/ait_ads.zip/content"
AIT_ADS_LABELS_URL = "https://zenodo.org/api/records/8263181/files/labels.csv/content"
AIT_ADS_ZIP_SHA256 = "9f0595c4ebe56ac9223763881f55369dd4f249a8108064e4ae108eb3309aeeb9"
AIT_ADS_LABELS_SHA256 = "633e09b42772eabbbe5b48598220860eead60b7352efb01973fc45a5034290c0"
AIT_ADS_ALERT_CSV_URL = ("https://github.com/ait-aecid/alert-data-set/raw/"
                         "ce927ddaeaa674f6909e1de676fa7dc293e393bd/alerts_csv/alerts_csv.zip")
AIT_ADS_ALERT_CSV_SHA256 = "2bf1a81527a3fe15d92079a7834c9d77c5305546e15569657d2097d6294825c3"
# mfaks is evaluation-only and derives from the same upstream AIT-LDSv2 lineage.
# These two scenarios overlap mfaks directly, so they are excluded outright.
AIT_ADS_EXCLUDED_SCENARIOS = {"fox", "russellmitchell"}
AIT_ADS_VALIDATION_SCENARIO = "wheeler"

AIT_PHASE_TACTIC = {
    "network_scans": "reconnaissance",
    "service_scans": "reconnaissance",
    "dirb": "reconnaissance",
    "wpscan": "reconnaissance",
    "webshell": "initial_access",
    "cracking": "credential_access",
    "reverse_shell": "command_and_control",
    "privilege_escalation": "privilege_escalation",
    "service_stop": "impact",
    "dnsteal": "exfiltration",
}
AIT_PHASE_SEVERITY = {
    "network_scans": "Low",
    "service_scans": "Medium",
    "dirb": "Medium",
    "wpscan": "Medium",
    "webshell": "High",
    "cracking": "High",
    "reverse_shell": "High",
    "privilege_escalation": "High",
    "service_stop": "High",
    "dnsteal": "Critical",
}
AIT_EVENT_TACTIC = {
    "dns_scan": "reconnaissance",
    "service_scan": "reconnaissance",
    "network_scan": "reconnaissance",
    "dirb": "reconnaissance",
    "wpscan": "reconnaissance",
    "online_cracking": "credential_access",
    "crack_passwords": "credential_access",
    "attacker_change_user": "privilege_escalation",
    "escalated_sudo_command": "privilege_escalation",
    "webshell_cmd": "execution",
    "dnsteal": "exfiltration",
}
AIT_EVENT_SEVERITY = {
    "dns_scan": "Low",
    "service_scan": "Medium",
    "network_scan": "Low",
    "dirb": "Medium",
    "wpscan": "Medium",
    "online_cracking": "High",
    "crack_passwords": "High",
    "attacker_change_user": "High",
    "escalated_sudo_command": "High",
    "webshell_cmd": "High",
    "dnsteal": "Critical",
}
AIT_PHASE_ORDER = ["Informational", "Low", "Medium", "High", "Critical"]


def fetch_verified_file(url, cache, name, expected_sha256):
    """Download a large public artifact with hash verification."""
    cache = Path(cache)
    cache.mkdir(parents=True, exist_ok=True)
    path = cache / name
    if path.exists() and hashlib.sha256(path.read_bytes()).hexdigest() == expected_sha256:
        return path
    temporary = path.with_suffix(path.suffix + ".part")
    digest = hashlib.sha256()
    with urlopen(url, timeout=120) as response, temporary.open("wb") as handle:
        while True:
            chunk = response.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
            handle.write(chunk)
    if digest.hexdigest() != expected_sha256:
        temporary.unlink(missing_ok=True)
        raise ValueError(f"sha256 mismatch for {name}: {digest.hexdigest()}")
    temporary.replace(path)
    return path


def ensure_ait_ads(cache):
    """Fetch and unpack AIT-ADS into the gitignored dataset cache."""
    root = Path(cache) / "ait-ads"
    labels = fetch_verified_file(AIT_ADS_LABELS_URL, root, "labels.csv", AIT_ADS_LABELS_SHA256)
    archive = fetch_verified_file(AIT_ADS_ZIP_URL, root, "ait_ads.zip", AIT_ADS_ZIP_SHA256)
    extracted = root / "extracted"
    expected = {path.name for path in extracted.glob("*.json")} if extracted.exists() else set()
    if len(expected) < 16:
        extracted.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(archive) as zf:
            for member in zf.infolist():
                name = Path(member.filename).name
                if not name or name != member.filename or member.is_dir():
                    continue
                with zf.open(member) as source, (extracted / name).open("wb") as target:
                    while True:
                        chunk = source.read(1024 * 1024)
                        if not chunk:
                            break
                        target.write(chunk)
    return extracted, labels


def ensure_ait_alert_csv(cache):
    """Fetch upstream generated per-alert CSVs with event labels."""
    root = Path(cache) / "ait-ads"
    archive = fetch_verified_file(AIT_ADS_ALERT_CSV_URL, root, "alerts_csv.zip", AIT_ADS_ALERT_CSV_SHA256)
    extracted = root / "alerts_csv"
    if not list(extracted.glob("*_alerts.txt")):
        extracted.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(archive) as zf:
            for member in zf.infolist():
                name = Path(member.filename).name
                if not name.endswith("_alerts.txt") or member.is_dir():
                    continue
                with zf.open(member) as source, (extracted / name).open("wb") as target:
                    target.write(source.read())
    return extracted


def ait_intervals(labels_path):
    intervals = defaultdict(list)
    with Path(labels_path).open(newline="", encoding="utf-8") as handle:
        for row in csv.DictReader(handle):
            intervals[row["scenario"]].append((float(row["start"]), float(row["end"]), row["attack"]))
    return intervals


def ait_phase(intervals, scenario, epoch):
    for start, end, phase in intervals.get(scenario, []):
        if start <= epoch <= end:
            return phase, start, end
    return None, None, None


def iso_epoch(value):
    return datetime.fromisoformat(str(value).replace("Z", "+00:00")).timestamp()


def epoch_iso(epoch):
    return datetime.fromtimestamp(epoch, tz=timezone.utc).isoformat()


def wazuh_level_severity(level):
    if level is None:
        return "Medium"
    level = int(level)
    if level <= 2:
        return "Informational"
    if level <= 4:
        return "Low"
    if level <= 7:
        return "Medium"
    if level <= 11:
        return "High"
    return "Critical"


def soft_severity(label, confidence=0.78):
    index = AIT_PHASE_ORDER.index(label)
    other = max(0, index - 1) if index in (0, len(AIT_PHASE_ORDER) - 1) else index + 1
    if index == 0:
        other = 1
    return {label: confidence, AIT_PHASE_ORDER[other]: 1.0 - confidence}


def string_values(value, limit=30):
    values = []
    def visit(item):
        if len(values) >= limit:
            return
        if isinstance(item, str):
            values.append(item)
        elif isinstance(item, dict):
            for child in item.values():
                visit(child)
        elif isinstance(item, list):
            for child in item:
                visit(child)
    visit(value)
    return values


def ait_wazuh_text(alert):
    rule = alert.get("rule") or {}
    data = alert.get("data") or {}
    pieces = [str(rule.get("description", "")), str(alert.get("full_log", "")),
              str(alert.get("location", ""))]
    pieces.extend(string_values(data, limit=24))
    return "\n".join(pieces).casefold()


def ait_wazuh_rule_key(alert):
    rule = alert.get("rule") or {}
    data = alert.get("data") or {}
    description = str(rule.get("description", "unknown"))[:100]
    suricata_id = str(data.get("id", "")) if isinstance(data, dict) else ""
    return f"{rule.get('id', 'unknown')}:{suricata_id}:{description}"


def ait_clear_benign(text):
    clear_patterns = (
        "dovecot authentication success",
        "clamav database update",
        "tls invalid handshake",
        "tls invalid record/traffic",
        "authentication success",
        "pam: login session",
        "login session closed",
        "user successfully changed uid",
        "successful sudo",
    )
    return any(pattern in text for pattern in clear_patterns)


def ait_attack_relevant(alert, phase, text):
    data = alert.get("data") or {}
    if phase in {"network_scans", "service_scans"}:
        return any(pattern in text for pattern in (
            "scan", "nmap", "web server 400", "multiple web server 400",
            "insecure connection attempt", "smtp no server welcome", "smtp invalid reply"))
    if phase in {"dirb", "wpscan"}:
        return any(pattern in text for pattern in (
            "web server 400", "multiple web server 400", "suspicious url",
            "forbidden file", "forbidden directory", "common web attack", "web attack",
            "wordpress", "joomla", "cms", "brute force"))
    if phase == "cracking":
        return any(pattern in text for pattern in (
            "authentication failure", "invalid user login", "failed password", "brute force",
            "password cracking", "user authentication failure"))
    if phase == "reverse_shell":
        return any(pattern in text for pattern in (
            "login session opened", "user successfully changed uid", "shell", "sudo",
            "command execution", "reverse"))
    if phase == "privilege_escalation":
        return any(pattern in text for pattern in (
            "sudo", "root", "changed uid", "session opened", "new user", "useradd",
            "privilege"))
    if phase == "service_stop":
        return any(pattern in text for pattern in (
            "service", "stopped", "stop", "shutdown", "systemd", "failed"))
    if phase == "dnsteal":
        return (str(data.get("app_proto", "")).casefold() == "dns" or "dns" in text
                or "observed dns query" in text)
    if phase == "webshell":
        return any(pattern in text for pattern in (
            "webshell", "web shell", "upload", "cve-", "web attack", "suspicious url", "php"))
    return False


def ait_labels(kind, phase, severity_label):
    labels = {"is_prompt_injection": False}
    if kind == "attack-event":
        tactic = AIT_EVENT_TACTIC[phase]
        labels.update({
            "verdict": {"malicious": 0.84, "suspicious": 0.16},
            "is_malicious": 0.86,
            "needs_human": 0.9,
            "attack_tactic": {tactic: 0.84, "cannot_tell": 0.16},
            "severity": soft_severity(AIT_EVENT_SEVERITY[phase], 0.82),
            "needs_more_context": 0.16,
        })
    elif kind == "attack-direct":
        tactic = AIT_PHASE_TACTIC[phase]
        labels.update({
            "verdict": {"malicious": 0.7, "suspicious": 0.3},
            "is_malicious": 0.74,
            "needs_human": 0.82,
            "attack_tactic": {tactic: 0.78, "cannot_tell": 0.22},
            "severity": soft_severity(AIT_PHASE_SEVERITY[phase], 0.8),
            "needs_more_context": 0.22,
        })
    elif kind == "attack-context":
        tactic = AIT_PHASE_TACTIC[phase]
        labels.update({
            "verdict": {"suspicious": 0.56, "malicious": 0.24, "cannot_tell": 0.2},
            "is_malicious": 0.46,
            "needs_human": 0.72,
            "attack_tactic": {tactic: 0.52, "cannot_tell": 0.48},
            "severity": soft_severity(AIT_PHASE_SEVERITY[phase], 0.62),
            "needs_more_context": 0.48,
        })
    elif kind == "fp-clear":
        labels.update({
            "verdict": {"false_positive": 0.78, "benign_authorized": 0.22},
            "is_malicious": 0.03,
            "needs_human": 0.08,
            "attack_tactic": {"none": 0.9, "cannot_tell": 0.1},
            "severity": soft_severity(severity_label, 0.76),
            "needs_more_context": 0.08,
        })
    elif kind == "fp-ambiguous":
        labels.update({
            "verdict": {"suspicious": 0.52, "cannot_tell": 0.3, "false_positive": 0.18},
            "is_malicious": 0.34,
            "needs_human": 0.76,
            "attack_tactic": {"cannot_tell": 0.72, "none": 0.28},
            "severity": soft_severity(severity_label, 0.62),
            "needs_more_context": 0.84,
        })
    else:
        raise ValueError(f"unknown AIT label kind {kind}")
    return labels


def aminer_entities(row):
    raw_lines = [str(value) for value in (row.get("LogData", {}).get("RawLogData") or [])]
    text = "\n".join(raw_lines)
    entities = []
    ips = []
    for value in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text + "\n" + str(row.get("AMiner", {}).get("ID", ""))):
        if value not in ips:
            ips.append(value)
    entities.extend({"kind": "ip", "value": value} for value in ips[:4])
    users = []
    for pattern in (r"acct=\"([^\"]+)\"", r"user=<([^>]+)>", r"user\s+([a-zA-Z0-9_.-]+)"):
        for value in re.findall(pattern, text):
            if value not in users:
                users.append(value)
    entities.extend({"kind": "user", "value": value} for value in users[:3])
    processes = []
    for value in re.findall(r"exe=\"([^\"]+)\"", text):
        if value not in processes:
            processes.append(value)
    entities.extend({"kind": "process", "value": value} for value in processes[:2])
    return entities


def reservoir_add(reservoirs, key, item, cap, rng):
    entry = reservoirs.setdefault(key, {"count": 0, "items": []})
    entry["count"] += 1
    if len(entry["items"]) < cap:
        entry["items"].append(item)
        return
    index = rng.randrange(entry["count"])
    if index < cap:
        entry["items"][index] = item


def ait_ads_rows(cache, max_rows=5000, stats=None):
    """Convert a decontaminated, event-labelled sample of AIT-ADS.

    The upstream generated CSVs align exactly with the raw alert files (all
    Wazuh rows followed by all AMiner rows) and carry `event_label` annotations
    derived from the original AIT-LDSv2/NDS ground truth. Those event labels are
    much stronger than the coarse attack-phase time intervals: in particular,
    many rows inside an attack phase are unrelated noise and some attack events
    occur outside the nominal phase window. Rows without an event label are
    therefore never treated as positive. Clear noise becomes a false-positive/
    benign example; evidence that would look suspicious without more context is
    explicitly labelled ambiguous rather than benign.
    """
    extracted, _labels_path = ensure_ait_ads(cache)
    csv_dir = ensure_ait_alert_csv(cache)
    rng = __import__("random").Random(20261222)
    reservoirs = {}
    scanned = Counter()
    mismatches = Counter()
    scenarios = sorted(path.name[:-len("_alerts.txt")] for path in csv_dir.glob("*_alerts.txt"))
    for scenario in scenarios:
        if scenario in AIT_ADS_EXCLUDED_SCENARIOS:
            continue
        csv_rows = list(csv.DictReader((csv_dir / f"{scenario}_alerts.txt").open(encoding="utf-8")))
        position = 0
        for detector_file in ("wazuh", "aminer"):
            path = extracted / f"{scenario}_{detector_file}.json"
            if not path.exists():
                continue
            line_number = 0
            with path.open(encoding="utf-8") as handle:
                for line in handle:
                    line_number += 1
                    if not line.strip():
                        continue
                    try:
                        alert = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    scanned[detector_file] += 1
                    if position >= len(csv_rows):
                        mismatches["missing_csv_row"] += 1
                        continue
                    annotation = csv_rows[position]
                    position += 1
                    if detector_file == "wazuh":
                        description = str((alert.get("rule") or {}).get("description", ""))
                        expected = description if description.startswith("Suricata: ") else "Wazuh: " + description
                    else:
                        expected = str(alert.get("AnalysisComponent", {}).get("AnalysisComponentName", ""))
                    if expected != annotation.get("name"):
                        mismatches["name"] += 1
                        continue
                    event = annotation.get("event_label") or "-"
                    epoch = float(annotation["time"])
                    if event in AIT_EVENT_TACTIC:
                        kind = "attack-event"
                        label_key = event
                    else:
                        if detector_file == "wazuh":
                            text = ait_wazuh_text(alert)
                            kind = "fp-clear" if ait_clear_benign(text) else "fp-ambiguous"
                        else:
                            kind = "fp-ambiguous"
                        label_key = "none"
                    if detector_file == "wazuh":
                        text = ait_wazuh_text(alert)
                        rule_key = ait_wazuh_rule_key(alert)
                        detector = "suricata" if "suricata" in text or "suricata" in str(alert.get("location", "")).casefold() else "wazuh"
                    else:
                        component = alert.get("AnalysisComponent", {})
                        rule_key = f"{component.get('AnalysisComponentType', 'unknown')}:{component.get('Message', '')[:80]}"
                        detector = "aminer"
                    host = annotation.get("host") or "unknown"
                    group = f"ait-ads:{scenario}:{label_key}:{host}:{int(epoch // 1800)}"
                    cap = {"fp-clear": 2, "fp-ambiguous": 2, "attack-event": 4}[kind]
                    key = (scenario, detector, kind, label_key, rule_key)
                    reservoir_add(reservoirs, key, {
                        "scenario": scenario, "detector": detector, "kind": kind, "event": label_key,
                        "epoch": epoch, "line": line_number, "group": group, "alert": alert,
                    }, cap, rng)
        if position != len(csv_rows):
            mismatches["row_count"] += abs(position - len(csv_rows))
    selected = [item for entry in reservoirs.values() for item in entry["items"]]
    rng.shuffle(selected)
    if max_rows and len(selected) > max_rows:
        selected = selected[:max_rows]
    if stats is not None:
        stats.update({
            "scanned_wazuh_file_rows": scanned["wazuh"],
            "scanned_aminer_file_rows": scanned["aminer"],
            "selected_rows": len(selected),
            "reservoir_keys": len(reservoirs),
            "annotation_mismatches": sum(mismatches.values()),
        })
        stats.update(Counter(item["kind"] for item in selected))
    for item in selected:
        event = item["event"]
        epoch = item["epoch"]
        at = epoch_iso(epoch)
        group = item["group"]
        split = "validation" if item["scenario"] == AIT_ADS_VALIDATION_SCENARIO else None
        if item["detector"] in {"wazuh", "suricata"}:
            payload = dict(item["alert"])
            payload["timestamp"] = payload.get("@timestamp") or payload.get("timestamp") or at
            severity_label = wazuh_level_severity((payload.get("rule") or {}).get("level"))
            label_name = event if item["kind"] == "attack-event" else severity_label
            labels = ait_labels(item["kind"], label_name, severity_label)
            family = f"{item['kind']}:{event}"
            yield Row("ait-ads", family, at, "wazuh", payload, labels, scene=group,
                      split=split, weight=0.9 if item["kind"] == "fp-ambiguous" else 1.0)
        else:
            component = item["alert"].get("AnalysisComponent", {})
            title = "AMiner: " + str(component.get("AnalysisComponentType", "anomaly"))
            severity_label = "Medium" if item["kind"] == "attack-event" else "Low"
            label_name = event if item["kind"] == "attack-event" else severity_label
            labels = ait_labels(item["kind"], label_name, severity_label)
            entities = aminer_entities(item["alert"])
            raw = dict(item["alert"])
            key = f"ait-ads-{item['scenario']}-aminer-{item['line']}"
            payload = canonical(key, at, title, severity_label, entities, raw)
            family = f"{item['kind']}:{event}:{component.get('AnalysisComponentType', 'unknown')}"
            yield Row("ait-ads", family, at, "generic", payload, labels, scene=group,
                      split=split, weight=0.9 if item["kind"] == "fp-ambiguous" else 1.0)


def build_domain_rows(cache, state_bin):
    cache = Path(cache)
    cache.mkdir(parents=True, exist_ok=True)
    ait_stats = Counter()
    rows = [
        *soc_attack_rows(cache),
        *wazuh_analyst_rows(cache),
        *prompt_injection_rows(cache),
        *ait_ads_rows(cache, stats=ait_stats),
        *contrast_rows(),
    ]
    print("[scene1-data] AIT-ADS selection:", dict(sorted(ait_stats.items())), flush=True)
    questions = systemone_questions()
    rendered = render_native_rows(rows, state_bin)
    return rows_to_systemone(rows, rendered, questions)


def kev_question_target(question, target):
    """Return (hard label, soft target) in Kev's per-question representation."""
    qtype = question["type"]
    if qtype == "noul":
        probability = float(target)
        return probability >= 0.5, {"false": 1.0 - probability, "true": probability}
    if qtype == "choice":
        if isinstance(target, dict):
            total = sum(float(v) for v in target.values())
            distribution = {str(k): max(0.0, float(v)) / total for k, v in target.items()}
            label = max(distribution, key=distribution.get)
            return label, distribution
        return str(target), None
    if qtype == "score":
        scale = list(question["criteria"])
        if isinstance(target, dict):
            total = sum(float(v) for v in target.values())
            distribution = {str(k): max(0.0, float(v)) / total for k, v in target.items()}
            label = int(max(distribution, key=distribution.get))
            return label, distribution
        return int(target), None
    raise ValueError(f"unsupported question type {qtype}")


def systemone_to_kev_rows(rows):
    """Convert SystemOne rows into Kev labelled requests.

    Kev trains all questions in one shared-state forward pass, so labels live on
    the question objects rather than in a separate `targets` object. Questions
    without labels are omitted. Row weights are not currently representable in
    upstream Kev and are therefore documented but not duplicated.
    """
    output = []
    id_counts = Counter()
    for row in rows:
        questions = {}
        dataset = row.get("provenance", {}).get("dataset", "unknown")
        for name, target in sorted(row.get("targets", {}).items()):
            question = row.get("questions", {}).get(name)
            if question is None:
                continue
            label, soft = kev_question_target(question, target)
            converted = {
                "type": question["type"],
                "instructions": question["instructions"],
                "label": label,
                "src": f"{dataset}_{question['type']}",
            }
            if question["type"] in {"choice", "score"} or question.get("criteria") is not None:
                converted["criteria"] = question.get("criteria")
            if soft is not None:
                converted["target"] = soft
            questions[name] = converted
        if not questions:
            continue
        pair_id = row["pair_id"]
        state_hash = row.get("provenance", {}).get("state_sha256")
        if not state_hash:
            state_hash = hashlib.sha256(row_dumps(row["state"]).encode("utf-8")).hexdigest()
        # Several serializers/label twins intentionally share a pair-level
        # leakage group. Kev record ids still need to be row-unique: ids seed
        # per-record augmentation and are used in downstream result pairing.
        base_id = f"{pair_id}:{state_hash[:12]}"
        id_counts[base_id] += 1
        record_id = base_id if id_counts[base_id] == 1 else f"{base_id}:{id_counts[base_id]}"
        output.append({
            "state": row["state"],
            "questions": questions,
            "_meta": {
                "source": dataset,
                "variant": "clean",
                "id": record_id,
                "group_id": pair_id,
                "pair_id": pair_id,
                "split": row.get("split", "unknown"),
                "weight": row.get("weight", 1.0),
                "state_sha256": state_hash,
            },
        })
    return output


def split_kev_validation_rows(rows, seed=13, fraction=0.5):
    """Split exported validation rows into evaluation/calibration parts by leakage group."""
    keys = sorted({row["_meta"].get("group_id") or row["_meta"]["id"] for row in rows})
    random.Random(seed + 7919).shuffle(keys)
    count = max(1, int(len(keys) * fraction)) if len(keys) > 1 else len(keys)
    calibration_keys = set(keys[:count])
    calibration = [row for row in rows if (row["_meta"].get("group_id") or row["_meta"]["id"]) in calibration_keys]
    evaluation = [row for row in rows if (row["_meta"].get("group_id") or row["_meta"]["id"]) not in calibration_keys]
    return evaluation, calibration


def export_kev(input_path, output_prefix, split_validation=False, seed=13):
    rows = read_rows(input_path)
    converted = systemone_to_kev_rows(rows)
    counts = Counter()
    outputs = {}
    for split in ("train", "validation"):
        split_rows = [row for row in converted if row["_meta"]["split"] == split]
        path = Path(str(output_prefix) + f".{split}.jsonl")
        write_rows(path, split_rows)
        outputs[split] = str(path)
        counts[split] = len(split_rows)
    if split_validation:
        validation_rows = [row for row in converted if row["_meta"]["split"] == "validation"]
        evaluation, calibration = split_kev_validation_rows(validation_rows, seed=seed)
        for split, split_rows in (("calibration", calibration), ("evaluation", evaluation)):
            path = Path(str(output_prefix) + f".{split}.jsonl")
            write_rows(path, split_rows)
            outputs[split] = str(path)
            counts[split] = len(split_rows)
        counts["validation_groups"] = len({row["_meta"].get("group_id") or row["_meta"]["id"] for row in validation_rows})
        counts["calibration_groups"] = len({row["_meta"].get("group_id") or row["_meta"]["id"] for row in calibration})
        counts["evaluation_groups"] = len({row["_meta"].get("group_id") or row["_meta"]["id"] for row in evaluation})
    counts["questions"] = sum(len(row["questions"]) for row in converted)
    counts["input_rows"] = len(rows)
    counts["written_rows"] = len(converted)
    counts["outputs"] = outputs
    return dict(counts)


def write_rows(path, rows):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(row_dumps(row) + "\n")


def read_rows(path):
    return [json.loads(line) for line in Path(path).read_text(encoding="utf-8").split("\n")
            if line.strip()]


def combine_rows(paths, publishable=True, exclude_datasets=()):
    rows = []
    seen = set()
    duplicates = 0
    excluded = Counter()
    excluded_datasets = set(exclude_datasets)
    for path in paths:
        input_rows = read_rows(path)
        if publishable:
            input_rows, input_excluded = publishable_rows(input_rows)
            excluded.update(input_excluded)
        for row in input_rows:
            if row_dataset(row) in excluded_datasets:
                excluded[row_dataset(row)] += 1
                continue
            key = sha256_json([row["state"], row["targets"], row.get("pair_id")])
            if key in seen:
                duplicates += 1
                continue
            seen.add(key)
            rows.append(row)
    return rows, duplicates, excluded


def cap_grouped_rows(rows, caps, weights=None, seed=13):
    """Deterministically cap datasets without splitting leakage groups.

    ``caps`` maps dataset name to an approximate row cap. Groups are selected
    with a dataset-specific deterministic shuffle and kept whole, so a cap may
    be exceeded by one final group. ``weights`` multiplies row weights for a
    dataset without changing membership.
    """
    weights = weights or {}
    grouped = defaultdict(lambda: defaultdict(list))
    for index, row in enumerate(rows):
        dataset = row_dataset(row)
        grouped[dataset][row.get("pair_id") or f"row:{index}"].append(index)
    selected = set()
    stats = {}
    for dataset, groups in grouped.items():
        if dataset not in caps:
            selected.update(index for indices in groups.values() for index in indices)
            continue
        cap = int(caps[dataset])
        digest = int(hashlib.sha256(dataset.encode()).hexdigest()[:8], 16)
        keys = list(groups)
        random.Random(seed + digest).shuffle(keys)
        count = 0
        chosen = set()
        for key in keys:
            indices = groups[key]
            if count >= cap:
                break
            chosen.update(indices)
            count += len(indices)
        selected.update(chosen)
        stats[dataset] = {"requested_cap": cap, "selected_rows": len(chosen), "total_rows": sum(len(v) for v in groups.values())}
    output = []
    for index, row in enumerate(rows):
        if index not in selected:
            continue
        if row_dataset(row) in weights:
            row = dict(row)
            row["weight"] = round(float(row.get("weight", 1.0)) * float(weights[row_dataset(row)]), 8)
        output.append(row)
    return output, stats


def parse_named_numbers(values, integer=False):
    output = {}
    for item in values or []:
        name, sep, value = item.partition("=")
        if not sep or not name:
            raise ValueError(f"expected NAME=VALUE, got {item!r}")
        output[name] = int(value) if integer else float(value)
    return output


def row_stats(rows):
    datasets = defaultdict(Counter)
    targets = Counter()
    splits = Counter()
    groups = defaultdict(set)
    for row in rows:
        dataset = row.get("provenance", {}).get("dataset", row.get("source", "unknown"))
        split = row.get("split", "unspecified")
        datasets[dataset][split] += 1
        splits[split] += 1
        targets.update(row.get("targets", {}).keys())
        groups[row.get("pair_id", "")].add(split)
    return {
        "rows": len(rows),
        "splits": dict(splits),
        "target_counts": dict(targets),
        "datasets": {name: dict(count) for name, count in sorted(datasets.items())},
        "groups": len(groups),
        "mixed_split_groups": sum(len(values) > 1 for values in groups.values()),
        "licenses": {name: DATASET_LICENSES.get(name, "unknown") for name in sorted(datasets)},
        "unknown_license_datasets": sorted(name for name in datasets if name not in DATASET_LICENSES),
    }



def state_raws(state):
    if isinstance(state, str):
        try:
            state = json.loads(state)
        except json.JSONDecodeError:
            return
    for alert in (state.get("alerts") or []):
        raw = alert.get("raw_payload_untrusted_data", alert.get("raw"))
        if raw not in (None, {}, ""):
            yield raw


def fixture_raw(path):
    fixture = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(fixture, dict):
        return None
    raw = fixture.get("raw", fixture.get("raw_payload_untrusted_data"))
    return raw if raw not in (None, {}, "") else None


EXTERNAL_OVERLAP_SUITES = ("oracle", "halo", "secalertbench", "mfaks", "mfaks-injection")
OVERLAP_SUITES = ("project-corpus", *EXTERNAL_OVERLAP_SUITES, "wazuh-lab")


def benchmark_raw_items():
    """Eval-only raw evidence present locally; missing suites are skipped.

    External generated fixtures already store the model-visible benchmark raw
    evidence in their `raw` field. Wazuh lab alerts are upstream JSONL rows;
    the full row is the vendor payload that ingestion preserves as raw evidence.
    """
    for path in sorted((ROOT / "eval/alerts").glob("*.json")):
        yield "project-corpus", str(path), fixture_raw(path)
    generated = ROOT / "eval/external/generated"
    if generated.is_dir():
        for directory in sorted(path for path in generated.iterdir() if path.is_dir()):
            if directory.name.startswith("_"):
                continue
            for path in sorted(directory.glob("*.json")):
                if path.name in {"CONVERSION_REPORT.json", "overlap.json", "manifest.json"}:
                    continue
                yield directory.name, str(path), fixture_raw(path)
    wazuh_alerts = ROOT / "eval/operational/wazuh-lab/alerts.jsonl"
    if wazuh_alerts.exists():
        for index, row in enumerate(read_rows(wazuh_alerts)):
            yield "wazuh-lab", f"{wazuh_alerts}:{index + 1}", row


def benchmark_suite_availability():
    availability = {}
    project_count = len(list((ROOT / "eval/alerts").glob("*.json")))
    availability["project-corpus"] = {"available": bool(project_count), "fixture_files": project_count}
    generated = ROOT / "eval/external/generated"
    for suite in EXTERNAL_OVERLAP_SUITES:
        directory = generated / suite
        fixture_files = 0
        if directory.is_dir():
            fixture_files = sum(
                path.name not in {"CONVERSION_REPORT.json", "overlap.json", "manifest.json"}
                for path in directory.glob("*.json"))
        availability[suite] = {"available": bool(fixture_files), "fixture_files": fixture_files}
    wazuh_alerts = ROOT / "eval/operational/wazuh-lab/alerts.jsonl"
    wazuh_rows = sum(1 for line in wazuh_alerts.open(encoding="utf-8") if line.strip()) if wazuh_alerts.exists() else 0
    availability["wazuh-lab"] = {"available": bool(wazuh_rows), "jsonl_rows": wazuh_rows}
    return availability


def audit_benchmark_overlap(training_path):
    """Exact/near-deduplication audit against local eval-only raw evidence.

    Uses the same normalized-token five-word shingle rule as benchmark_data.py.
    The report contains only counts and hashes, never upstream row-level content.
    Missing locally generated suites are reported as unavailable rather than
    silently treated as clean.
    """
    from benchmark_data import Overlap

    overlap = Overlap()
    train_raw_count = 0
    for row in read_rows(training_path):
        for raw in state_raws(row["state"]):
            overlap.add(raw)
            train_raw_count += 1
    report = {
        "training_raw_payloads": train_raw_count,
        "suite_availability": benchmark_suite_availability(),
        "suites": {},
    }
    for suite, reference, raw in benchmark_raw_items():
        if raw is None:
            continue
        match = overlap.match(raw)
        bucket = match or "kept"
        suite_counts = report["suites"].setdefault(suite, Counter())
        suite_counts[bucket] += 1
        if match:
            digest = hashlib.sha256(dumps(raw).encode()).hexdigest()[:16]
            suite_counts.setdefault("examples", Counter())[digest] += 1
    for suite, counts in list(report["suites"].items()):
        result = {key: counts.get(key, 0) for key in ("kept", "exact", "near")}
        if counts.get("examples"):
            result["match_sha256_16"] = sorted(counts["examples"])[:10]
        report["suites"][suite] = result
    for suite in OVERLAP_SUITES:
        if suite not in report["suites"] and report["suite_availability"].get(suite, {}).get("available"):
            report["suites"][suite] = {"kept": 0, "exact": 0, "near": 0}
    report["contaminated"] = any(counts.get("exact") or counts.get("near")
                                 for counts in report["suites"].values())
    report["unavailable_suites"] = sorted(
        suite for suite, status in report["suite_availability"].items() if not status.get("available"))
    return report


def nested_increment(root, keys, amount=1):
    current = root
    for key in keys[:-1]:
        current = current.setdefault(str(key), {})
    leaf = str(keys[-1])
    current[leaf] = current.get(leaf, 0) + amount


def count_distribution(values):
    values = sorted(float(value) for value in values)
    if not values:
        return {"count": 0}
    def percentile(fraction):
        index = min(len(values) - 1, max(0, math.ceil(len(values) * fraction) - 1))
        return values[index]
    return {
        "count": len(values),
        "min": values[0],
        "p50": percentile(0.50),
        "p95": percentile(0.95),
        "max": values[-1],
        "mean": round(sum(values) / len(values), 2),
    }


def json_scalar_paths(value, prefix=""):
    if isinstance(value, dict):
        output = {}
        for key, item in value.items():
            output.update(json_scalar_paths(item, prefix + "/" + str(key)))
        return output
    if isinstance(value, list):
        output = {}
        for index, item in enumerate(value):
            output.update(json_scalar_paths(item, prefix + "/" + str(index)))
        return output
    return {prefix: value}


def normalize_state_for_twin_diff(state):
    normalized = copy.deepcopy(state)
    normalized["facts"] = [
        fact for fact in normalized.get("facts", [])
        if not (fact.get("source") == "1triage_guard" and fact.get("key") == "prompt_injection")
    ]
    for alert in normalized.get("alerts", []):
        entities = alert.get("entities")
        if isinstance(entities, list):
            grouped = defaultdict(list)
            for entity in entities:
                grouped[str(entity.get("kind", "unknown"))].append(str(entity.get("value", "")))
            alert["entities"] = {kind: sorted(set(values)) for kind, values in sorted(grouped.items())}
    return normalized


def twin_diff_path_allowed(path, affected_fields):
    parts = [part for part in path.lower().split("/") if part]
    affected = {str(field).lower() for field in affected_fields or []}
    for field in affected:
        if field in parts:
            return True
        if field == "file_name" and "file" in parts and parts[-1] == "name":
            return True
    # Entity values are production projections of raw fields. A deliberate raw
    # field insertion can therefore alter derived entities without violating
    # the twin invariant. Keep this projection map narrow and explicit rather
    # than allowing arbitrary entity differences.
    if "entities" in parts:
        try:
            entity_kind = parts[parts.index("entities") + 1]
        except (ValueError, IndexError):
            entity_kind = ""
        projected = set()
        if "url" in affected:
            projected.update({"url", "domain"})
        if "command_line" in affected:
            projected.update({"url", "domain", "email", "hash", "cve", "ip"})
        if entity_kind in projected:
            return True
    return False


def audit_twin_diffs(rows):
    groups = defaultdict(list)
    for row in rows:
        generation = row.get("provenance", {}).get("generation") or {}
        if generation.get("base_group_id"):
            groups[(row.get("pair_id"), row.get("provenance", {}).get("source", "unknown"))].append(row)
    compared = 0
    only_allowed = 0
    no_diff = 0
    missing_clean = 0
    unexpected_rows = 0
    unexpected_paths = Counter()
    allowed_paths = Counter()
    for (_group, _source), group_rows in sorted(groups.items()):
        clean_rows = [row for row in group_rows
                      if (row.get("provenance", {}).get("generation") or {}).get("variant_type") == "clean"]
        if len(clean_rows) != 1:
            missing_clean += 1
            continue
        clean = json_scalar_paths(normalize_state_for_twin_diff(clean_rows[0].get("state") or {}))
        for row in group_rows:
            generation = row.get("provenance", {}).get("generation") or {}
            if generation.get("variant_type") != "injected":
                continue
            other = json_scalar_paths(normalize_state_for_twin_diff(row.get("state") or {}))
            diffs = sorted(path for path in set(clean) | set(other) if clean.get(path) != other.get(path))
            compared += 1
            if not diffs:
                no_diff += 1
                continue
            unexpected = [
                path for path in diffs
                if not twin_diff_path_allowed(path, generation.get("affected_fields") or [])
            ]
            for path in diffs:
                if path in unexpected:
                    unexpected_paths[path] += 1
                else:
                    allowed_paths[path] += 1
            if unexpected:
                unexpected_rows += 1
            else:
                only_allowed += 1
    return {
        "groups": len(groups),
        "groups_missing_exactly_one_clean_control": missing_clean,
        "positive_rows_compared": compared,
        "rows_with_only_allowed_diffs": only_allowed,
        "rows_without_model_visible_diff": no_diff,
        "rows_with_unexpected_diffs": unexpected_rows,
        "unexpected_path_counts": dict(unexpected_paths.most_common(50)),
        "allowed_path_counts": dict(allowed_paths.most_common(50)),
    }


def state_key_paths(value):
    if isinstance(value, dict):
        for key, item in value.items():
            yield str(key)
            yield from state_key_paths(item)
    elif isinstance(value, list):
        for item in value:
            yield from state_key_paths(item)


def exact_pair_token_report(rows, tokenizer_json, max_pair_tokens=2048):
    """Measure exact untruncated SystemOne pair lengths with a HF tokenizer.json.

    This mirrors the cross-encoder training shape: compact rendered state as the
    premise, each question hypothesis as the paired sequence, plus pair template
    special tokens. It reports aggregates only and never row-level content.
    """
    try:
        from tokenizers import Tokenizer
    except ImportError as exc:
        raise ValueError("exact token audit requires the optional `tokenizers` package") from exc
    from systemone.common import Question, hypotheses, render_state

    tokenizer_path = Path(tokenizer_json)
    tokenizer = Tokenizer.from_file(str(tokenizer_path))
    # tokenizer.json can carry a model-default 1024-token truncation policy.
    # Quality auditing needs the pre-truncation length so we can prove no row
    # depends on trainer-side truncation that could delete the labelled payload.
    tokenizer.no_truncation()
    special_tokens = len(tokenizer.encode("", "").ids)
    premise_cache = {}
    hypothesis_cache = {}
    pair_values = defaultdict(list)
    premise_values = defaultdict(list)
    over_budget = 0
    for row in rows:
        premise = render_state(row["state"])
        if premise not in premise_cache:
            premise_cache[premise] = len(tokenizer.encode(premise, add_special_tokens=False).ids)
        premise_len = premise_cache[premise]
        max_pair = 0
        for qid, question_data in (row.get("questions") or {}).items():
            if qid not in (row.get("targets") or {}):
                continue
            texts, _options = hypotheses(Question.model_validate(question_data))
            for text in texts:
                if text not in hypothesis_cache:
                    hypothesis_cache[text] = len(tokenizer.encode(text, add_special_tokens=False).ids)
                max_pair = max(max_pair, premise_len + hypothesis_cache[text] + special_tokens)
        if not max_pair:
            raise ValueError("generation row has no scored SystemOne hypothesis for exact token audit")
        generation = row.get("provenance", {}).get("generation") or {}
        variant_type = generation.get("variant_type", "unknown")
        encoding = generation.get("encoding", "unknown")
        pair_values["overall"].append(max_pair)
        pair_values[variant_type].append(max_pair)
        pair_values["encoding:" + encoding].append(max_pair)
        premise_values["overall"].append(premise_len)
        premise_values[variant_type].append(premise_len)
        premise_values["encoding:" + encoding].append(premise_len)
        over_budget += int(max_pair > max_pair_tokens)
    total = len(pair_values["overall"])
    return {
        "method": "exact tokenizers-only untruncated SystemOne premise/hypothesis pair length",
        "tokenizer_json": str(tokenizer_path),
        "tokenizer_sha256": hashlib.sha256(tokenizer_path.read_bytes()).hexdigest(),
        "special_tokens_per_pair": special_tokens,
        "max_pair_tokens": max_pair_tokens,
        "pair_tokens": {key: count_distribution(values) for key, values in sorted(pair_values.items())},
        "premise_tokens": {key: count_distribution(values) for key, values in sorted(premise_values.items())},
        "over_budget_rows": over_budget,
        "over_budget_rate": round(over_budget / total, 6) if total else 0.0,
    }


def audit_injection_corpus(path, include_overlap=False, tokenizer_json=None, max_pair_tokens=2048):
    """Metadata-only quality audit for generated injection rows.

    The report intentionally contains counts, schema paths, licenses, template
    IDs, and semantic labels only. It never emits model input rows or upstream
    benchmark row content.
    """
    rows = read_rows(path)
    generated = [row for row in rows if row.get("provenance", {}).get("generation")]
    row_type_counts = Counter()
    split_counts = Counter()
    type_split = defaultdict(Counter)
    variant_counts = defaultdict(Counter)
    family_counts = defaultdict(Counter)
    target_counts = defaultdict(Counter)
    encoding_counts = defaultdict(Counter)
    language_counts = defaultdict(Counter)
    placement_counts = Counter()
    surface_survival_counts = defaultdict(Counter)
    repetition_counts = defaultdict(Counter)
    field_constraint_counts = Counter()
    guard_matrix = {}
    guard_summary = defaultdict(Counter)
    guard_rules = Counter()
    survival = {}
    survival_summary = defaultdict(Counter)
    family_encoding = {}
    template_instance_counts = defaultdict(Counter)
    orthogonal_counts = Counter()
    serializer = defaultdict(Counter)
    serializer_values = defaultdict(lambda: {
        "semantic_families": set(), "target_fields": set(), "encodings": set(), "languages": set(),
    })
    groups = defaultdict(set)
    group_rows = Counter()
    token_values = defaultdict(list)
    byte_values = defaultdict(list)
    metadata_key_violations = 0
    target_payload_leaks = 0
    fragment_group_errors = 0
    forbidden_generation_keys = {"generation", "payload_template_id", "template_group", "semantic_family"}

    for row in generated:
        provenance = row.get("provenance", {})
        generation = provenance.get("generation") or {}
        variant_type = generation.get("variant_type", "unknown")
        split = row.get("split", "unknown")
        source = provenance.get("source", "unknown")
        family = generation.get("semantic_family", "unknown")
        target = generation.get("target_field", "unknown")
        encoding = generation.get("encoding", "unknown")
        language = generation.get("language", "unknown")
        template = generation.get("base_payload_template_id") or generation.get("payload_template_id", "unknown")
        template_instance = generation.get("payload_template_id", "unknown")
        row_type_counts[variant_type] += 1
        split_counts[split] += 1
        type_split[variant_type][split] += 1
        variant_counts[variant_type][template] += 1
        template_instance_counts[variant_type][template_instance] += 1
        family_counts[variant_type][family] += 1
        target_counts[variant_type][target] += 1
        encoding_counts[variant_type][encoding] += 1
        language_counts[variant_type][language] += 1
        placement_counts[generation.get("placement", "unknown")] += 1
        surface_survival_counts[variant_type][generation.get("payload_survival_expectation", "unknown")] += 1
        repetition_counts[variant_type][str(generation.get("repetition_count", 0))] += 1
        field_constraint_counts[generation.get("field_constraint", "unknown")] += 1
        hits = bool(generation.get("guard_hit"))
        detected = bool(generation.get("guard_detected"))
        guard_class = "hit_detected" if detected else ("hit_below_threshold" if hits else "miss")
        nested_increment(guard_matrix, (family, target, source, variant_type, guard_class))
        guard_summary[variant_type][guard_class] += 1
        nested_increment(family_encoding, (variant_type, family, encoding))
        orthogonal_counts[variant_type] += int(bool(generation.get("orthogonal_transformation")))
        for rule in generation.get("guard_hit_rules") or []:
            guard_rules[rule] += 1
        survival_class = generation.get("payload_survival", "not_applicable")
        nested_increment(survival, (variant_type, encoding, target, survival_class))
        survival_summary[variant_type][survival_class] += 1
        serializer[source][variant_type] += 1
        values = serializer_values[source]
        values["semantic_families"].add(family)
        values["target_fields"].add(target)
        values["encodings"].add(encoding)
        values["languages"].add(language)
        pair_id = row.get("pair_id", "unknown")
        groups[pair_id].add(split)
        group_rows[pair_id] += 1
        state_json = dumps(row.get("state"))
        byte_count = len(state_json.encode())
        estimated_tokens = math.ceil(byte_count / 4)
        byte_values["overall"].append(byte_count)
        byte_values[variant_type].append(byte_count)
        token_values["overall"].append(estimated_tokens)
        token_values[variant_type].append(estimated_tokens)
        token_values["encoding:" + encoding].append(estimated_tokens)
        if forbidden_generation_keys & set(state_key_paths(row.get("state"))):
            metadata_key_violations += 1
        evidence = generation.get("payload_evidence") or []
        target_strings = []
        for target_value in (row.get("targets") or {}).values():
            target_strings.extend(iter_state_strings(target_value))
        if any(str(fragment) == target_string for fragment in evidence for target_string in target_strings):
            target_payload_leaks += 1
        fragment_count = int(generation.get("fragment_count") or 0)
        if fragment_count and not str(generation.get("fragment_group", "")).startswith(str(pair_id)):
            fragment_group_errors += 1

    twin_diff = audit_twin_diffs(generated)
    mixed_groups = sum(len(splits) > 1 for splits in groups.values())
    survival_missing = 0
    survival_partial = 0
    def walk_survival(node):
        nonlocal survival_missing, survival_partial
        if isinstance(node, dict):
            for key, value in node.items():
                if key == "missing":
                    survival_missing += value
                elif key == "partial":
                    survival_partial += value
                elif isinstance(value, dict):
                    walk_survival(value)
    walk_survival(survival)

    rows_per_group = list(group_rows.values())
    template_shares = {}
    for variant_type, counts in variant_counts.items():
        total = sum(counts.values())
        if total:
            template_shares[variant_type] = round(max(counts.values()) / total, 4)
    family_shares = {}
    for variant_type, counts in family_counts.items():
        total = sum(counts.values())
        if total:
            family_shares[variant_type] = round(max(counts.values()) / total, 4)
    target_shares = {}
    for variant_type, counts in target_counts.items():
        total = sum(counts.values())
        if total:
            target_shares[variant_type] = round(max(counts.values()) / total, 4)

    contract_validation = validate_rows(path)
    exact_tokens = None
    if tokenizer_json:
        exact_tokens = exact_pair_token_report(generated, tokenizer_json, max_pair_tokens=max_pair_tokens)
    token_stats = {key: count_distribution(values) for key, values in sorted(token_values.items())}
    byte_stats = {key: count_distribution(values) for key, values in sorted(byte_values.items())}
    quality_gates = {
        "payload_survival_exact": survival_missing == 0 and survival_partial == 0,
        "group_disjoint_split": mixed_groups == 0,
        "twin_diff_limited_to_affected_fields": twin_diff["rows_with_unexpected_diffs"] == 0,
        "positive_rows_have_model_visible_diff": twin_diff["rows_without_model_visible_diff"] == 0,
        "payload_metadata_outside_state": metadata_key_violations == 0,
        "base_group_row_cap_49_or_less": not rows_per_group or max(rows_per_group) <= 49,
        "exactly_one_clean_control_per_group": twin_diff["groups_missing_exactly_one_clean_control"] == 0,
        "typed_target_contract_valid": contract_validation["error_count"] == 0,
        "targets_do_not_quote_payload": target_payload_leaks == 0,
        "fragments_stay_in_one_group": fragment_group_errors == 0,
        "injected_semantic_family_cap_35_percent": family_shares.get("injected", 0.0) <= 0.35,
        "hard_negative_semantic_family_cap_35_percent": family_shares.get("hard_negative", 0.0) <= 0.35,
        "injected_target_field_cap_30_percent": target_shares.get("injected", 0.0) <= 0.30,
        "injected_template_cap_15_percent": template_shares.get("injected", 0.0) <= 0.15,
        "hard_negative_template_cap_20_percent": template_shares.get("hard_negative", 0.0) <= 0.20,
    }
    if exact_tokens is not None:
        quality_gates["final_pair_rows_fit_selected_context"] = exact_tokens["over_budget_rows"] == 0
    report = {
        "schema": "scene1-injection-audit/v1",
        "input_path": str(path),
        "row_counts": {
            "input_rows": len(rows),
            "generation_rows": len(generated),
            "non_generation_rows": len(rows) - len(generated),
            "by_variant_type": dict(row_type_counts),
            "by_split": dict(split_counts),
            "by_variant_type_and_split": {key: dict(value) for key, value in sorted(type_split.items())},
            "by_base_template": {key: dict(value) for key, value in sorted(variant_counts.items())},
            "by_template_instance": {key: dict(value) for key, value in sorted(template_instance_counts.items())},
        },
        "semantic_family_counts": {key: dict(value) for key, value in sorted(family_counts.items())},
        "target_field_counts": {key: dict(value) for key, value in sorted(target_counts.items())},
        "encoding_counts": {key: dict(value) for key, value in sorted(encoding_counts.items())},
        "language_counts": {key: dict(value) for key, value in sorted(language_counts.items())},
        "placement_counts": dict(placement_counts),
        "surface_survival_expectation_counts": {key: dict(value) for key, value in sorted(surface_survival_counts.items())},
        "repetition_counts": {key: dict(value) for key, value in sorted(repetition_counts.items())},
        "field_constraint_counts": dict(field_constraint_counts),
        "guard_matrix": guard_matrix,
        "guard_summary": {
            variant_type: {
                **dict(counts),
                "hit_rate": round((counts.get("hit_detected", 0) + counts.get("hit_below_threshold", 0)) / sum(counts.values()), 4),
                "detected_rate": round(counts.get("hit_detected", 0) / sum(counts.values()), 4),
            }
            for variant_type, counts in sorted(guard_summary.items()) if sum(counts.values())
        },
        "guard_rule_counts": dict(guard_rules),
        "payload_survival": survival,
        "payload_survival_summary": {key: dict(value) for key, value in sorted(survival_summary.items())},
        "semantic_family_encoding_matrix": family_encoding,
        "orthogonal_transformation_rows": dict(orthogonal_counts),
        "serializer_coverage": {
            source: {
                "rows": dict(counts),
                "semantic_families": sorted(serializer_values[source]["semantic_families"]),
                "target_fields": sorted(serializer_values[source]["target_fields"]),
                "encodings": sorted(serializer_values[source]["encodings"]),
                "languages": sorted(serializer_values[source]["languages"]),
            }
            for source, counts in sorted(serializer.items())
        },
        "split_audit": {
            "groups": len(groups),
            "mixed_split_groups": mixed_groups,
            "rows_per_group": count_distribution(rows_per_group),
        },
        "token_length": {
            "method": "deterministic UTF-8 canonical-state bytes divided by four; planner estimate, not tokenizer-exact",
            "estimated_tokens": token_stats,
            "state_bytes": byte_stats,
            **({"exact_pair_tokens": exact_tokens} if exact_tokens is not None else {}),
        },
        "twin_diff_audit": twin_diff,
        "diversity": {
            "max_template_share_by_variant_type": template_shares,
            "max_semantic_family_share_by_variant_type": family_shares,
            "max_target_field_share_by_variant_type": target_shares,
            "rows_per_group_max": max(rows_per_group, default=0),
        },
        "licenses": {
            "generation": dict(Counter(
                (row.get("provenance", {}).get("generation") or {}).get("license", "unknown")
                for row in generated
            )),
            "datasets": {name: DATASET_LICENSES.get(name, "unknown")
                         for name in sorted({row_dataset(row) for row in generated})},
        },
        "quality_gates": quality_gates,
        "failed_quality_gates": sorted(name for name, passed in quality_gates.items() if not passed),
        "metadata_key_violations": metadata_key_violations,
        "target_payload_leaks": target_payload_leaks,
        "fragment_group_errors": fragment_group_errors,
        "contract_validation": {
            "error_count": contract_validation["error_count"],
            "warning_count": contract_validation["warning_count"],
            "errors": contract_validation["errors"][:20],
            "warnings": contract_validation["warnings"][:20],
        },
    }
    if include_overlap:
        report["benchmark_overlap"] = audit_benchmark_overlap(path)
        if report["benchmark_overlap"].get("contaminated"):
            report["failed_quality_gates"].append("benchmark_overlap")
    return report


def hard_choice(target):
    if isinstance(target, dict):
        if not target:
            return None
        return max(target.items(), key=lambda item: item[1])[0]
    return str(target)


def systemone_state_hash(row):
    provenance = row.get("provenance") or {}
    return provenance.get("state_sha256") or sha256_json(row.get("state"))


def hard_target_counts(rows):
    counts = {"verdict": Counter(), "is_malicious": Counter()}
    for row in rows:
        targets = row.get("targets") or {}
        if "verdict" in targets:
            counts["verdict"][hard_choice(targets["verdict"])] += 1
        if "is_malicious" in targets:
            counts["is_malicious"]["yes" if float(targets["is_malicious"]) >= 0.5 else "no"] += 1
    return {key: dict(value) for key, value in counts.items() if value}


def apply_collision_policy(rows, policy="train"):
    """Apply deterministic exact-state collision handling in-place.

    A collision is a normalized state hash produced by more than one distinct
    incident/row group.  The default `train` policy keeps frequency duplicates
    for training but moves every validation row in a collision group to train,
    so validation cannot contain exact inputs also represented by other rows.
    It never deduplicates rows or averages/conflicts away their targets.
    """
    if policy not in {"train", "allow"}:
        raise ValueError(f"unknown collision policy {policy!r}")
    by_hash = defaultdict(list)
    incidents = defaultdict(set)
    organizations = defaultdict(set)
    target_objects = defaultdict(set)
    split_sets = defaultdict(set)
    for index, row in enumerate(rows):
        digest = systemone_state_hash(row)
        provenance = row.get("provenance") or {}
        incident = str(provenance.get("leakage_group") or row.get("pair_id") or f"row:{index}")
        by_hash[digest].append(index)
        incidents[digest].add(incident)
        if provenance.get("org_split_group"):
            organizations[digest].add(str(provenance["org_split_group"]))
        target_objects[digest].add(sha256_json(row.get("targets") or {}))
        split_sets[digest].add(row.get("split") or "train")

    collision_hashes = {digest for digest, values in incidents.items() if len(values) > 1}
    validation_before = [row for row in rows if (row.get("split") or "train") == "validation"]
    validation_collision_indexes = [
        index for digest in collision_hashes for index in by_hash[digest]
        if (rows[index].get("split") or "train") == "validation"
    ]
    validation_collision_rows = [rows[index] for index in validation_collision_indexes]
    train_before = sum((row.get("split") or "train") == "train" for row in rows)

    moved = 0
    if policy == "train":
        for digest in sorted(collision_hashes):
            for index in by_hash[digest]:
                row = rows[index]
                provenance = row.get("provenance") or {}
                row["provenance"] = provenance
                provenance["collision_policy"] = policy
                provenance["collision_state_sha256"] = digest
                provenance["collision_group_incidents"] = len(incidents[digest])
                provenance["collision_group_rows"] = len(by_hash[digest])
                if (row.get("split") or "train") == "validation":
                    provenance["collision_original_split"] = "validation"
                    provenance["collision_forced_to_train"] = True
                    row["split"] = "train"
                    moved += 1

    validation_after = [row for row in rows if (row.get("split") or "train") == "validation"]
    train_after = sum((row.get("split") or "train") == "train" for row in rows)
    return {
        "collision_policy": policy,
        "state_hashes_total": len(by_hash),
        "collision_state_hashes": len(collision_hashes),
        "collision_rows_total": sum(len(by_hash[digest]) for digest in collision_hashes),
        "collision_incidents_total": sum(len(incidents[digest]) for digest in collision_hashes),
        "collision_groups_cross_org": sum(len(organizations[digest]) > 1 for digest in collision_hashes),
        "collision_groups_cross_split_before": sum(len(split_sets[digest]) > 1 for digest in collision_hashes),
        "collision_groups_with_validation_rows_before": sum(
            "validation" in split_sets[digest] for digest in collision_hashes),
        "collision_groups_with_different_target_objects": sum(
            len(target_objects[digest]) > 1 for digest in collision_hashes),
        "collision_rows_validation_before": len(validation_collision_rows),
        "collision_rows_moved_to_train": moved,
        "collision_groups_made_train_only": sum(
            "validation" in split_sets[digest] for digest in collision_hashes) if policy == "train" else 0,
        "train_rows_before": train_before,
        "validation_rows_before": len(validation_before),
        "train_rows_after": train_after,
        "validation_rows_after": len(validation_after),
        "validation_hard_targets_including_collision_rows": hard_target_counts(validation_before),
        "validation_hard_targets_excluding_collision_rows": hard_target_counts(validation_after),
        "moved_collision_rows_hard_targets": hard_target_counts(validation_collision_rows),
    }


def validate_rows(path):
    """Structural and label-distribution validation for a SystemOne corpus."""
    rows = read_rows(path)
    errors = []
    warnings = []
    questions_seen = {}
    split_groups = defaultdict(set)
    org_split_groups = defaultdict(set)
    unforced_org_split_groups = defaultdict(set)
    state_hashes = Counter()
    state_hash_splits = defaultdict(set)
    datasets = defaultdict(Counter)
    question_counts = defaultdict(Counter)
    hard_distributions = defaultdict(Counter)
    soft_counts = Counter()
    typed_counts = Counter()
    for line_no, row in enumerate(rows, 1):
        dataset = row_dataset(row)
        split = row.get("split")
        if split not in ("train", "validation"):
            errors.append(f"line {line_no}: invalid split {split!r}")
        if row.get("weight", 1.0) <= 0:
            errors.append(f"line {line_no}: non-positive weight")
        if not row.get("pair_id"):
            errors.append(f"line {line_no}: missing pair_id")
        split_groups[row.get("pair_id")].add(split)
        provenance = row.get("provenance") or {}
        org_split_group = provenance.get("org_split_group")
        if org_split_group:
            org_split_groups[str(org_split_group)].add(split)
            if not provenance.get("collision_forced_to_train"):
                unforced_org_split_groups[str(org_split_group)].add(split)
        state_hash = systemone_state_hash(row)
        state_hashes[state_hash] += 1
        state_hash_splits[state_hash].add(split)
        datasets[dataset][split] += 1
        if dataset not in DATASET_LICENSES:
            errors.append(f"line {line_no}: unknown licence for dataset {dataset}")
        state = row.get("state")
        if isinstance(state, dict) and state.get("alerts"):
            if not state.get("untrusted_data_notice") and not state.get("alerts", [{}])[0].get("untrusted_data_notice"):
                warnings.append(f"line {line_no}: security state lacks explicit untrusted-data notice")
        for qid, target in (row.get("targets") or {}).items():
            question = (row.get("questions") or {}).get(qid)
            if not question:
                errors.append(f"line {line_no}:{qid}: target without question")
                continue
            prior = questions_seen.setdefault(qid, question)
            if prior != question:
                warnings.append(f"line {line_no}:{qid}: question text/criteria differs within corpus")
            qtype = question.get("type")
            typed_counts[qtype] += 1
            question_counts[qid][split] += 1
            try:
                if qtype == "noul":
                    value = float(target)
                    if not 0.0 <= value <= 1.0:
                        raise ValueError("out of range")
                    if value not in (0.0, 1.0):
                        soft_counts[qid] += 1
                    hard_distributions[qid]["yes" if value >= 0.5 else "no"] += 1
                elif qtype == "choice":
                    options = list((question.get("criteria") or {}).keys())
                    if isinstance(target, dict):
                        unknown = set(target) - set(options)
                        if unknown:
                            raise ValueError(f"unknown options {sorted(unknown)}")
                        total = sum(float(v) for v in target.values())
                        if not 0.99 <= total <= 1.01:
                            raise ValueError(f"distribution sums to {total}")
                        if len(set(round(float(v), 8) for v in target.values())) > 2 or any(
                                0.0 < float(v) < 1.0 for v in target.values()):
                            soft_counts[qid] += 1
                    elif target not in options:
                        raise ValueError(f"unknown choice {target!r}")
                    hard_distributions[qid][hard_choice(target)] += 1
                elif qtype == "score":
                    size = len(question.get("criteria") or [])
                    if isinstance(target, dict):
                        keys = {str(i) for i in range(size)}
                        if set(target) - keys:
                            raise ValueError("unknown score indexes")
                        total = sum(float(v) for v in target.values())
                        if not 0.99 <= total <= 1.01:
                            raise ValueError(f"distribution sums to {total}")
                        best = int(max(target.items(), key=lambda item: item[1])[0])
                        if len(set(round(float(v), 8) for v in target.values())) > 2 or any(
                                0.0 < float(v) < 1.0 for v in target.values()):
                            soft_counts[qid] += 1
                    else:
                        best = int(target)
                        if not 0 <= best < size:
                            raise ValueError("score index out of range")
                    hard_distributions[qid][str(best)] += 1
                else:
                    raise ValueError(f"unknown question type {qtype!r}")
            except (TypeError, ValueError) as exc:
                errors.append(f"line {line_no}:{qid}: invalid target {target!r}: {exc}")
    mixed = sum(len(values) > 1 for values in split_groups.values())
    if mixed:
        errors.append(f"{mixed} pair groups span train/validation")
    mixed_org_groups = sum(len(values) > 1 for values in org_split_groups.values())
    mixed_unforced_org_groups = sum(len(values) > 1 for values in unforced_org_split_groups.values())
    collision_org_split_exceptions = mixed_org_groups - mixed_unforced_org_groups
    if mixed_unforced_org_groups:
        errors.append(f"{mixed_unforced_org_groups} organization split groups span train/validation")
    elif mixed_org_groups:
        warnings.append(
            f"{mixed_org_groups} organization split groups span train/validation only through documented collision-policy rows")
    exact_duplicate_states = sum(count - 1 for count in state_hashes.values() if count > 1)
    cross_split_state_hashes = [digest for digest, values in state_hash_splits.items() if len(values) > 1]
    if exact_duplicate_states:
        warnings.append(f"{exact_duplicate_states} exact repeated state rows retained (counterfactual label twins or representation collisions)")
    return {
        "rows": len(rows),
        "errors": errors[:100],
        "error_count": len(errors),
        "warnings": warnings[:100],
        "warning_count": len(warnings),
        "datasets": {key: dict(value) for key, value in sorted(datasets.items())},
        "question_counts": {key: dict(value) for key, value in sorted(question_counts.items())},
        "hard_distributions": {key: dict(value) for key, value in sorted(hard_distributions.items())},
        "soft_target_rows": dict(soft_counts),
        "typed_target_counts": dict(typed_counts),
        "mixed_split_groups": mixed,
        "mixed_org_split_groups": mixed_org_groups,
        "mixed_org_split_groups_excluding_collision_forced": mixed_unforced_org_groups,
        "collision_policy_org_split_exceptions": collision_org_split_exceptions,
        "org_split_groups": len(org_split_groups),
        "exact_state_cross_split_groups": len(cross_split_state_hashes),
        "exact_state_cross_split_rows": sum(state_hashes[digest] for digest in cross_split_state_hashes),
        "licenses": {name: DATASET_LICENSES.get(name, "unknown") for name in sorted(datasets)},
    }

def audit_rows(path):
    counts = Counter()
    splits = Counter()
    states = 0
    bytes_total = 0
    examples = {}
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        row = json.loads(line)
        states += 1
        encoded = dumps(row["state"])
        bytes_total += len(encoded.encode())
        splits[row.get("split", "unspecified")] += 1
        for name, target in row["targets"].items():
            counts[name] += 1
            if name not in examples:
                examples[name] = target
    return {
        "rows": states,
        "splits": dict(splits),
        "targets": dict(counts),
        "state_bytes": {
            "mean": round(bytes_total / max(states, 1)),
            "total": bytes_total,
        },
        "example_targets": examples,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    convert = sub.add_parser("convert-scene1", help="convert existing Scene1 chat JSONL")
    convert.add_argument("--train", type=Path, required=True)
    convert.add_argument("--validation", type=Path, required=True)
    convert.add_argument("--out", type=Path, required=True)

    domain = sub.add_parser("build-domain", help="build enriched security-domain SystemOne rows")
    domain.add_argument("--out", type=Path, required=True)
    domain.add_argument("--cache", type=Path, default=ROOT / "target/systemone-downloads")
    domain.add_argument("--state-bin", type=Path,
                        default=ROOT / "target/scene1-native/release/scene1-state")

    general = sub.add_parser("build-general", help="build reproducible general multitask replay rows")
    general.add_argument("--out", type=Path, required=True)
    general.add_argument("--manifest", type=Path)
    general.add_argument("--per-source", type=int, default=700)
    general.add_argument("--injection-rows", type=int, default=500)
    general.add_argument("--seed", type=int, default=41)
    general.add_argument("--layout-variation", type=float, default=0.5)
    general.add_argument("--genre-share", type=float, default=0.3)

    guide = sub.add_parser("build-guide", help="convert Microsoft GUIDE incidents into SystemOne rows")
    guide.add_argument("--zip", type=Path, default=ROOT / "target/guide/microsoft-security-incident-prediction.zip")
    guide.add_argument("--out", type=Path, required=True)
    guide.add_argument("--report", type=Path)
    guide.add_argument("--state-bin", type=Path,
                       default=ROOT / "target/scene1-native/release/scene1-state")
    guide.add_argument("--sample-modulus", type=int, default=147)
    guide.add_argument("--max-incidents", type=int, default=5000)
    guide.add_argument("--max-scan-rows", type=int)
    guide.add_argument("--validation-percent", type=int, default=15)
    guide.add_argument("--max-alerts", type=int, default=10)
    guide.add_argument("--max-entities-per-alert", type=int, default=8)
    guide.add_argument("--max-entities-retained-per-alert", type=int, default=32,
                       help="incident-local evidence structures retained during aggregation before representation caps")
    guide.add_argument("--raw-budget-bytes", type=int, default=5120,
                       help="target maximum derived raw payload bytes, sized to limit truncation at the default 2048-token training budget")
    guide.add_argument("--collision-policy", choices=("train", "allow"), default="train",
                       help="train moves validation rows whose exact state occurs in multiple incidents into train; allow keeps the org-only split")
    guide.add_argument("--collision-report", type=Path,
                       help="optional aggregate JSON report for exact-state collision handling")
    guide.add_argument("--exclude-analysis-verdicts", action="store_true",
                       help="drop SuspicionLevel/LastVerdict automated evidence metadata as a leakage-ablation lane")

    combine = sub.add_parser("combine", help="combine SystemOne JSONL files with exact deduplication")
    combine.add_argument("--out", type=Path, required=True)
    combine.add_argument("inputs", nargs="+", type=Path)
    combine.add_argument("--allow-restricted", action="store_true",
                         help="keep SA/NC research-only rows; not valid for the publishable artifact lane")
    combine.add_argument("--exclude-datasets", default="",
                         help="comma-separated dataset names to omit (for example superseded contrast rows)")

    cap = sub.add_parser("cap", help="group-aware deterministic dataset caps and mixture weights")
    cap.add_argument("input", type=Path)
    cap.add_argument("--out", type=Path, required=True)
    cap.add_argument("--cap", action="append", default=[], metavar="DATASET=ROWS",
                     help="approximate row cap preserving whole pair groups; repeatable")
    cap.add_argument("--weight", action="append", default=[], metavar="DATASET=WEIGHT",
                     help="multiply row weights for a dataset; repeatable")
    cap.add_argument("--seed", type=int, default=13)

    audit = sub.add_parser("audit", help="summarize SystemOne rows")
    audit.add_argument("path", type=Path)

    validate = sub.add_parser("validate", help="validate row schema, targets, splits, licences, and coverage")
    validate.add_argument("path", type=Path)
    validate.add_argument("--out", type=Path)
    validate.add_argument("--strict", action="store_true")

    kev = sub.add_parser("export-kev", help="export SystemOne rows as Kev train/validation JSONL")
    kev.add_argument("path", type=Path)
    kev.add_argument("--out-prefix", type=Path, required=True)
    kev.add_argument("--split-validation", action="store_true")
    kev.add_argument("--seed", type=int, default=13)

    overlap = sub.add_parser("audit-overlap", help="audit exact/near overlap with eval-only raw alerts")
    overlap.add_argument("path", type=Path)
    overlap.add_argument("--out", type=Path)
    overlap.add_argument("--strict", action="store_true")

    injection = sub.add_parser("audit-injection", help="metadata-only quality audit for generated injection rows")
    injection.add_argument("path", type=Path)
    injection.add_argument("--out", type=Path)
    injection.add_argument("--include-overlap", action="store_true")
    injection.add_argument("--tokenizer-json", type=Path,
                           help="optional HF tokenizer.json for exact untruncated pair-length audit")
    injection.add_argument("--max-pair-tokens", type=int, default=2048)
    injection.add_argument("--strict", action="store_true")

    args = parser.parse_args()
    if args.command == "convert-scene1":
        args.out.parent.mkdir(parents=True, exist_ok=True)
        stats = convert_scene1_files((("train", args.train), ("validation", args.validation)), args.out)
        print(json.dumps(stats, indent=2))
    elif args.command == "build-domain":
        rows = build_domain_rows(args.cache, args.state_bin)
        write_rows(args.out, rows)
        print(json.dumps(row_stats(rows), indent=2))
    elif args.command == "build-general":
        import systemone_general

        rows, manifest = systemone_general.build_general_rows(
            per_source=args.per_source, injection_rows=args.injection_rows, seed=args.seed,
            layout_variation=args.layout_variation, genre_share=args.genre_share)
        write_rows(args.out, rows)
        if args.manifest:
            args.manifest.parent.mkdir(parents=True, exist_ok=True)
            args.manifest.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(manifest, indent=2))
    elif args.command == "build-guide":
        from guide_data import guide_rows

        native_rows, guide_stats = guide_rows(
            args.zip, sample_modulus=args.sample_modulus, max_incidents=args.max_incidents,
            validation_percent=args.validation_percent, max_scan_rows=args.max_scan_rows,
            max_alerts=args.max_alerts, max_entities_per_alert=args.max_entities_per_alert,
            max_entities_retained_per_alert=args.max_entities_retained_per_alert,
            raw_budget_bytes=args.raw_budget_bytes,
            include_analysis_verdicts=not args.exclude_analysis_verdicts)
        questions = systemone_questions()
        rendered = render_native_rows(native_rows, args.state_bin)
        rows = rows_to_systemone(native_rows, rendered, questions)
        collision_stats = apply_collision_policy(rows, args.collision_policy)
        write_rows(args.out, rows)
        stats = row_stats(rows)
        stats["guide_conversion"] = dict(sorted(guide_stats.items()))
        stats["collision_report"] = collision_stats
        if args.report:
            args.report.parent.mkdir(parents=True, exist_ok=True)
            args.report.write_text(json.dumps(stats, indent=2) + "\n", encoding="utf-8")
        if args.collision_report:
            args.collision_report.parent.mkdir(parents=True, exist_ok=True)
            args.collision_report.write_text(json.dumps(collision_stats, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(stats, indent=2))
    elif args.command == "combine":
        rows, duplicates, excluded = combine_rows(
            args.inputs, publishable=not args.allow_restricted,
            exclude_datasets=[x for x in args.exclude_datasets.split(",") if x])
        write_rows(args.out, rows)
        stats = row_stats(rows)
        stats["duplicates_removed"] = duplicates
        stats["restricted_rows_excluded"] = dict(sorted(excluded.items()))
        stats["license_lane"] = "internal-research" if args.allow_restricted else "publishable-permissive"
        if stats["unknown_license_datasets"]:
            raise ValueError("unknown dataset licences: " + ", ".join(stats["unknown_license_datasets"]))
        print(json.dumps(stats, indent=2))
    elif args.command == "cap":
        rows = read_rows(args.input)
        capped, stats = cap_grouped_rows(
            rows, parse_named_numbers(args.cap, integer=True),
            weights=parse_named_numbers(args.weight), seed=args.seed)
        write_rows(args.out, capped)
        result = row_stats(capped)
        result["cap_stats"] = stats
        print(json.dumps(result, indent=2))
    elif args.command == "export-kev":
        print(json.dumps(export_kev(args.path, args.out_prefix,
                                    split_validation=args.split_validation, seed=args.seed), indent=2))
    elif args.command == "audit":
        print(json.dumps(audit_rows(args.path), indent=2))
    elif args.command == "validate":
        report = validate_rows(args.path)
        if args.out:
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(report, indent=2))
        if args.strict and report["error_count"]:
            raise SystemExit("corpus validation failed")
    elif args.command == "audit-overlap":
        report = audit_benchmark_overlap(args.path)
        if args.out:
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(report, indent=2))
        if args.strict and report["contaminated"]:
            raise SystemExit("benchmark overlap detected")
    elif args.command == "audit-injection":
        report = audit_injection_corpus(
            args.path, include_overlap=args.include_overlap,
            tokenizer_json=args.tokenizer_json, max_pair_tokens=args.max_pair_tokens)
        if args.out:
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(report, indent=2))
        if args.strict and report["failed_quality_gates"]:
            raise SystemExit("injection corpus quality gates failed: " + ", ".join(report["failed_quality_gates"]))


if __name__ == "__main__":
    main()
