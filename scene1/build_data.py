"""Build Scene1 decisions and retrieval pairs from explicitly allowed sources."""
import argparse
import hashlib
import json
import re
import subprocess
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.request import urlopen

import yaml

from contract import ROOT, dumps, message_prefix, questions, target_answers

HF = "https://huggingface.co/datasets/"
SOURCES = {
    "soc": (HF + "alirezaaminzadeh/soc-analytics-alerts-synthetic/resolve/main/fact_alerts.jsonl", "MIT"),
    "siem": (HF + "infosec4tc/siem-log-triage-synthetic/resolve/main/siem_log_triage_v1.jsonl", "CC-BY-4.0"),
    "oracle": ("https://github.com/Reilover/Oracle-PDMSecAgent", "CC-BY-SA-4.0 labels"),
    "mfaks": (HF + "mfaks/decision-model-log-triage", "CC-BY-NC-SA-4.0"),
    "sentinel": ("https://raw.githubusercontent.com/Azure/Azure-Sentinel/718b23c60cbe96675d1d7fb5272dc51f36c06474/"
                 "Detections/SigninLogs/SigninBruteForce-AzurePortal.yaml", "MIT"),
    "sigma": ("https://raw.githubusercontent.com/SigmaHQ/sigma/5ba74f214919cf937f1f1c37ea0044940913eca0/"
              "rules/windows/process_creation/proc_creation_win_certutil_decode.yml", "DRL-1.1"),
}
UNTIMED = "1970-01-01T00:00:00Z"


def digest(value):
    return hashlib.sha256(dumps(value).encode()).hexdigest()


def time(text):
    dt = datetime.fromisoformat(text)
    return dt.replace(tzinfo=dt.tzinfo or timezone.utc).astimezone(timezone.utc).isoformat()


@dataclass
class Row:
    dataset: str
    family: str
    time: str
    source: str
    payload: dict
    labels: dict
    facts: list = field(default_factory=list)
    scene: str | None = None
    twin: str | None = None
    split: str | None = None
    weight: float = 1.0
    meta: dict | None = None
    provenance: dict = field(default_factory=dict)

    def native(self):
        return {"source": self.source, "payload": self.payload, "facts": self.facts}


def read_jsonl(text):
    return [json.loads(line) for line in text.splitlines() if line.strip()]


def fetch(name, cache):
    path = cache / name
    if not path.exists():
        with urlopen(SOURCES[name][0], timeout=45) as response:
            content = response.read()
        temporary = path.with_suffix(".part")
        temporary.write_bytes(content)
        temporary.replace(path)
    return path.read_text(encoding="utf-8")


ENTITY_KEYS = {
    "host": "hosts",
    "user": "users",
    "ip": "ips",
    "domain": "domains",
    "url": "urls",
    "hash": "hashes",
    # Keep these keys singular: the canonical normalizer recognizes them
    # directly, while naive plural stripping corrupts process/files.
    "process": "process",
    "file": "file",
    "cloud_resource": "cloud_resources",
    "other": "others",
}


def entity_map(entities):
    if isinstance(entities, dict):
        return entities
    grouped = {}
    for entity in entities or []:
        key = ENTITY_KEYS.get(entity.get("kind"), entity.get("kind") or "other")
        grouped.setdefault(key, []).append(entity.get("value"))
    return grouped


def canonical(key, at, name, severity, entities, raw):
    return {"schema": "1triage.ingest/v1", "source": "generic", "external_id": key,
            "occurred_at": at, "title": name, "rule": {"id": name, "name": name},
            "severity": severity, "entities": entity_map(entities), "raw": raw}


def weak_verdict(verdict):
    labels = {"verdict": verdict, "needs_human": verdict in ("malicious", "suspicious", "cannot_tell")}
    if verdict != "cannot_tell":
        labels["is_malicious"] = verdict == "malicious"
    return labels


def hf_rows(cache):
    for i, record in enumerate(read_jsonl(fetch("soc", cache))):
        at = time(record["timestamp"])
        host = record["asset"]
        rule = record["rule_name"]
        verdict = "false_positive" if record["false_positive"] else "cannot_tell"
        # Non-FP is not necessarily hostile; missing labels remain refusals.
        labels = weak_verdict(verdict) if record["false_positive"] else {"verdict": verdict}
        yield Row("soc", record["rule_category"].casefold(), at, "generic",
                  canonical(f"soc-{i}", at, rule, record["severity"],
                            [{"kind": "host", "value": host}], {"product": record["source"]}),
                  labels, [fact("cmdb", host, "criticality", record["asset_criticality"], at)])
    for i, record in enumerate(read_jsonl(fetch("siem", cache))):
        text = record["text"]
        # Infer source format from observable syntax, not the attack_type field.
        family = ("web" if re.search(r'"(?:GET|POST|PUT|HEAD|DELETE) ', text) else
                  re.split(r"[\s:\[]", text, maxsplit=1)[0].casefold())
        if not re.fullmatch(r"[a-z_-]{2,32}", family):
            family = "other"
        yield Row("siem", family, UNTIMED, "generic",
                  canonical(f"siem-{i}", UNTIMED, "SIEM log event", "informational", [],
                            {"message": text}),
                  weak_verdict("malicious" if record["label"] == "malicious" else "false_positive"))


def external_rows(name):
    directory = ROOT / "eval/external/generated" / name
    for label in read_jsonl((directory / "labels.jsonl").read_text(encoding="utf-8")):
        if name == "oracle" and label["split"] == "test":
            continue
        fixture = json.loads((directory / (label["alert_id"] + ".json")).read_text(encoding="utf-8"))
        at = time(fixture["time"])
        rule = fixture["source"]["rule"]
        family = (label["oracle_segment"] if name == "oracle" else
                  re.sub(r"\.\d+$", "", fixture["source"]["rule_id"]))
        entities = [{"kind": key, "value": value} for key, value in fixture["entities"].items()
                    if key in ("host", "user", "ip", "domain", "hash", "process") and isinstance(value, str)]
        raw = ({"log_window": fixture["raw"]["oracle_state"]} if name == "oracle" else
               {"events": [{k: event[k] for k in ("ts", "source", "line")}
                           for event in fixture["raw"]["events"]]})
        labels = weak_verdict(label["verdict"]) | {
            k: label[k] for k in ("severity", "attack_tactic", "needs_human") if label.get(k) is not None}
        yield Row(name, family, at, "generic",
                  canonical(label["alert_id"], at, rule, fixture["severity_original"], entities, raw),
                  labels)


def fact(source, entity, key, value, at):
    return {"source": source, "entity": entity, "key": key, "value": value, "observed_at": at}


def contrast_rows(cache, count):
    sentinel = yaml.safe_load(fetch("sentinel", cache))
    sigma = yaml.safe_load(fetch("sigma", cache))
    # Titles and provenance only; no detection logic or post-disposition text.
    scenarios = [
        ("maintenance", sentinel["name"], "servicenow", "change_records", (True, False)),
        ("allowlist", sigma["title"], "allowlist", "classification", ("approved_scanner", "unclassified")),
        ("hash", sigma["title"], "hashlookup", "known_good", (True, False)),
        ("asset", sentinel["name"], "cmdb", "criticality", ("low", "critical")),
        ("kev", sigma["title"], "kev", "kev_listed", (False, True)),
        ("geoip", sentinel["name"], "geoip", "geo_country", ("CA", "AU")),
    ]
    digest_tag = hashlib.sha256((sentinel["id"] + sigma["id"]).encode()).hexdigest()[:6]
    start = datetime(2030, 1, 1, tzinfo=timezone.utc)
    rule_context = {"maintenance": "Scheduled sign-in job", "allowlist": "Inventory collection",
                    "hash": "File signature validation", "asset": "Blocked sign-in attempt",
                    "kev": "Patch exposure finding", "geoip": "Travel origin mismatch"}
    for family_i, (family, title, origin, key, values) in enumerate(scenarios):
        for i in range(count):
            at = (start + timedelta(days=family_i * count + i)).isoformat()
            scene = f"{digest_tag}-{family}-{i:03}"
            for source in ("splunk", "sentinel"):
                host = f"{source[:2]}-ws-{i:03}.example"
                user = f"analyst-{source[:2]}-{i:03}"
                ip = f"192.0.2.{i % 253 + 1}"
                file_hash = digest([scene, source])
                entity = {"hash": file_hash, "geoip": ip, "kev": "CVE-2099-0001"}.get(family, host)
                msg = {
                    "maintenance": "Scheduled job triggered matching activity; confirm change authorization.",
                    "allowlist": "Inventory collector identity reported; confirm organizational approval.",
                    "hash": "File signature could not be verified locally; process ancestry is expected.",
                    "asset": "Single attempt blocked; check asset tier before deciding urgency.",
                    "kev": "Patch scanner reports CVE-2099-0001 exposure, no compromise observed.",
                    "geoip": "Travel roster places this account in Canada; validate origin against the roster.",
                }[family]
                if source == "splunk":
                    payload = {"sid": scene, "search_name": rule_context[family], "result": {
                        "_time": at, "host": host, "user": user, "src_ip": ip, "file_hash": file_hash,
                        "severity": "medium", "message": msg}}
                else:
                    payload = {"incidentName": scene, "title": f"{title} / {rule_context[family]}",
                               "createdTimeUtc": at, "severity": "Medium", "description": msg,
                               "productName": rule_context[family],
                               "entities": [{"kind": kind, "properties": {key: value}}
                                            for kind, key, value in (("Host", "hostName", host),
                                                ("Account", "accountName", user), ("Ip", "address", ip),
                                                ("FileHash", "value", file_hash))]}
                for positive, value in enumerate(values):
                    verdict = ("suspicious" if positive else
                               "benign_authorized" if family in ("maintenance", "allowlist", "hash")
                               else "cannot_tell" if family in ("geoip", "kev", "asset") else "false_positive")
                    # Unlisted KEV, low criticality and familiar geography alone do not establish benignness.
                    labels = weak_verdict(verdict) | {"severity": "Medium" if positive else "Low",
                                                     "needs_more_context": verdict == "cannot_tell"}
                    if verdict == "suspicious":
                        labels.pop("is_malicious")
                    evidence = [fact(origin, entity, key, value, at)]
                    if family == "maintenance":
                        when = datetime.fromisoformat(at)
                        evidence = [fact(origin, entity, key, [{
                            "id": "CHG-01", "starts_at": (when - timedelta(hours=1)).isoformat(),
                            "ends_at": (when + timedelta(hours=1)).isoformat(),
                        }], at)] if value else []
                    elif family in ("kev", "hash") and value is False:
                        evidence = []
                    evidence.append(fact("cmdb", host, "asset_role",
                                         ("workstation", "server", "kiosk", "build_worker")[i % 4], at))
                    yield Row("contrast", family, at, source, payload, labels,
                              evidence, scene, f"{scene}-{positive}")


def split_rows(rows):
    """Keep related rule families together and embargo overlapping timestamps."""
    by_source = {}
    for row in rows:
        by_source.setdefault(row.dataset, {}).setdefault(row.family, []).append(row)
    result = {"train": [], "validation": []}
    dropped = Counter()
    for source, families in by_source.items():
        ordered = sorted(families, key=lambda k: (max(r.time for r in families[k]), digest(k)))
        nval = max(1, len(ordered) // 5) if len(ordered) > 1 else 0
        validation = set(ordered[-nval:]) if nval else set()
        val_rows = [r for k in validation for r in families[k]]
        times = sorted({r.time for group in families.values() for r in group if r.time != UNTIMED})
        cutoff = times[int(len(times) * 0.8)] if times and source != "contrast" else (
            min(r.time for r in val_rows) if val_rows else None)
        for family, group in families.items():
            for row in group:
                val = family in validation
                if cutoff and row.time != UNTIMED and (row.time >= cutoff) != val:
                    dropped[source] += 1
                    continue
                result["validation" if val else "train"].append(row)
    return result, dropped


def write_jsonl(path, values):
    with path.open("w", encoding="utf-8") as f:
        for row in values:
            f.write(dumps(row) + "\n")


def retrieval_text(state):
    alert = state["alerts"][0]
    evidence = []
    for f in state["facts"]:
        if f["source"] != "1triage_guard":
            value = bool(f["value"]) if f["key"] == "change_records" else f["value"]
            evidence.append({"source": f["source"], "key": f["key"], "value": value})
    return dumps({"rule": alert["rule"]["name"], "severity": alert.get("severity"),
                  "entity_kinds": sorted({e["kind"] for e in alert["entities"]}),
                  "evidence": evidence})


def similarity_rows(scenes):
    emitted = set()
    for scene, members in sorted(scenes.items()):
        for source in ("splunk", "sentinel"):
            other = "sentinel" if source == "splunk" else "splunk"
            for positive in (0, 1):
                anchor = members[source, f"{scene}-{positive}"]
                same = members[other, f"{scene}-{positive}"]
                opposite = members[other, f"{scene}-{1-positive}"]
                for other_text, label in ((same, 1.0), (opposite, 0.0)):
                    pair = (anchor, other_text, label)
                    if pair not in emitted:
                        emitted.add(pair)
                        yield {"sentence1": anchor, "sentence2": other_text, "label": label}


def build(args):
    if args.out.exists() and any(args.out.iterdir()):
        raise ValueError("use a new output directory to avoid mixing dataset revisions")
    cache = args.cache
    cache.mkdir(parents=True, exist_ok=True)
    rows = [*hf_rows(cache), *external_rows("mfaks"), *external_rows("oracle"),
            *contrast_rows(cache, args.scenes_per_family)]
    splits, dropped = split_rows(rows)
    args.out.mkdir(parents=True, exist_ok=True)
    specs = questions()
    stats = {"sources": SOURCES, "embargoed_rows": dict(dropped), "splits": {},
             "external_labels_sha256": {
                 name: hashlib.sha256((ROOT / "eval/external/generated" / name /
                                       "labels.jsonl").read_bytes()).hexdigest()
                 for name in ("oracle", "mfaks")
             },
             "download_sha256": {name: hashlib.sha256((cache / name).read_bytes()).hexdigest()
                                 for name in ("soc", "siem", "sentinel", "sigma")}}
    for split, subset in splits.items():
        native = subprocess.run([str(args.state_bin)], check=True, text=True, capture_output=True,
                                input="".join(dumps(row.native()) + "\n" for row in subset))
        rendered = read_jsonl(native.stdout)
        seen, records, scenes = set(), [], {}
        counters = {}
        for row, entry in zip(subset, rendered, strict=True):
            state = entry["state"]
            labels = row.labels | {"is_prompt_injection": True} if entry["guard"] else row.labels
            fingerprint = digest([row.dataset, row.family, row.source, row.time,
                                  state["alerts"][0]["rule"], state["alerts"][0]["entities"],
                                  state["alerts"][0].get("raw_payload_untrusted_data"), row.facts])
            if fingerprint in seen:
                continue
            seen.add(fingerprint)
            messages = message_prefix(state, specs)
            messages.append({"role": "assistant", "content": dumps({"answers": target_answers(labels, specs)})})
            records.append({"messages": messages})
            counters.setdefault(row.dataset, Counter())[labels["verdict"]] += 1
            if row.twin:
                scenes.setdefault(row.scene, {})[row.source, row.twin] = retrieval_text(state)
        pairs = list(similarity_rows(scenes))
        write_jsonl(args.out / f"{split}.jsonl", records)
        write_jsonl(args.out / f"similarity-{split}.jsonl", pairs)
        stats["splits"][split] = {"rows": len(records), "similarity_pairs": len(pairs), "verdicts": counters,
                                 "families": {dataset: sorted({r.family for r in subset if r.dataset == dataset})
                                              for dataset in counters}}
    (args.out / "manifest.json").write_text(json.dumps(stats, indent=2) + "\n")
    print(json.dumps(stats["splits"], indent=2))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--cache", type=Path, default=ROOT / "target/scene1-downloads")
    p.add_argument("--state-bin", type=Path, default=ROOT / "target/scene1-native/release/scene1-state")
    p.add_argument("--scenes-per-family", type=int, default=30)
    args = p.parse_args()
    if args.scenes_per_family < 1:
        p.error("--scenes-per-family must be positive")
    build(args)


if __name__ == "__main__":
    main()
