"""Prepare eval-only public benchmarks and audit overlap with Scene1 SFT."""
import argparse
import hashlib
import json
import re
import subprocess
import sys
from collections import Counter, defaultdict
from pathlib import Path
from urllib.request import urlopen

from build_data import ROOT, read_jsonl
from contract import dumps

HALO_REV = "9835687b06a6060bcb2d3118fa0eac30735bff64"
HALO_SHA = "8e5d6358353c9e81d2ffcd87a62e4ae2a913191c517f46b745d62d05ef85bb1a"
HALO_URL = f"https://huggingface.co/datasets/LeoTem/halo-alert-triage-eval/resolve/{HALO_REV}/env_fresh2032.jsonl"
HALO_LABELS = {"incident": "malicious", "benign": "benign_authorized",
               "conflict": "cannot_tell", "unresolved": "cannot_tell"}
FIXTURE = "1triage.eval-alert/v1"
SECALERT_ANNOTATIONS = {"attack_type", "kill_chain_all"}


def halo_row(row):
    answer = json.loads(row["answer"])
    alert = answer["alert"]
    variant = answer["variant"]
    review = variant != "benign"
    fixture = {
        "schema": FIXTURE, "id": f"halo-{row['id']}", "time": alert["timestamp_utc"],
        "source": {"siem": "external-benchmark", "product": "HALO alert triage",
                   "rule": "Sign-in alert", "rule_id": "halo-signin"},
        "severity_original": "informational", "mitre": [], "summary": "Sign-in alert",
        "entities": {key: alert[field] for key, field in
                     (("user", "user_id"), ("src_ip", "source_ip"), ("host", "device_id")) if alert[field]},
        "raw": {key: alert[key] for key in ("signals", "target_app", "geo_country")},
    }
    label = {"alert_id": fixture["id"], "category": variant, "verdict": HALO_LABELS[variant],
             "needs_human": review, "review_required": review,
             "group": answer["note_pair_id"] or answer["group_id"]}
    return fixture, label


def evidence_text(value):
    if isinstance(value, str):
        return value
    if isinstance(value, dict):
        return " ".join(evidence_text(val) for _, val in sorted(value.items()))
    if isinstance(value, list):
        return " ".join(map(evidence_text, value))
    return ""


def signatures(value):
    text = evidence_text(value).casefold()
    text = re.sub(r"\b\d{4}-\d\d-\d\dt\d\d:\d\d:\d\d(?:\.\d+)?z\b", " ", text)
    text = re.sub(r"\b(?:\d{1,3}\.){3}\d{1,3}\b|\b[0-9a-f]{12,}\b|\b\d+\b", " ", text)
    words = re.findall(r"[a-z][a-z0-9_-]*", text)
    return {" ".join(words[i:i + 5]) for i in range(len(words) - 4)}


class Overlap:
    def __init__(self):
        self.exact = set()
        self.shingles = defaultdict(list)
        self.sizes = []

    def add(self, raw):
        self.exact.add(dumps(raw))
        features = signatures(raw)
        if len(features) >= 8:
            for feature in features:
                self.shingles[feature].append(len(self.sizes))
            self.sizes.append(len(features))

    def match(self, raw):
        if dumps(raw) in self.exact:
            return "exact"
        features = signatures(raw)
        if len(features) >= 8:
            common = Counter(i for feature in features for i in self.shingles.get(feature, ()))
            if any(count / min(self.sizes[i], len(features)) >= .85 for i, count in common.items()):
                return "near"
        return None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    for suite, options in (("oracle", ["--split", "test"]), ("secalertbench", [])):
        subprocess.run([sys.executable, str(ROOT / "eval/external/fetch.py"), suite,
                        "--out", str(args.out / (suite + "-source")), *options], cwd=ROOT, check=True)
    with urlopen(HALO_URL, timeout=45) as response:
        halo = response.read()
    if hashlib.sha256(halo).hexdigest() != HALO_SHA:
        raise ValueError("HALO archive checksum mismatch")
    overlap = Overlap()
    for split in ("train", "validation"):
        for row in read_jsonl((args.data / f"{split}.jsonl").read_text()):
            for alert in json.loads(row["messages"][1]["content"])["alerts"]:
                raw = alert.get("raw_payload_untrusted_data")
                if raw:
                    overlap.add(raw)
    audit = {}
    for suite in ("halo", "oracle", "secalertbench"):
        out = args.out / suite
        out.mkdir(exist_ok=False)
        counts = Counter()
        if suite == "halo":
            rows = (halo_row(row) for row in read_jsonl(halo.decode()))
        else:
            source = args.out / (suite + "-source")
            labels = read_jsonl((source / "labels.jsonl").read_text())
            rows = ((json.loads((source / (label["alert_id"] + ".json")).read_text()), label) for label in labels)
        with (out / "labels.jsonl").open("w", encoding="utf-8") as handle:
            for fixture, label in rows:
                raw = fixture["raw"]
                if suite == "secalertbench":
                    raw = fixture["raw"] = {k: v for k, v in raw.items() if k not in SECALERT_ANNOTATIONS}
                if suite == "oracle":
                    raw = {"log_window": raw["oracle_state"]}
                if match := overlap.match(raw):
                    counts[match] += 1
                    continue
                counts["kept"] += 1
                (out / f"{fixture['id']}.json").write_text(dumps(fixture) + "\n", encoding="utf-8")
                handle.write(dumps(label) + "\n")
        audit[suite] = {key: counts[key] for key in ("kept", "exact", "near")}
    (args.out / "overlap.json").write_text(dumps(audit) + "\n", encoding="utf-8")
    print(dumps(audit))


if __name__ == "__main__":
    main()
