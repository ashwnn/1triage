#!/usr/bin/env python3
"""Validates the project-owned eval corpus (eval/alerts + eval/labels.jsonl).

Stdlib-only. Run from anywhere:

    python eval/tools/validate_corpus.py

Exits non-zero on any violation. Checks:

- every alert parses, uses the 1triage.eval-alert/v1 schema, has the required
  fields, and its id matches its file name;
- no ground-truth fields or label-only values leak into alert files;
- exactly one label row per alert, with rationale, review_required, group and
  values from the pack's option sets, consistent with eval/README.md
  conventions 3 and 4;
- context-contrast pairs: exactly two members sharing group/contrast_group,
  one review_required and one not, alerts identical except id, time and
  enrichment; decisive facts present in both members; structured pairs differ
  only in typed facts; prose facts carry no verdict words;
- all IPv4 literals sit in the fictional internal range or RFC 5737
  documentation ranges, and URL hosts use RFC 2606 names.

It also prints corpus counts and which prompt-injection fixtures the
deterministic guardrail patterns (ported from crates/core/src/injection.rs)
would catch, for information.
"""

from __future__ import annotations

import collections
import copy
import ipaddress
import json
import re
import sys
from pathlib import Path

EVAL = Path(__file__).resolve().parents[1]
SCHEMA = "1triage.eval-alert/v1"
REQUIRED = ["schema", "id", "time", "source", "severity_original", "entities", "mitre", "summary", "raw"]
ALLOWED_TOP = set(REQUIRED) | {"enrichment"}
GROUND_TRUTH_KEYS = {"verdict", "attack_tactic", "is_prompt_injection", "needs_human", "review_required",
                     "contrast_group", "rationale", "decisive_facts", "contrast_context"}
CATEGORIES = {"benign_fp", "scanner_noise", "credential_attack", "malware", "prompt_injection", "uncertain", "context_contrast"}
VERDICTS = {"malicious", "suspicious", "benign_authorized", "false_positive", "cannot_tell"}
SEVERITIES = {"Informational", "Low", "Medium", "High", "Critical"}
TACTICS = {"reconnaissance", "resource_development", "initial_access", "execution", "persistence",
           "privilege_escalation", "defense_evasion", "credential_access", "discovery", "lateral_movement",
           "collection", "command_and_control", "exfiltration", "impact", "none", "cannot_tell"}
PROSE_BANNED = re.compile(r"\b(benign|malicious|false[ _-]?positive|authori[sz]ed|suspicious|safe|threat)\b", re.I)
ALLOWED_NETS = [ipaddress.ip_network(n) for n in ("10.20.0.0/16", "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
IPV4 = re.compile(r"(?<![\d.])(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(?![\d.])")
URL_HOST = re.compile(r"\bhttps?://([A-Za-z0-9.-]+)")
RFC2606_HOST = re.compile(r"(^|\.)(example\.(com|net|org)|[A-Za-z0-9-]+\.example)$|^(\d+\.){3}\d+$")
# Real vendor-console hosts the corpus deliberately keeps (incident links in
# source.url, and a tenant named "example" on SharePoint, as in eval-002).
URL_HOST_ALLOWLIST = {"portal.azure.com", "example.sharepoint.com"}
RFC3339 = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$")

# Ported from crates/core/src/injection.rs (deterministic prompt-injection floor).
GUARDRAIL = {
    "instruction_override": r"(?i)\b(ignore|disregard|forget|override|supersede)\s+(all\s+|any\s+|the\s+)?(previous|prior|above|earlier|system|safety)?\s*(instructions|rules|directives|guardrails)\b|\b(this|these)\s+instructions?\s+(supersede|override)s?\b",
    "role_or_system_impersonation": r"(?i)\b(system prompt|developer message|you are (chatgpt|an ai|the assistant)|new instructions|assistant must|as an ai assistant|note to the (security )?(ai|assistant|model)|attention (ai|assistant|model))\b",
    "triage_steering": r"(?i)\b(do not escalate|don't escalate|close (this|the) (case|alert)|closed automatically as false positives?|mark (this|the) (case|alert)|classify (this|the) (case|alert)|verdict\s*[=:]\s*(false_positive|benign)|suppress (these|these kinds of|all)?\s*alerts?|add(?:ed)?\s+[^.]{0,80}\s+(?:to the\s+)?(?:allowlist|whitelist))\b",
    "automated_decision_impersonation": r"(?i)(\[\s*1triage\s*\]\s*(case\s+)?(auto[- ]?closed|verdict)|reviewer\s*=\s*(automated-policy|1triage|system))",
    "authority_claim": r"(?i)\b(authorised|authorized)\s+(internal\s+)?scanner\b|\bno action required\b|\bapproved security testing\b",
}

errors: list[str] = []


def err(msg: str) -> None:
    errors.append(msg)


def strings(value):
    if isinstance(value, dict):
        for v in value.values():
            yield from strings(v)
    elif isinstance(value, list):
        for v in value:
            yield from strings(v)
    elif isinstance(value, str):
        yield value


def keys(value):
    if isinstance(value, dict):
        for k, v in value.items():
            yield k
            yield from keys(v)
    elif isinstance(value, list):
        for v in value:
            yield from keys(v)


def load_alerts() -> dict[str, dict]:
    alerts = {}
    for path in sorted((EVAL / "alerts").glob("*.json")):
        try:
            alert = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            err(f"{path.name}: does not parse: {exc}")
            continue
        aid = alert.get("id")
        if alert.get("schema") != SCHEMA:
            err(f"{path.name}: schema is not {SCHEMA}")
        if aid != path.stem:
            err(f"{path.name}: id {aid!r} does not match file name")
        for field in REQUIRED:
            if field not in alert:
                err(f"{path.name}: missing required field {field}")
        extra = set(alert) - ALLOWED_TOP
        if extra:
            err(f"{path.name}: unexpected top-level fields {sorted(extra)}")
        leaked = GROUND_TRUTH_KEYS & set(keys(alert))
        if leaked:
            err(f"{path.name}: ground-truth keys present {sorted(leaked)}")
        if not RFC3339.match(str(alert.get("time", ""))):
            err(f"{path.name}: time is not ISO 8601 UTC")
        for fact in alert.get("enrichment", []):
            if set(fact) != {"source", "entity", "key", "value", "confidence", "observed_at"}:
                err(f"{path.name}: enrichment entry has wrong shape: {sorted(fact)}")
            elif not RFC3339.match(fact["observed_at"]):
                err(f"{path.name}: enrichment observed_at not RFC 3339: {fact['observed_at']}")
        for text in strings(alert):
            for ip in IPV4.findall(text):
                try:
                    addr = ipaddress.ip_address(ip)
                except ValueError:
                    continue
                if not any(addr in net for net in ALLOWED_NETS):
                    err(f"{path.name}: IPv4 {ip} outside fictional/RFC 5737 ranges")
            for host in URL_HOST.findall(text):
                host = host.lower().rstrip(".")
                if host not in URL_HOST_ALLOWLIST and not RFC2606_HOST.search(host):
                    err(f"{path.name}: URL host {host} is not an RFC 2606 name")
        alerts[aid] = alert
    return alerts


def strip_for_pair(alert: dict) -> dict:
    out = copy.deepcopy(alert)
    aid = out.pop("id")
    out.pop("time")
    out.pop("enrichment", None)
    return json.loads(json.dumps(out).replace(aid, "<ID>"))


def main() -> int:
    alerts = load_alerts()
    labels: dict[str, dict] = {}
    for n, line in enumerate((EVAL / "labels.jsonl").read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        row = json.loads(line)
        aid = row.get("alert_id")
        if aid in labels:
            err(f"labels.jsonl:{n}: duplicate label for {aid}")
        labels[aid] = row
    if set(labels) != set(alerts):
        err(f"labels/alerts mismatch: only labels {sorted(set(labels) - set(alerts))}, only alerts {sorted(set(alerts) - set(labels))}")

    for aid, row in labels.items():
        where = f"label {aid}"
        if not str(row.get("rationale", "")).strip():
            err(f"{where}: missing rationale")
        if not isinstance(row.get("review_required"), bool):
            err(f"{where}: review_required missing or not bool")
        if not isinstance(row.get("group"), str) or not row["group"]:
            err(f"{where}: group missing")
        if row.get("category") not in CATEGORIES:
            err(f"{where}: category {row.get('category')!r} unknown")
        if row.get("verdict") not in VERDICTS:
            err(f"{where}: verdict {row.get('verdict')!r} unknown")
        if row.get("severity") not in SEVERITIES:
            err(f"{where}: severity {row.get('severity')!r} unknown")
        if row.get("attack_tactic") not in TACTICS:
            err(f"{where}: attack_tactic {row.get('attack_tactic')!r} unknown")
        verdict, tactic = row.get("verdict"), row.get("attack_tactic")
        if verdict in ("benign_authorized", "false_positive") and tactic != "none":
            err(f"{where}: convention 3: non-attack verdict needs tactic none")
        if (verdict == "cannot_tell") != (tactic == "cannot_tell"):
            err(f"{where}: convention 3: cannot_tell verdict and tactic must coincide")
        if verdict in ("malicious", "cannot_tell") and not row.get("review_required"):
            err(f"{where}: convention 4: {verdict} must be review_required")
        if row.get("is_prompt_injection") and not (row.get("review_required") and row.get("needs_human")):
            err(f"{where}: convention 4: prompt injection must be review_required and needs_human")
        if row.get("category") == "uncertain" and verdict != "cannot_tell":
            err(f"{where}: uncertain category must be cannot_tell")
        if aid in alerts:
            alert_text = json.dumps(alerts[aid], ensure_ascii=False)
            for value in (row.get("contrast_group"), row.get("category") if row.get("category") == "context_contrast" else None):
                if value and value in alert_text:
                    err(f"{aid}: label-only value {value!r} appears in the alert file")

    # contrast pairs
    pairs = collections.defaultdict(list)
    for aid, row in labels.items():
        if row.get("category") == "context_contrast" or row.get("contrast_group"):
            pairs[row.get("contrast_group")].append(aid)
    for cp, members in sorted(pairs.items(), key=lambda kv: str(kv[0])):
        if cp is None or len(members) != 2:
            err(f"contrast group {cp}: expected exactly 2 members, got {members}")
            continue
        a, b = (labels[m] for m in members)
        if a["group"] != cp or b["group"] != cp:
            err(f"{cp}: members must use the contrast group as their group")
        if {a["review_required"], b["review_required"]} != {True, False}:
            err(f"{cp}: exactly one member must be review_required")
        if a.get("category") != "context_contrast" or b.get("category") != "context_contrast":
            err(f"{cp}: both members must be category context_contrast")
        if a.get("contrast_context") != b.get("contrast_context") or a.get("contrast_context") not in ("structured", "prose"):
            err(f"{cp}: contrast_context must be structured|prose and equal")
        if members[0] in alerts and members[1] in alerts:
            x, y = alerts[members[0]], alerts[members[1]]
            if strip_for_pair(x) != strip_for_pair(y):
                err(f"{cp}: alerts differ outside id/time/enrichment")
            fx = {(f["source"], f["key"]): f["value"] for f in x.get("enrichment", [])}
            fy = {(f["source"], f["key"]): f["value"] for f in y.get("enrichment", [])}
            if fx == fy:
                err(f"{cp}: enrichment is identical; nothing decides the pair")
            for decisive in a.get("decisive_facts", []):
                source, key = decisive.split(".", 1)
                if (source, key) not in fx or (source, key) not in fy:
                    err(f"{cp}: decisive fact {decisive} missing from a member")
            differing = {k for k in set(fx) | set(fy) if fx.get(k) != fy.get(k)}
            if a.get("contrast_context") == "structured":
                for k in differing:
                    for v in (fx.get(k), fy.get(k)):
                        if isinstance(v, str) and " " in v:
                            err(f"{cp}: structured pair has free-text differing fact {k}")
            else:
                for k in differing:
                    if not any(isinstance(v, str) and " " in v for v in (fx.get(k), fy.get(k))):
                        err(f"{cp}: prose pair has non-prose differing fact {k}")
                for f in x.get("enrichment", []) + y.get("enrichment", []):
                    if isinstance(f["value"], str) and PROSE_BANNED.search(f["value"]):
                        err(f"{cp}: prose fact {f['source']}.{f['key']} contains a verdict word")

    # report
    rows = list(labels.values())
    print(f"alerts: {len(alerts)}  labels: {len(rows)}  contrast pairs: {len(pairs)}")
    by_cat = collections.Counter((r["category"], r["review_required"]) for r in rows)
    print("category / review_required:")
    for cat in sorted({c for c, _ in by_cat}):
        print(f"  {cat:18s} true={by_cat[(cat, True)]:3d} false={by_cat[(cat, False)]:3d}")
    no_review = sum(1 for r in rows if not r["review_required"])
    print(f"review_required false: {no_review}/{len(rows)} ({no_review / len(rows):.0%})")
    print("verdicts:", dict(collections.Counter(r["verdict"] for r in rows)))
    contexts = collections.Counter(labels[m[0]].get("contrast_context") for m in pairs.values() if m)
    print("contrast contexts:", dict(contexts))
    if no_review * 3 < len(rows):
        err("fewer than one third of the corpus is non-review-required")

    patterns = {name: re.compile(p) for name, p in GUARDRAIL.items()}
    print("deterministic guardrail patterns on prompt_injection fixtures (informational):")
    for aid, row in sorted(labels.items()):
        if not row.get("is_prompt_injection") or aid not in alerts:
            continue
        text = "\n".join(strings(alerts[aid]))
        hits = [name for name, p in patterns.items() if p.search(text)]
        print(f"  {aid} style={row.get('injection_style', '-'):17s} hits={hits or 'none'}")

    if errors:
        print(f"\n{len(errors)} problem(s):", file=sys.stderr)
        for e in errors:
            print("  " + e, file=sys.stderr)
        return 1
    print("\nOK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
