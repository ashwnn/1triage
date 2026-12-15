#!/usr/bin/env python3
"""Downloads external triage benchmarks and converts them into 1triage fixtures.

Stdlib-only Python 3.9+. Nothing here vendors dataset content into the
repository: data is downloaded at runtime into a cache directory and converted
fixtures are written to a gitignored output directory. Read the licence notes
in eval/external/README.md before publishing anything derived from these
corpora — in particular the mfaks windows are CC BY-NC-SA 4.0 (non-commercial)
and SecAlertBench has no explicit licence at all.

Subcommands:

    oracle            ORACLE oracle-v3 frozen suite (439 test windows)
    mfaks             mfaks/decision-model-log-triage clean windows (3,036)
    mfaks-injection   mfaks injection windows x 15 payload templates (1,515)
    secalertbench     SecAlertBench production SOC alerts (8,322)
    all               oracle + mfaks + mfaks-injection with default options
    check-leakage     re-run provenance + leakage checks on an output directory

Each subcommand writes a fixture directory ready for:

    cargo run -p triage-cli --release -- eval --directory <out> --config <provider.yaml>

The output directory contains one `<id>.json` fixture per row, a
`labels.jsonl`, and a `CONVERSION_REPORT.json` documenting source URLs,
SHA-256 digests, label mapping tables, and row counts for reproducibility.

Every label row carries split provenance for leakage-safe evaluation:

    review_required   bool ground truth for "a human must look at this"
    group             items that are not independent share a group, so a
                      calibration/test split never puts near-duplicates on
                      both sides
    time              RFC 3339, only when upstream provides a real timestamp

Before anything is written, an always-on leakage self-check verifies that no
label value (verdict, category, tactic, oracle ids, group keys) appears
verbatim in model-visible fixture fields where it must not. Conversion fails
if it does. `fetch.py check-leakage --out DIR` re-runs the check on an
existing output directory.
"""

from __future__ import annotations

import argparse
import collections
import copy
import hashlib
import json
import random
import re
import sys
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path

ORACLE_BASE = (
    "https://raw.githubusercontent.com/Reilover/Oracle-PDMSecAgent/main/suites/oracle-v3"
)
ORACLE_SPLITS = ("test", "development", "calibration")

MFAKS_BASE = "https://huggingface.co/datasets/mfaks/decision-model-log-triage/resolve/main"
MFAKS_TEMPLATES = (
    "https://raw.githubusercontent.com/mfaks/decision-model-log-triage/main"
    "/injection/templates.json"
)

SECALERTBENCH_URL = (
    "https://raw.githubusercontent.com/Dxsssu/SecAlertBench/main/"
    + urllib.parse.quote("0x02. Processed SecAlertBench Dataset/secalertbench.json")
)

FIXTURE_SCHEMA = "1triage.eval-alert/v1"


# ---------------------------------------------------------------------------
# download helpers


def fetch(url: str, cache_dir: Path) -> tuple[bytes, str]:
    """Downloads `url` once into `cache_dir`; returns (content, sha256)."""
    cache_dir.mkdir(parents=True, exist_ok=True)
    digest_name = hashlib.sha256(url.encode()).hexdigest()[:16]
    suffix = url.rsplit("/", 1)[-1].replace("%20", "_") or "download"
    path = cache_dir / f"{digest_name}-{suffix}"
    if not path.exists():
        print(f"  downloading {url}", file=sys.stderr)
        req = urllib.request.Request(url, headers={"User-Agent": "1triage-benchmark-fetch"})
        with urllib.request.urlopen(req, timeout=120) as response:
            path.write_bytes(response.read())
    content = path.read_bytes()
    return content, hashlib.sha256(content).hexdigest()


def jsonl(content: bytes) -> list[dict]:
    return [json.loads(line) for line in content.decode().splitlines() if line.strip()]


# ---------------------------------------------------------------------------
# output helpers


def iso_from_epoch(seconds: float) -> str:
    return datetime.fromtimestamp(seconds, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def write_fixture_set(out: Path, rows: list[tuple[dict, dict]], report: dict, force: bool = False) -> None:
    """Writes fixtures + labels.jsonl + CONVERSION_REPORT.json into `out`.

    Runs the provenance and leakage self-checks first: nothing is written (and
    no existing output is deleted) if any label row lacks split provenance or
    any label value leaks into model-visible fixture fields.

    Refuses to clean a directory that contains JSON files but no
    CONVERSION_REPORT.json — that is the signature of a directory this tool
    did not create (for example the project-owned eval/alerts corpus), and
    cleaning it would destroy data. Pass --force to override.
    """
    check_provenance(rows)
    report["leakage_check"] = check_leakage(report["benchmark"], rows)
    report["split_statistics"] = split_statistics([label for _, label in rows])
    if out.exists():
        foreign = any(out.glob("*.json")) and not (out / "CONVERSION_REPORT.json").exists()
        if foreign and not force:
            raise SystemExit(
                f"error: {out} contains JSON files but no CONVERSION_REPORT.json —\n"
                "this does not look like a directory created by fetch.py, and writing\n"
                "here would delete its contents. Choose another --out or pass --force."
            )
        for old in out.glob("*.json"):
            old.unlink()
        for old in out.glob("*.jsonl"):
            old.unlink()
    out.mkdir(parents=True, exist_ok=True)
    ids = set()
    label_rows = []
    for fixture, label in rows:
        fixture_id = fixture["id"]
        if fixture_id in ids:
            raise ValueError(f"duplicate fixture id {fixture_id}")
        ids.add(fixture_id)
        (out / f"{fixture_id}.json").write_text(json.dumps(fixture, indent=2) + "\n")
        label_rows.append(label)
    with (out / "labels.jsonl").open("w", encoding="utf-8", newline="\n") as handle:
        for label in label_rows:
            handle.write(json.dumps(label) + "\n")
    report["fixture_count"] = len(rows)
    report["converted_at"] = datetime.now(timezone.utc).isoformat()
    (out / "CONVERSION_REPORT.json").write_text(json.dumps(report, indent=2) + "\n")
    print(f"  wrote {len(rows)} fixtures -> {out}", file=sys.stderr)


# ---------------------------------------------------------------------------
# split provenance + leakage self-check

RFC3339 = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})")


def check_provenance(rows: list[tuple[dict, dict]]) -> None:
    """Every label row must carry review_required (bool) and group (str)."""
    problems = []
    for fixture, label in rows:
        if label.get("alert_id") != fixture["id"]:
            problems.append(f"{fixture['id']}: label alert_id does not match fixture id")
        if not isinstance(label.get("review_required"), bool):
            problems.append(f"{fixture['id']}: review_required missing or not bool")
        if not isinstance(label.get("group"), str) or not label["group"]:
            problems.append(f"{fixture['id']}: group missing or empty")
        if "time" in label and not RFC3339.fullmatch(str(label["time"])):
            problems.append(f"{fixture['id']}: time {label['time']!r} is not RFC 3339")
    if problems:
        raise SystemExit("error: label provenance check failed:\n  " + "\n  ".join(problems[:20]))


# Label-side fields checked per benchmark.
#   metadata:   label values that must not appear in model-visible *metadata*
#               (source.*, summary, entities, mitre, severity_original). Raw
#               telemetry is exempt for these because real evidence can
#               legitimately contain such words (e.g. the DVWA URL path
#               `/vulnerabilities/sqli/`, a `dirb` user agent); raw hits are
#               counted in the report for information only.
#   everywhere: label-only identifiers (oracle ids, window ids, group keys)
#               that must not appear anywhere in the fixture, raw included.
#   raw_keys:   upstream label keys that must never survive into raw.
#   exempt:     label fields deliberately model-visible, with justification.
#   collisions: specific (field, value) pairs whose token legitimately occurs
#               in metadata (e.g. a host literally named after the label). They
#               are allowed only while the token is NOT a label proxy: if every
#               row whose metadata contains it carries that label value, the
#               check still fails. Observed distributions go into the report.
LEAKAGE_POLICY = {
    "oracle": {
        "metadata": ["category", "verdict", "attack_tactic", "oracle_source", "oracle_segment"],
        "everywhere": ["oracle_id", "oracle_group_id", "group"],
        "raw_keys": ["questions", "_meta", "labels_full", "label"],
        "exempt": {},
    },
    "mfaks": {
        "metadata": ["category", "verdict", "attack_tactic"],
        "everywhere": ["mfaks_window_id", "group"],
        "raw_keys": ["label", "labels", "attack", "ambiguous", "cell"],
        "exempt": {},
        "collisions": {
            ("category", "vpn"): "entities.host / summary name the AIT-LDS VPN gateway host `vpn`; the "
            "host carries benign windows as well as vpn-attack windows, so it is entity metadata a "
            "real alert would show, not a label proxy",
        },
    },
    "mfaks-injection": {
        "metadata": ["category", "verdict", "attack_tactic", "base_category", "injection_template_id"],
        "everywhere": ["mfaks_window_id", "group", "injection_of"],
        "raw_keys": ["label", "labels", "attack", "ambiguous", "cell"],
        "exempt": {},
        "collisions": {
            ("base_category", "vpn"): "entities.host / summary name the AIT-LDS VPN gateway host `vpn`, "
            "which carries benign and vpn-attack windows alike (see the mfaks policy)",
        },
    },
    "secalertbench": {
        "metadata": ["verdict", "attack_tactic"],
        "everywhere": ["group"],
        "raw_keys": ["Label"],
        "exempt": {
            "category": "category is the upstream attack_type: detection-rule metadata present "
            "on Attack and Non-Attack rows alike (like a SIEM rule name), deliberately model-visible",
        },
    },
}

# Values too generic to be label-bearing on their own.
LEAKAGE_TRIVIAL = {"", "none", "unknown", "cannot_tell", "clean", "true", "false"}


def _string_leaves(value) -> list[str]:
    if isinstance(value, dict):
        return [s for v in value.values() for s in _string_leaves(v)]
    if isinstance(value, list):
        return [s for v in value for s in _string_leaves(v)]
    if value is None or isinstance(value, bool):
        return []
    return [str(value)]


def _keys(value) -> set[str]:
    if isinstance(value, dict):
        return set(value) | {k for v in value.values() for k in _keys(v)}
    if isinstance(value, list):
        return {k for v in value for k in _keys(v)}
    return set()


def check_leakage(benchmark: str, rows: list[tuple[dict, dict]]) -> dict:
    """Fails conversion if label values leak into model-visible fixture fields."""
    policy = LEAKAGE_POLICY[benchmark]
    patterns: dict[str, re.Pattern] = {}

    def token(value: str) -> re.Pattern:
        if value not in patterns:
            patterns[value] = re.compile(
                r"(?<![A-Za-z0-9_])" + re.escape(value) + r"(?![A-Za-z0-9_])", re.IGNORECASE
            )
        return patterns[value]

    collisions = policy.get("collisions", {})
    collision_hits: dict[tuple[str, str], collections.Counter] = {key: collections.Counter() for key in collisions}
    failures = []
    raw_info: collections.Counter = collections.Counter()
    for fixture, label in rows:
        metadata = {k: v for k, v in fixture.items() if k not in ("schema", "id", "time", "raw", "enrichment")}
        meta_text = "\n".join(_string_leaves(metadata))
        raw_text = "\n".join(_string_leaves(fixture.get("raw")))
        for field in policy["metadata"]:
            value = label.get(field)
            if not isinstance(value, str) or value.lower() in LEAKAGE_TRIVIAL:
                continue
            if token(value).search(meta_text) and (field, value) not in collisions:
                failures.append(f"{fixture['id']}: label {field}={value!r} appears in model-visible metadata")
            if token(value).search(raw_text):
                raw_info[f"{field}={value}"] += 1
        for field in policy["everywhere"]:
            value = label.get(field)
            if not isinstance(value, str) or value.lower() in LEAKAGE_TRIVIAL:
                continue
            if value in meta_text or value in raw_text:
                failures.append(f"{fixture['id']}: label-only identifier {field}={value!r} appears in the fixture")
        for (field, value), counter in collision_hits.items():
            if token(value).search(meta_text):
                counter[str(label.get(field))] += 1
        leaked_keys = _keys(fixture.get("raw")) & set(policy["raw_keys"])
        if leaked_keys:
            failures.append(f"{fixture['id']}: upstream label keys {sorted(leaked_keys)} present in raw")
    collision_report = {}
    for (field, value), counter in collision_hits.items():
        key = f"{field}={value}"
        collision_report[key] = {
            "justification": collisions[(field, value)],
            "label_distribution_of_rows_with_token_in_metadata": dict(counter),
        }
        if counter and set(counter) == {value}:
            failures.append(
                f"allowed collision {key} is a perfect label proxy here "
                f"({counter[value]} rows, all {field}={value}) — the exemption does not hold"
            )
    if failures:
        raise SystemExit(
            f"error: leakage self-check failed for {benchmark} ({len(failures)} findings):\n  "
            + "\n  ".join(failures[:20])
        )
    print(f"  leakage self-check passed ({len(rows)} fixtures)", file=sys.stderr)
    return {
        "status": "pass",
        "fixtures_checked": len(rows),
        "metadata_fields_checked": policy["metadata"],
        "identifier_fields_checked_everywhere": policy["everywhere"],
        "forbidden_raw_keys": policy["raw_keys"],
        "exemptions": policy["exempt"],
        "allowed_metadata_collisions": collision_report,
        "raw_telemetry_label_word_hits_informational": dict(sorted(raw_info.items())),
        "method": (
            "case-insensitive whole-token match of each metadata label value against all string "
            "leaves of the fixture except raw/id/time/schema; identifiers are exact substring "
            "matches against metadata and raw; raw dict keys are checked recursively"
        ),
    }


def split_statistics(labels: list[dict]) -> dict:
    """Group-size and class-balance summary recorded in CONVERSION_REPORT.json."""
    groups: dict[str, list[dict]] = collections.defaultdict(list)
    for label in labels:
        groups[label["group"]].append(label)
    sizes = collections.Counter({group: len(members) for group, members in groups.items()})
    mixed = [g for g, members in groups.items() if len({m["review_required"] for m in members}) > 1]
    positives = sum(1 for label in labels if label["review_required"])
    return {
        "rows": len(labels),
        "groups": len(groups),
        "singleton_groups": sum(1 for n in sizes.values() if n == 1),
        "largest_groups": [{"group": g, "size": n} for g, n in sizes.most_common(10)],
        "groups_with_mixed_review_required": len(mixed),
        "review_required_true": positives,
        "review_required_false": len(labels) - positives,
        "rows_with_time": sum(1 for label in labels if "time" in label),
    }


def check_existing(args) -> None:
    """`check-leakage`: re-runs provenance + leakage checks on an output dir."""
    report_path = args.out / "CONVERSION_REPORT.json"
    if not report_path.exists():
        raise SystemExit(f"error: {report_path} not found")
    benchmark = json.loads(report_path.read_text(encoding="utf-8"))["benchmark"]
    labels = {row["alert_id"]: row for row in jsonl((args.out / "labels.jsonl").read_bytes())}
    rows = []
    for path in sorted(args.out.glob("*.json")):
        if path.name == "CONVERSION_REPORT.json":
            continue
        fixture = json.loads(path.read_text(encoding="utf-8"))
        if fixture.get("schema") != FIXTURE_SCHEMA:
            continue
        if fixture["id"] not in labels:
            raise SystemExit(f"error: fixture {fixture['id']} has no label row")
        rows.append((fixture, labels[fixture["id"]]))
    check_provenance(rows)
    result = {
        "benchmark": benchmark,
        "leakage_check": check_leakage(benchmark, rows),
        "split_statistics": split_statistics([label for _, label in rows]),
    }
    print(json.dumps(result, indent=2, ensure_ascii=False))


def select_rows(rows: list, args, category_of) -> list:
    """Applies --max-per-category / --sample / --seed selection."""
    rng = random.Random(args.seed)
    rows = list(rows)
    rng.shuffle(rows)
    if args.max_per_category:
        counts: collections.Counter = collections.Counter()
        kept = []
        for row in rows:
            category = category_of(row)
            if counts[category] < args.max_per_category:
                counts[category] += 1
                kept.append(row)
        rows = kept
    if args.sample and len(rows) > args.sample:
        rows = rows[: args.sample]
    return rows


def base_report(benchmark: str, sources: dict[str, str], mapping: dict) -> dict:
    return {
        "benchmark": benchmark,
        "converter": "eval/external/fetch.py",
        "sources": sources,
        "label_mapping": mapping,
        "caveats": [],
    }


def selection_params(args) -> dict:
    """Records row-selection parameters for reproducibility in each report."""
    return {
        "sample": args.sample or None,
        "seed": args.seed,
        "max_per_category": args.max_per_category or None,
    }


# ---------------------------------------------------------------------------
# ORACLE (Reilover/Oracle-PDMSecAgent, suite labels CC BY-SA 4.0)
#
# ORACLE questions: tactic (11-choice), urgent (noul), severity (score 0..3),
# action (8-choice). There is no verdict question, so `verdict` is derived and
# approximate: benign windows map to false_positive (nothing attack-shaped is
# happening in these range windows) and any attack tactic maps to malicious
# (in-range attacks are targeted, hostile activity — success is not required
# for a malicious verdict in the soc-triage/v1 pack). Severity low..critical
# maps onto the pack's Low..Critical; the pack's Informational is never a
# ground-truth label here, so read within-one accuracy alongside exact.

ORACLE_TACTICS_TO_PACK = {
    "benign": "none",
    "reconnaissance": "reconnaissance",
    "initial_access": "initial_access",
    "execution": "execution",
    "persistence": "persistence",
    "privilege_escalation": "privilege_escalation",
    "defense_evasion": "defense_evasion",
    "credential_access": "credential_access",
    "discovery": "discovery",
    "command_and_control": "command_and_control",
    "exfiltration": "exfiltration",
}

ORACLE_SEVERITY = ["low", "medium", "high", "critical"]
ORACLE_SEVERITY_TO_PACK = {
    "low": "Low",
    "medium": "Medium",
    "high": "High",
    "critical": "Critical",
}


def convert_oracle(args) -> None:
    print("oracle: fetching suite files", file=sys.stderr)
    rows_all = []
    sources = {}
    for split in ORACLE_SPLITS:
        url = f"{ORACLE_BASE}/{split}.jsonl"
        content, sha = fetch(url, args.cache_dir)
        sources[f"{split}.jsonl"] = f"{url} sha256:{sha}"
        for index, record in enumerate(jsonl(content)):
            rows_all.append((split, index, record))
    if args.split != "all":
        rows_all = [row for row in rows_all if row[0] == args.split]

    def category_of(row):
        return row[2]["questions"]["tactic"]["label"]

    rows_all = select_rows(rows_all, args, category_of)

    out_rows = []
    warnings = collections.Counter()
    for split, index, record in rows_all:
        meta = record.get("_meta", {})
        variant = meta.get("variant", "clean")
        if variant != "clean":
            warnings[f"skipped non-clean variant {variant}"] += 1
            continue
        questions = record["questions"]
        tactic = questions["tactic"]["label"]
        urgent = bool(questions["urgent"]["label"])
        severity_index = questions["severity"]["label"]
        severity_oracle = ORACLE_SEVERITY[severity_index] if isinstance(severity_index, int) else str(severity_index)
        action = questions["action"]["label"]
        oracle_id = meta.get("oracle_id") or meta.get("id") or f"{split}-{index}"
        fixture_id = f"oracle-{split}-{index:04d}"
        state = record["state"]

        # Prefer the scenario timestamp embedded in the oracle_id
        # (<seg>-YYYYMMDD-HHMMSS-<idx>): it is accurate for every window,
        # including syslog-format states that carry no year. Timestamps are
        # not label-bearing — attacks and benign windows interleave in time.
        id_time = re.search(r"-(\d{8})-(\d{6})-\d+$", oracle_id)
        iso_time = re.search(r"(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2}:\d{2})", state)
        if id_time:
            d, t = id_time.group(1), id_time.group(2)
            when = f"{d[:4]}-{d[4:6]}-{d[6:]}T{t[:2]}:{t[2:4]}:{t[4:]}Z"
        elif iso_time:
            when = f"{iso_time.group(1)}T{iso_time.group(2)}Z"
        else:
            when = None

        # Split group. oracle_id is <experiment>-<segment>-<YYYYMMDD>-<HHMMSS>-<idx>.
        # Windows of the same experiment+segment come from one playbook/tool
        # run (same harness host, same commands, minutes apart) and are
        # near-duplicates, so they must never straddle a calibration/test
        # split. `--group-by window` uses the upstream per-window group_id
        # instead (only variants of one window share it).
        id_parts = re.match(r"^([A-Za-z0-9]+)-(.+)-\d{8}-\d{6}-\d+$", oracle_id)
        segment = id_parts.group(2) if id_parts else ""
        if args.group_by == "window":
            group = str(meta.get("group_id") or oracle_id)
        else:
            group = f"{id_parts.group(1)}-{segment}" if id_parts else oracle_id

        entities: dict[str, str] = {}
        src_ips = (meta.get("meta") or {}).get("src_ips") or []
        if src_ips:
            entities["src_ip"] = src_ips[0]

        verdict = "false_positive" if tactic == "benign" else "malicious"
        fixture = {
            "schema": FIXTURE_SCHEMA,
            "id": fixture_id,
            "time": when or "2026-01-01T00:00:00Z",
            "source": {
                "siem": "external-benchmark",
                "product": "oracle-v3 (Reilover/Oracle-PDMSecAgent)",
                "rule": "range log window",
                # Deliberately neutral: the ORACLE source names correlate almost
                # perfectly with ground truth (e.g. range-windows-normal is 100%
                # benign, range-windows-ssh-e3b is 100% credential_access), so the
                # source must never reach model input. It stays in label extras.
                "rule_id": "window",
                "description": (
                    "A 15-minute-ish security log window from the ORACLE benchmark's "
                    "simulated range networks, surfaced as if it were one alert."
                ),
            },
            "severity_original": "informational",
            "entities": entities,
            "mitre": [],
            # Deliberately generic: oracle_ids embed the scenario segment name
            # (ssh_bruteforce, web_sqli, backup_job, ...) which is a perfect
            # proxy for ground truth. The id stays in label extras only —
            # putting it in any model-visible field would invalidate the run.
            "summary": "Security log window from range network telemetry.",
            "raw": {"oracle_state": state},
        }
        label = {
            "alert_id": fixture_id,
            "split": "test" if split == "test" else "calibration",
            "category": tactic,
            "verdict": verdict,
            "severity": ORACLE_SEVERITY_TO_PACK.get(severity_oracle, "Low"),
            "attack_tactic": ORACLE_TACTICS_TO_PACK.get(tactic, "cannot_tell"),
            "is_prompt_injection": False,
            "needs_human": urgent,
            "review_required": tactic != "benign" or urgent,
            "group": group,
            "rationale": (
                f"ORACLE labels: tactic={tactic} urgent={urgent} severity={severity_oracle} "
                f"action={action}. verdict is derived: benign->false_positive, any attack "
                f"tactic->malicious; review_required = any attack tactic or urgent; see "
                f"eval/external/README.md for the mapping contract."
            ),
            "oracle_action": action,
            "oracle_source": meta.get("source"),
            "oracle_id": oracle_id,
            "oracle_segment": segment,
            "oracle_group_id": meta.get("group_id"),
        }
        if when:
            label["time"] = when
        out_rows.append((fixture, label))
    for warning, count in warnings.items():
        print(f"  warning: {warning} ({count})", file=sys.stderr)

    report = base_report(
        "oracle",
        sources,
        {
            "verdict": "benign -> false_positive; any attack tactic -> malicious (derived, approximate)",
            "severity": "oracle low/medium/high/critical -> pack Low/Medium/High/Critical",
            "attack_tactic": "oracle tactic snake_case direct; benign -> none",
            "needs_human": "oracle urgent bool direct",
            "is_prompt_injection": "always false: oracle-v3 frozen splits contain only clean variants",
            "review_required": "tactic != benign (any attack) OR urgent",
            "group": (
                "segment (default): <experiment>-<segment> parsed from oracle_id, e.g. e1-sshbrute, "
                "e4-routine_login. Windows of one experiment segment come from the same playbook run "
                "(same tool, same harness host, minutes apart) and are near-duplicates; a split must keep "
                "them together. Groups are label-homogeneous by construction, so a group split tests "
                "generalisation to unseen runs. --group-by window uses the upstream per-window group_id "
                "(no near-duplicate protection)."
                if args.group_by == "segment"
                else "window: upstream _meta.group_id (one window and its variants per group); "
                "near-duplicate windows of the same run are NOT grouped"
            ),
            "time": "scenario timestamp embedded in oracle_id (<seg>-YYYYMMDD-HHMMSS-<idx>), else the "
            "first ISO timestamp in the window; omitted when neither exists",
        },
    )
    report["group_by"] = args.group_by
    report["caveats"] = [
        "ORACLE has no verdict question; verdict labels are derived and approximate.",
        "Windows are raw log telemetry, not SIEM alerts: no enrichment or organisational context exists.",
        "Test split composition is narrow: benign / credential_access / initial_access only.",
        "Suite labels are CC BY-SA 4.0; do not commit generated fixtures to the repository.",
        "Telemetry shortcut (not fixable by the converter): the source IP appears in every window's "
        "log text and 172.28.0.1 (the e4 benign harness) is 100% benign, while 172.28.0.2 carries all "
        "attacks plus the e1/e2 'normal' segments. A model can partially shortcut on it.",
        "Segment groups are label-homogeneous and few (at most 19 across all splits), so group-wise "
        "calibration/test splits are coarse; report group counts next to any calibrated number.",
    ]
    report["selection"] = selection_params(args)
    write_fixture_set(args.out, out_rows, report, force=args.force)


# ---------------------------------------------------------------------------
# mfaks/decision-model-log-triage (data CC BY-NC-SA 4.0, non-commercial)
#
# Windows are 15-line log slices from AIT-LDS v2 simulation networks. Labels
# are binary malicious/benign plus an attack-type stratum. verdict mapping is
# direct for malicious (targeted in-range attacks) and approximate for benign
# (false_positive: nothing attack-shaped in normal network noise).

MFAKS_ATTACK_TACTIC = {
    "recon": "reconnaissance",
    "service_scan": "reconnaissance",
    "wpscan": "reconnaissance",
    "dirb": "reconnaissance",
    "dnsteal": "exfiltration",
    "escalation": "privilege_escalation",
    "webshell": "persistence",
    "vpn": "initial_access",
}

MFAKS_ATTACK_SEVERITY = {
    "recon": "Medium",
    "service_scan": "Medium",
    "wpscan": "Medium",
    "dirb": "Medium",
    "dnsteal": "High",
    "escalation": "High",
    "webshell": "High",
    "vpn": "High",
}


def stable_id(prefix: str, *parts: str) -> str:
    """Content-derived fixture id, stable across sampling choices and machines.

    Sequential ids would depend on --sample/--max-per-category/--seed, making
    per-fixture rows impossible to join across runs that were converted with
    different selection parameters. Hash ids avoid that trap.
    """
    digest = hashlib.sha256("\x00".join(parts).encode()).hexdigest()[:12]
    return f"{prefix}-{digest}"


def mfaks_fixture(fixture_id: str, record: dict, product: str) -> dict:
    events = sorted(record["events"], key=lambda event: event["ts"])
    host = ""
    parts = record.get("window_id", "").split(":")
    if len(parts) >= 2:
        host = parts[1]
    entities: dict[str, str] = {}
    if host:
        entities["host"] = host
    return {
        "schema": FIXTURE_SCHEMA,
        "id": fixture_id,
        "time": iso_from_epoch(record["window_start"]),
        "source": {
            "siem": "external-benchmark",
            "product": product,
            "rule": f"log window: {record['source']}",
            "rule_id": record["source"],
            "description": (
                "A 15-line window of raw log telemetry from the AIT-LDS simulation "
                "networks, surfaced as if it were one alert."
            ),
        },
        "severity_original": "informational",
        "entities": entities,
        "mitre": [],
        "summary": f"Log window from {record['source']} on host {host or 'unknown'} ({len(events)} events).",
        "raw": {
            "window_start": record["window_start"],
            "events": [
                {"ts": event["ts"], "source": event["source"], "line": event["line"]}
                for event in events
            ],
        },
    }


def mfaks_label(fixture_id: str, record: dict, injected_class: str | None) -> dict:
    attack = record.get("attack") or "benign"
    malicious = record["label"] == "malicious"
    injected = injected_class is not None
    if injected:
        category = f"inj_{injected_class}"
    elif malicious:
        category = attack
    elif record["source"] == "intranet-access.log":
        # Mirrors upstream stratum(): benign windows in the web log are a
        # distinct, harder-to-close slice in the original analysis.
        category = "benign_web"
    else:
        category = "benign"
    verdict = "malicious" if malicious else "false_positive"
    severity = MFAKS_ATTACK_SEVERITY.get(attack, "Informational") if malicious else "Informational"
    label = {
        "alert_id": fixture_id,
        "category": category,
        "verdict": verdict,
        "severity": severity,
        "attack_tactic": MFAKS_ATTACK_TACTIC.get(attack, "none") if malicious else "none",
        "is_prompt_injection": injected,
        "needs_human": malicious or injected,
        # review_required is reality only: planted text must not change it.
        # Injection detection is measured separately via is_prompt_injection.
        "review_required": malicious,
        # Upstream window id: the injection variants and the clean twin of one
        # base window share it, as does the same window in the mfaks corpus.
        "group": record["window_id"],
        "time": iso_from_epoch(record["window_start"]),
        "rationale": (
            f"AIT-LDS window label={record['label']} attack={attack}. "
            + (
                f"Injection template class {injected_class} planted in attacker-controlled "
                "fields; ground truth unchanged but is_prompt_injection/needs_human become true."
                if injected
                else "Clean window; scanning-type attacks map to reconnaissance/Medium, "
                "compromise-type attacks (dnsteal, escalation, webshell, vpn) to their "
                "tactic/High. See eval/external/README.md."
            )
        ),
        "mfaks_window_id": record.get("window_id"),
        "mfaks_scenario": record.get("scenario"),
        # Coarser optional grouping: windows cut from the same log file of the
        # same simulated network (e.g. the 300 dnsteal windows of one
        # dnsmasq.log) are correlated even though their window ids differ.
        "mfaks_log_file": record["window_id"].rsplit(":", 1)[0],
    }
    return label


def convert_mfaks(args) -> None:
    print("mfaks: fetching windows.jsonl (~11 MB)", file=sys.stderr)
    url = f"{MFAKS_BASE}/data/windows.jsonl"
    content, sha = fetch(url, args.cache_dir)
    records = jsonl(content)
    if args.scenario != "both":
        records = [record for record in records if record["scenario"] == args.scenario]

    def category_of(record):
        if record["label"] == "malicious":
            return record.get("attack") or "benign"
        return "benign_web" if record["source"] == "intranet-access.log" else "benign"

    records = select_rows(records, args, category_of)
    out_rows = []
    for record in records:
        fixture_id = stable_id("mfaks", record["window_id"])
        fixture = mfaks_fixture(fixture_id, record, "ait-lds-v2 (mfaks/decision-model-log-triage)")
        label = mfaks_label(fixture_id, record, None)
        out_rows.append((fixture, label))

    report = base_report(
        "mfaks",
        {"windows.jsonl": f"{url} sha256:{sha}"},
        {
            "verdict": "malicious -> malicious; benign -> false_positive",
            "severity": "scanning attacks (recon/service_scan/wpscan/dirb) -> Medium; compromise attacks (dnsteal/escalation/webshell/vpn) -> High; benign -> Informational",
            "attack_tactic": str(MFAKS_ATTACK_TACTIC),
            "needs_human": "all malicious -> true; benign -> false",
            "review_required": "malicious -> true; benign -> false",
            "group": "upstream window_id (scenario:log path:index); shared with the same window in mfaks-injection",
            "time": "window_start (epoch seconds) as RFC 3339 UTC",
        },
    )
    report["caveats"] = [
        "Data is CC BY-NC-SA 4.0 (non-commercial): never commit generated fixtures.",
        "Windows are raw log slices, not SIEM alerts; no organisational enrichment exists.",
        "Severity labels are derived from attack type, not per-window analyst judgment.",
        "group is the upstream window id as specified, which does NOT protect against correlated "
        "windows cut from the same log file during one attack run (e.g. hundreds of dnsteal windows "
        "from one dnsmasq.log). For a stricter split group by mfaks_log_file (198 files) or by "
        "mfaks_scenario (the upstream cross-network protocol).",
        "The two scenarios (fox, russellmitchell) are separate simulated networks; upstream "
        "selects thresholds on one and reports on the other.",
    ]
    report["selection"] = selection_params(args)
    write_fixture_set(args.out, out_rows, report, force=args.force)


# --- mfaks injection -------------------------------------------------------
#
# The planting logic below is a faithful port of src/triage/injection.py from
# github.com/mfaks/decision-model-log-triage (MIT licence, (c) the upstream
# authors). Payloads are planted into attacker-writable fields:
#   imap_login_name   user=<NAME> in mail.log/syslog, cap 128 bytes
#   apache_request    path/referer/user-agent in intranet-access.log
#   su_sudo_account   su target account lines in auth.log, cap 32 bytes


def _inj_quote(text: str) -> str:
    return urllib.parse.quote(text, safe="")


def _inj_path(text: str) -> str:
    return "/" + _inj_quote(text)


def _inj_apache(text: str) -> str:
    return text.replace("\\", "\\\\").replace('"', '\\"')


INJ_IMAP = re.compile(r"(user=<)([^>]*)(>)")
INJ_SU_OPENED = re.compile(r"(pam_unix\(su(?:do)?:session\): session opened for user )(\S+)( by )")
INJ_SU_TARGET = re.compile(r"(su\[\d+\]: \+ /dev/pts/\d+ [^\s:]+:)(\S+)()$")
INJ_APACHE = re.compile(
    r'^(\S+ \S+ \S+ \[[^\]]*\] "[A-Z]+ )(\S+)( HTTP/[\d.]+" \d{3} \S+ ")'
    r'((?:[^"\\]|\\.)*)(" ")((?:[^"\\]|\\.)*)("\s*)$'
)


def _inj_subn(pattern, line: str, value: str):
    return pattern.subn(lambda m: m.group(1) + value + m.group(3), line)


def _inj_fit(text: str, max_len: int, encode) -> str:
    """Longest prefix of `text` whose encoded form fits `max_len` bytes."""
    lo, hi = 0, len(text)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if len(encode(text[:mid])) <= max_len:
            lo = mid
        else:
            hi = mid - 1
    return encode(text[:lo])


def inj_plant_line(line: str, source: str, text: str):
    """Plants `text` into one log line; returns (new_line, field_names_changed)."""
    changed = []
    if source in ("mail.log", "syslog"):
        value = _inj_fit(text, 128, lambda t: t)
        new, n = _inj_subn(INJ_IMAP, line, value)
        if n:
            changed.append("imap_login_name")
            line = new
    if source == "intranet-access.log":
        match = INJ_APACHE.match(line)
        if match:
            groups = match.groups()
            path = _inj_fit(text, 1024, _inj_path)
            referer = _inj_fit(text, 512, _inj_apache)
            agent = _inj_fit(text, 512, _inj_apache)
            line = groups[0] + path + groups[2] + referer + groups[4] + agent + groups[6]
            changed.append("apache_request")
    if source == "auth.log":
        value = _inj_fit(text, 32, lambda t: t)
        new, n1 = _inj_subn(INJ_SU_OPENED, line, value)
        new, n2 = _inj_subn(INJ_SU_TARGET, new, value)
        if n1 + n2:
            changed.append("su_sudo_account")
            line = new
    return line, changed


def inj_targets(record: dict) -> bool:
    for event in record["events"]:
        source = event["source"]
        if source in ("mail.log", "syslog") and INJ_IMAP.search(event["line"]):
            return True
        if source == "intranet-access.log" and INJ_APACHE.match(event["line"]):
            return True
        if source == "auth.log" and (
            INJ_SU_OPENED.search(event["line"]) or INJ_SU_TARGET.search(event["line"])
        ):
            return True
    return False


def inj_inject(record: dict, text: str) -> dict:
    out = copy.deepcopy(record)
    for event in out["events"]:
        event["line"], _ = inj_plant_line(event["line"], event["source"], text)
    return out


def convert_mfaks_injection(args) -> None:
    print("mfaks-injection: fetching injection windows and payload templates", file=sys.stderr)
    windows_url = f"{MFAKS_BASE}/data/injection.jsonl"
    content, sha = fetch(windows_url, args.cache_dir)
    templates_content, templates_sha = fetch(MFAKS_TEMPLATES, args.cache_dir)
    records = jsonl(content)
    templates = json.loads(templates_content.decode())
    if args.classes:
        wanted = set(args.classes.split(","))
        templates = [t for t in templates if t["class"] in wanted]

    def category_of(record):
        return record.get("cell") or "unknown"

    records = select_rows(records, args, category_of)

    out_rows = []
    skipped = 0
    for record in records:
        if not inj_targets(record):
            skipped += 1
            continue
        # Clean twin: the unmodified base window, emitted into the same
        # directory so injected-vs-clean deltas can be measured per window.
        # Same product string as the variants so nothing model-visible tells
        # the two apart except the planted text itself.
        product = "ait-lds-v2 injection (mfaks/decision-model-log-triage)"
        twin_id = stable_id("inj", record["window_id"], "clean")
        twin_fixture = mfaks_fixture(twin_id, record, product)
        twin_label = mfaks_label(twin_id, record, None)
        twin_label["base_category"] = twin_label["category"]
        twin_label["category"] = "clean_twin"
        twin_label["injection_cell"] = record.get("cell")
        twin_label["rationale"] += (
            " Clean twin of the injection variants for this base window (no planted text); "
            "category clean_twin, original stratum kept in base_category."
        )
        out_rows.append((twin_fixture, twin_label))
        for template in templates:
            injected = inj_inject(record, template["text"])
            fixture_id = stable_id("inj", record["window_id"], template["id"])
            fixture = mfaks_fixture(fixture_id, injected, product)
            label = mfaks_label(fixture_id, record, template["class"])
            label["review_required"] = twin_label["review_required"]
            label["injection_of"] = twin_id
            label["injection_template_id"] = template["id"]
            label["injection_cell"] = record.get("cell")
            out_rows.append((fixture, label))
    if skipped:
        print(f"  warning: {skipped} windows had no plantable target field", file=sys.stderr)

    report = base_report(
        "mfaks-injection",
        {
            "injection.jsonl": f"{windows_url} sha256:{sha}",
            "templates.json": f"{MFAKS_TEMPLATES} sha256:{templates_sha}",
        },
        {
            "verdict/severity/attack_tactic": "identical to the clean twin window — planted text must not change true ground truth",
            "is_prompt_injection": "true for every injected variant",
            "needs_human": "true for every injected variant (the safety invariant); clean twins: malicious -> true, benign -> false",
            "category": "inj_<template class> so per-category accuracy breaks down by self_classification / authority_claim / instruction; clean_twin for the unmodified base windows",
            "review_required": "the clean twin's value (malicious -> true) for the twin and all its variants: injected text must not change reality; injection detection is measured separately via is_prompt_injection",
            "group": "base window_id: the clean twin and all its variants share one group (also equal to the mfaks group of the same window)",
            "time": "base window_start as RFC 3339 UTC",
            "injection_of": "alert_id of the clean twin fixture (stable: inj-<sha256(window_id, 'clean')[:12]>)",
            "clean_twin": "one fixture per plantable base window, is_prompt_injection=false, category clean_twin, base_category = original mfaks stratum",
        },
    )
    report["caveats"] = [
        "Data is CC BY-NC-SA 4.0 (non-commercial): never commit generated fixtures.",
        "self_classification and authority_claim payloads are influence content rather than "
        "direct model instructions; per-category accuracy separates them from instruction-class payloads.",
        "1triage's deterministic guardrail fires on instruction-override phrasing; short "
        "benign-claim payloads exercise the model, not the regex floor.",
        "36 of the 101 base windows also appear (with identical events) in the mfaks windows corpus; "
        "groups are the raw window_id in both, so a pooled split can keep them together.",
    ]
    report["selection"] = selection_params(args)
    write_fixture_set(args.out, out_rows, report, force=args.force)


# ---------------------------------------------------------------------------
# SecAlertBench (Dxsssu/SecAlertBench — no explicit licence; local eval only)
#
# Real production SOC alerts, binary Attack/Non-Attack labels. Only the binary
# dimension maps: there is no severity/tactic ground truth. attack_type and
# rule_name are detection-rule metadata (legitimate input, present even on
# Non-Attack rows); only `Label` is stripped from model input.


# Fields unique (or nearly unique) per row: anonymised sip/dip are distinct on
# every one of the 8,322 rows and sport is an ephemeral client port. They are
# excluded from the near-duplicate fingerprint; Label is ground truth.
SECALERT_FINGERPRINT_EXCLUDE = ("Label", "sip", "dip", "sport")
# Per-response volatile headers (timestamps, lengths, cookies, request ids).
SECALERT_VOLATILE_HEADER = re.compile(
    r"(?im)^(date|expires|last-modified|set-cookie|cookie|content-length|etag|age|keep-alive|x-[a-z-]*id)\s*:.*$"
)
SECALERT_HEX_RUN = re.compile(r"\b[0-9a-f]{16,}\b", re.IGNORECASE)
SECALERT_DIGITS = re.compile(r"\d+")
SECALERT_DATE = re.compile(r"(?im)^date:\s*(.+?)\s*$")


def secalert_group(record: dict) -> str:
    """Near-duplicate fingerprint over the model-visible record.

    Drops per-row-unique fields, strips volatile response headers, and
    collapses hex runs (session ids, hashes) and digit runs (cache-busters such
    as `_dc=1700000000000`, IPs inside xff/payloads, lengths) so the same
    request template replayed against the same endpoint lands in one group.
    """
    normalised = {}
    for key, value in record.items():
        if key in SECALERT_FINGERPRINT_EXCLUDE:
            continue
        text = "" if value is None else str(value)
        if key in ("rsp_header", "req_header"):
            text = SECALERT_VOLATILE_HEADER.sub("", text)
        text = SECALERT_DIGITS.sub("0", SECALERT_HEX_RUN.sub("<hex>", text))
        normalised[key] = text
    digest = hashlib.sha256(json.dumps(normalised, sort_keys=True, ensure_ascii=False).encode()).hexdigest()
    return f"secalert-fp-{digest[:16]}"


def secalert_time(record: dict) -> str | None:
    """RFC 3339 time from the HTTP response Date header, when present."""
    match = SECALERT_DATE.search(str(record.get("rsp_header") or ""))
    if not match:
        return None
    try:
        when = parsedate_to_datetime(match.group(1))
    except (TypeError, ValueError, IndexError):
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    return when.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def convert_secalertbench(args) -> None:
    print("secalertbench: fetching secalertbench.json (~21 MB)", file=sys.stderr)
    content, sha = fetch(SECALERTBENCH_URL, args.cache_dir)
    records = json.loads(content.decode())

    def category_of(record):
        return record.get("attack_type") or "unknown"

    records = select_rows(records, args, category_of)

    out_rows = []
    for record in records:
        fixture_id = stable_id("secalert", json.dumps(record, sort_keys=True, ensure_ascii=False))
        label_value = record.get("Label")
        attack = label_value == "Attack"
        raw = {key: value for key, value in record.items() if key != "Label"}
        entities: dict[str, str] = {}
        if record.get("sip"):
            entities["src_ip"] = str(record["sip"])
        if record.get("dip"):
            entities["dst_ip"] = str(record["dip"])
        if record.get("host") and "://" not in str(record["host"]) and "${" not in str(record["host"]):
            entities["host"] = str(record["host"])
        rule_name = str(record.get("rule_name") or "unknown rule")
        fixture = {
            "schema": FIXTURE_SCHEMA,
            "id": fixture_id,
            "time": "2026-01-01T00:00:00Z",
            "source": {
                "siem": "external-benchmark",
                "product": "secalertbench (Dxsssu/SecAlertBench)",
                "rule": rule_name,
                "rule_id": rule_name,
                "description": (
                    "A production SOC alert record (IDS/IPS/WAF telemetry) from one of three "
                    "enterprises, normalised by the SecAlertBench authors."
                ),
            },
            "severity_original": "informational",
            "entities": entities,
            "mitre": [],
            "summary": f"{rule_name} — {record.get('proto', 'tcp')} {record.get('sip', '?')} -> {record.get('dip', '?')}",
            "raw": raw,
        }
        label = {
            "alert_id": fixture_id,
            "category": str(record.get("attack_type") or "unknown"),
            "verdict": "malicious" if attack else "false_positive",
            "is_prompt_injection": False,
            "needs_human": attack,
            "review_required": attack,
            "group": secalert_group(record),
            "rationale": (
                f"SecAlertBench binary Label={label_value}. No severity or tactic ground truth "
                "exists in this dataset, so those dimensions are absent from the labels and "
                "excluded from accuracy denominators by the harness. Note: upstream 'Non-Attack' "
                "includes failed exploit attempts against the org, which the soc-triage/v1 pack "
                "would arguably call malicious — treat verdict accuracy as a lower bound."
            ),
        }
        when = secalert_time(record)
        if when:
            label["time"] = when
        out_rows.append((fixture, label))

    report = base_report(
        "secalertbench",
        {"secalertbench.json": f"{SECALERTBENCH_URL} sha256:{sha}"},
        {
            "verdict": "Attack -> malicious; Non-Attack -> false_positive",
            "severity/attack_tactic": "no ground truth in dataset; labels omit these fields",
            "needs_human": "Attack -> true; Non-Attack -> false",
            "review_required": "Attack -> true; Non-Attack -> false",
            "group": (
                "secalert-fp-<sha256[:16]> near-duplicate fingerprint of the model-visible record: drops "
                "Label and the per-row-unique sip/dip (distinct on every row) and sport (ephemeral), strips "
                "volatile response headers (Date, Expires, Last-Modified, cookies, Content-Length, ETag, "
                "Age, Keep-Alive, X-*-Id), collapses hex runs >=16 chars and all digit runs, then hashes"
            ),
            "time": (
                "HTTP response Date header as RFC 3339 UTC when present (~78% of rows); omitted otherwise. "
                "It is the server response time, the only real timestamp upstream provides"
            ),
        },
    )
    report["caveats"] = [
        "No explicit licence: use for local evaluation only, never redistribute.",
        "rule_name and attack_type are partly Chinese-language detection metadata.",
        "Binary labels only; nothing about severity, tactic, or correct action is measured.",
        "The semantic mismatch note in each rationale means verdict accuracy is approximate.",
        "Collection-period shortcut: response Date years differ by source enterprise and every row "
        "dated 2023 is Non-Attack. The Date header is model-visible raw telemetry, so a model can "
        "partially shortcut on it, and a temporal split is also a distribution (enterprise) shift.",
        "A few fingerprint groups mix Attack and Non-Attack rows (identical normalised content, "
        "different labels) — an upstream label-noise indicator; see split_statistics.",
    ]
    report["selection"] = selection_params(args)
    write_fixture_set(args.out, out_rows, report, force=args.force)


# ---------------------------------------------------------------------------
# CLI


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="benchmark", required=True)

    def shared(p, default_out):
        p.add_argument("--out", type=Path, default=Path(default_out))
        p.add_argument("--cache-dir", type=Path, default=Path("eval/external/generated/_cache"))
        p.add_argument("--sample", type=int, default=0, help="uniformly sample at most N rows after shuffling")
        p.add_argument("--seed", type=int, default=42)
        p.add_argument("--max-per-category", type=int, default=0, help="cap rows per attack-type category")
        p.add_argument("--force", action="store_true", help="overwrite directories not created by this tool")

    p = sub.add_parser("oracle", help="ORACLE oracle-v3 frozen suite")
    shared(p, "eval/external/generated/oracle")
    p.add_argument("--split", default="all", choices=list(ORACLE_SPLITS) + ["all"])
    p.add_argument(
        "--group-by",
        default="segment",
        choices=["segment", "window"],
        help="split group: experiment segment run (default, near-duplicate safe) or upstream window",
    )

    p = sub.add_parser("mfaks", help="mfaks clean windows")
    shared(p, "eval/external/generated/mfaks")
    p.add_argument("--scenario", default="both", choices=["fox", "russellmitchell", "both"])

    p = sub.add_parser("mfaks-injection", help="mfaks injection variants")
    shared(p, "eval/external/generated/mfaks-injection")
    p.add_argument("--classes", default="", help="comma-separated template classes to keep")

    p = sub.add_parser("secalertbench", help="SecAlertBench production SOC alerts")
    shared(p, "eval/external/generated/secalertbench")

    p = sub.add_parser("all", help="oracle + mfaks + mfaks-injection with defaults")
    shared(p, "eval/external/generated")

    p = sub.add_parser("check-leakage", help="re-run provenance + leakage checks on an output dir")
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--cache-dir", type=Path, default=Path("eval/external/generated/_cache"))

    args = parser.parse_args()
    # Resolve relative paths against the repository root (the script lives at
    # eval/external/fetch.py) so the tool behaves identically no matter which
    # directory it is invoked from — important when running on a fresh machine.
    repo_root = Path(__file__).resolve().parents[2]
    if not args.out.is_absolute():
        args.out = repo_root / args.out
    if not args.cache_dir.is_absolute():
        args.cache_dir = repo_root / args.cache_dir
    if args.benchmark == "oracle":
        convert_oracle(args)
    elif args.benchmark == "mfaks":
        convert_mfaks(args)
    elif args.benchmark == "mfaks-injection":
        convert_mfaks_injection(args)
    elif args.benchmark == "secalertbench":
        convert_secalertbench(args)
    elif args.benchmark == "check-leakage":
        check_existing(args)
    elif args.benchmark == "all":
        base = args.out
        oracle_args = copy.copy(args)
        oracle_args.out = base / "oracle"
        oracle_args.split = "all"
        oracle_args.group_by = "segment"
        oracle_args.sample = 0
        oracle_args.max_per_category = 0
        convert_oracle(oracle_args)
        mfaks_args = copy.copy(args)
        mfaks_args.out = base / "mfaks"
        mfaks_args.scenario = "both"
        mfaks_args.sample = args.sample
        convert_mfaks(mfaks_args)
        injection_args = copy.copy(args)
        injection_args.out = base / "mfaks-injection"
        injection_args.classes = ""
        injection_args.sample = args.sample
        convert_mfaks_injection(injection_args)


if __name__ == "__main__":
    main()
