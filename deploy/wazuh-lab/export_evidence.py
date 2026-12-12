#!/usr/bin/env python3
"""Export evidence from a 1triage Wazuh lab run (integration testing only).

Inputs (copied out of the lab by run_lab.sh export):
  --alerts      alerts.json bytes appended by the manager during the run
  --events      generator runtime manifest (exact synthetic lines + ground truth)
  --ossec-log   ossec.log bytes appended during the run (integratord debug)
  --database    the lab 1triage SQLite store (read-only)
  --triage-url  running lab 1triage, queried through GET /v1/cases[/{id}]

Outputs (in --out):
  alerts.jsonl          Wazuh alert JSON lines exactly as written to alerts.json,
                        restricted to alerts raised from the lab log files
  dispositions.jsonl    1triage.disposition/v1, one line per alert, ground truth
                        joined from the generator manifest via alert.full_log
  events.jsonl          generator runtime manifest (all scripted lines, incl.
                        the ones Wazuh did not alert on)
  integration-log.txt   integratord lines for custom-1triage (tokens redacted)
  cases.jsonl           per-case summary read back through the 1triage API
  summary.json          counts used by RUN.md

Ground truth is known by construction (scripted synthetic events). Nothing
exported here is operational evidence about real traffic.
"""

import argparse
import collections
import json
import os
import re
import sqlite3
import sys
import urllib.request
from datetime import datetime, timezone

LAB_LOCATIONS = ("/var/log/1triage-lab/auth.log", "/var/log/1triage-lab/access.log")
TOKEN_RE = re.compile(r"itg_[0-9a-f]{16,}")


def read_lines(path):
    with open(path, "r", encoding="utf-8", newline="") as handle:
        for raw in handle:
            line = raw.rstrip("\r\n")
            if line.strip():
                yield line


def wazuh_ts_to_rfc3339(value):
    """2026-12-12T22:35:55.551+0000 -> 2026-12-12T22:35:55.551Z (UTC)."""
    parsed = datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%f%z").astimezone(timezone.utc)
    return parsed.strftime("%Y-%m-%dT%H:%M:%S.") + "%03dZ" % (parsed.microsecond // 1000)


def api_get(base, token, path):
    request = urllib.request.Request(
        base.rstrip("/") + path,
        headers={"Authorization": "Bearer " + token, "Accept": "application/json"},
    )
    with urllib.request.urlopen(request, timeout=10) as response:
        return json.loads(response.read().decode("utf-8"))


def redact(text, secrets):
    for secret in secrets:
        if secret:
            text = text.replace(secret, "REDACTED")
    return TOKEN_RE.sub("itg_REDACTED", text)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--alerts", required=True)
    parser.add_argument("--events", required=True)
    parser.add_argument("--ossec-log", required=True)
    parser.add_argument("--database", required=True)
    parser.add_argument("--triage-url", required=True)
    parser.add_argument("--admin-token-file", required=True)
    parser.add_argument("--ingest-token-file")
    parser.add_argument("--out", required=True)
    args = parser.parse_args(argv)

    admin_token = open(args.admin_token_file, encoding="utf-8").read().strip()
    secrets = [admin_token]
    if args.ingest_token_file:
        secrets.append(open(args.ingest_token_file, encoding="utf-8").read().strip())
    os.makedirs(args.out, exist_ok=True)

    # ---- generator manifest --------------------------------------------------
    events = [json.loads(line) for line in read_lines(args.events)]
    by_line = collections.defaultdict(list)
    for event in events:
        by_line[event["line"]].append(event)

    # ---- Wazuh alerts from the run --------------------------------------------
    lab_alert_lines = []
    other_alerts = collections.Counter()
    unmatched = []
    dispositions = []
    per_alert = []
    for line in read_lines(args.alerts):
        alert = json.loads(line)
        if alert.get("location") not in LAB_LOCATIONS:
            other_alerts[alert.get("location") or "<none>"] += 1
            continue
        matches = by_line.get(alert.get("full_log", ""))
        if not matches:
            unmatched.append(alert.get("id"))
            continue
        truths = {(m["disposition"], m["review_required"], m["category"]) for m in matches}
        if len(truths) != 1:
            raise SystemExit("ambiguous ground truth for alert %s" % alert.get("id"))
        disposition, review_required, category = truths.pop()
        lab_alert_lines.append(line)
        dispositions.append({
            "schema": "1triage.disposition/v1",
            "alert_id": alert["id"],
            "disposition": disposition,
            "review_required": review_required,
            "category": category,
            "closed_at": wazuh_ts_to_rfc3339(alert["timestamp"]),
        })
        per_alert.append({
            "alert_id": alert["id"],
            "rule_id": alert["rule"]["id"],
            "rule_level": alert["rule"]["level"],
            "rule_description": alert["rule"]["description"],
            "scenario": matches[0]["scenario"],
            "event_ids": sorted({m["event_id"] for m in matches}),
            "disposition": disposition,
        })
    if unmatched:
        raise SystemExit("lab alerts without a manifest match: %s" % unmatched[:10])

    for name, rows in (("alerts.jsonl", lab_alert_lines),):
        with open(os.path.join(args.out, name), "w", encoding="utf-8", newline="\n") as handle:
            for row in rows:
                handle.write(row + "\n")
    with open(os.path.join(args.out, "dispositions.jsonl"), "w", encoding="utf-8", newline="\n") as handle:
        for row in dispositions:
            handle.write(json.dumps(row, sort_keys=True) + "\n")
    with open(os.path.join(args.out, "events.jsonl"), "w", encoding="utf-8", newline="\n") as handle:
        for event in events:
            handle.write(json.dumps(event, sort_keys=True) + "\n")

    # ---- integratord log --------------------------------------------------------
    integration_lines = []
    invocation = collections.Counter()
    delivered_statuses = collections.Counter()
    for line in read_lines(args.ossec_log):
        if "wazuh-integratord" not in line or "jqueue_next" in line:
            continue
        integration_lines.append(redact(line, secrets))
        if "Sending new alert" in line:
            invocation["sending_new_alert"] += 1
        if "custom-1triage" in line and ".alert was written" in line:
            invocation["alert_file_written"] += 1
        if "Command ran successfully" in line:
            invocation["command_ran_successfully"] += 1
        if "Unable to run integration" in line or "Couldn't execute" in line or "exited abnormally" in line:
            invocation["integration_errors"] += 1
        match = re.search(r"custom-1triage: delivered alert (\S+ )?envelope .* with HTTP (\d+)", line)
        if match:
            delivered_statuses[match.group(2)] += 1
    with open(os.path.join(args.out, "integration-log.txt"), "w", encoding="utf-8", newline="\n") as handle:
        handle.write(
            "# wazuh-integratord lines from /var/ossec/logs/ossec.log during the lab run\n"
            "# (integrator.debug=2; periodic 'jqueue_next()' poll lines omitted; tokens redacted)\n"
        )
        for line in integration_lines:
            handle.write(line + "\n")

    # ---- 1triage store + API ----------------------------------------------------
    alert_ids = [row["alert_id"] for row in per_alert]
    db = sqlite3.connect("file:%s?mode=ro" % os.path.abspath(args.database).replace("\\", "/"), uri=True)
    stored = {
        row[0]: {"fingerprint": row[1], "status": row[2], "source": row[3]}
        for row in db.execute("SELECT id, fingerprint, status, source FROM alerts")
    }
    case_of = collections.defaultdict(list)
    for case_id, alert_id in db.execute("SELECT case_id, alert_id FROM case_alerts"):
        case_of[alert_id].append(case_id)
    outbox_rows = db.execute("SELECT COUNT(*) FROM outbox").fetchone()[0]
    delivery_rows = db.execute("SELECT COUNT(*) FROM deliveries").fetchone()[0]
    db.close()

    missing_in_store = [a for a in alert_ids if a not in stored]
    case_ids = sorted({c for a in alert_ids for c in case_of.get(a, [])})
    listed = api_get(args.triage_url, admin_token, "/v1/cases?limit=500")["cases"]
    listed_ids = {case["id"] for case in listed}

    truth_by_alert = {row["alert_id"]: row for row in per_alert}
    case_rows = []
    actions = collections.Counter()
    requested = collections.Counter()
    policies = collections.Counter()
    shadowed = collections.Counter()
    by_disposition_requested = collections.defaultdict(collections.Counter)
    for case_id in case_ids:
        case = api_get(args.triage_url, admin_token, "/v1/cases/" + case_id)
        decision = case.get("decision") or {}
        answers = decision.get("answers") or {}
        members = sorted(a for a in alert_ids if case_id in case_of.get(a, []))
        member_truth = collections.Counter(truth_by_alert[a]["disposition"] for a in members)
        row = {
            "case_id": case_id,
            "status": case.get("status"),
            "listed_by_get_v1_cases": case_id in listed_ids,
            "alert_ids": members,
            "rule_ids": sorted({truth_by_alert[a]["rule_id"] for a in members}),
            "scenarios": sorted({truth_by_alert[a]["scenario"] for a in members}),
            "ground_truth": dict(sorted(member_truth.items())),
            "action": decision.get("action"),
            "requested_action": decision.get("requested_action"),
            "shadowed": decision.get("shadowed"),
            "policy": decision.get("policy"),
            "model": (decision.get("model") or {}).get("model"),
            "verdict": (answers.get("verdict") or {}).get("choice"),
            "is_malicious": (answers.get("is_malicious") or {}).get("probability"),
            "severity": (answers.get("severity") or {}).get("label"),
        }
        case_rows.append(row)
        actions[row["action"]] += 1
        requested[row["requested_action"]] += 1
        policies[row["policy"]] += 1
        shadowed[str(row["shadowed"])] += 1
        for disposition in member_truth:
            by_disposition_requested[disposition][row["requested_action"]] += 1
    with open(os.path.join(args.out, "cases.jsonl"), "w", encoding="utf-8", newline="\n") as handle:
        for row in case_rows:
            handle.write(json.dumps(row, sort_keys=True) + "\n")

    alerts_per_case = collections.Counter(len(r["alert_ids"]) for r in case_rows)
    summary = {
        "evidence_kind": "integration_test_synthetic_events",
        "scripted_events": len(events),
        "scripted_events_by_scenario": dict(sorted(collections.Counter(e["scenario"] for e in events).items())),
        "wazuh_alerts_from_lab_logs": len(lab_alert_lines),
        "wazuh_alerts_other_locations": dict(other_alerts),
        "alerts_by_rule": dict(sorted(collections.Counter(
            "%s (level %s) %s" % (r["rule_id"], r["rule_level"], r["rule_description"]) for r in per_alert
        ).items())),
        "alerts_by_scenario": dict(sorted(collections.Counter(r["scenario"] for r in per_alert).items())),
        "scripted_events_without_alert": sum(
            1 for e in events
            if not any(e["event_id"] in r["event_ids"] for r in per_alert)
        ),
        "dispositions": dict(sorted(collections.Counter(d["disposition"] for d in dispositions).items())),
        "review_required": sum(1 for d in dispositions if d["review_required"]),
        "integratord": dict(invocation),
        "custom_1triage_http_statuses": dict(delivered_statuses),
        "triage_alerts_stored": len(alert_ids) - len(missing_in_store),
        "triage_alerts_missing": missing_in_store,
        "triage_cases": len(case_rows),
        "triage_cases_listed_by_api": sum(1 for r in case_rows if r["listed_by_get_v1_cases"]),
        "alerts_per_case_histogram": {str(k): v for k, v in sorted(alerts_per_case.items())},
        "case_actions": dict(actions),
        "case_requested_actions": dict(requested),
        "case_policies": dict(policies),
        "case_shadowed": dict(shadowed),
        "requested_action_by_ground_truth": {
            k: dict(v) for k, v in sorted(by_disposition_requested.items())
        },
        "outbox_rows": outbox_rows,
        "delivery_rows": delivery_rows,
    }
    with open(os.path.join(args.out, "summary.json"), "w", encoding="utf-8", newline="\n") as handle:
        json.dump(summary, handle, indent=2, sort_keys=True)
        handle.write("\n")
    json.dump(summary, sys.stdout, indent=2, sort_keys=True)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
