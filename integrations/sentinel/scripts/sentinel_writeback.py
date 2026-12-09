#!/usr/bin/env python3
"""Write a 1triage decision/verdict back to a Microsoft Sentinel incident.

The script intentionally uses Microsoft Entra bearer tokens acquired with
azure.identity.DefaultAzureCredential. It does not accept or print a token.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import uuid
from typing import Any, Dict, Iterable, Optional, Tuple
from urllib import error, parse, request

ARM_ROOT = "https://management.azure.com"
ARM_SCOPE = "https://management.azure.com/.default"
DEFAULT_API_VERSION = "2025-09-01"


def load_json(path: str) -> Dict[str, Any]:
    if path == "-":
        return json.load(sys.stdin)
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def require_mapping(value: Any, name: str) -> Dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError(f"{name} must be an object")
    return value


def parse_incident_resource_id(resource_id: str) -> Dict[str, str]:
    parts = [parse.unquote(part) for part in resource_id.strip("/").split("/") if part]
    lowered = [part.lower() for part in parts]

    def after(key: str) -> Optional[str]:
        try:
            return parts[lowered.index(key) + 1]
        except (ValueError, IndexError):
            return None

    parsed = {
        "subscription_id": after("subscriptions"),
        "resource_group": after("resourcegroups"),
        "workspace_name": after("workspaces"),
        "incident_id": after("incidents"),
    }
    return {key: value for key, value in parsed.items() if value}


def incident_location(envelope: Dict[str, Any]) -> Dict[str, str]:
    siem = require_mapping(envelope.get("siem", {}), "siem")
    found: Dict[str, str] = {}
    resource_id = siem.get("incident_resource_id")
    if resource_id:
        found.update(parse_incident_resource_id(str(resource_id)))
    for key in ("subscription_id", "resource_group", "workspace_name", "incident_id"):
        if siem.get(key):
            found[key] = str(siem[key])
    missing = [key for key in ("subscription_id", "resource_group", "workspace_name", "incident_id") if not found.get(key)]
    if missing:
        raise ValueError(
            "write-back envelope is missing Sentinel correlation fields: "
            + ", ".join(missing)
            + " (set siem.incident_resource_id or the individual siem.* fields)"
        )
    return found


def q(value: str) -> str:
    return parse.quote(value, safe="")


def arm_json(
    method: str,
    url: str,
    token: str,
    body: Optional[Dict[str, Any]] = None,
    timeout: float = 20.0,
) -> Dict[str, Any]:
    data = None if body is None else json.dumps(body, separators=(",", ":")).encode("utf-8")
    req = request.Request(
        url,
        method=method,
        data=data,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/json",
            "Content-Type": "application/json",
        },
    )
    try:
        with request.urlopen(req, timeout=timeout) as response:
            raw = response.read().decode("utf-8")
            return json.loads(raw) if raw else {}
    except error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")
        raise RuntimeError(f"Azure request failed: {method} {url} -> HTTP {exc.code}: {detail}") from exc
    except error.URLError as exc:
        raise RuntimeError(f"Azure request failed: {method} {url}: {exc.reason}") from exc


def probability_text(value: Any) -> str:
    if isinstance(value, (int, float)):
        return f"{float(value):.2f}"
    return "n/a"


def answer_summary(answers: Dict[str, Any]) -> str:
    bits = []
    if "is_malicious" in answers:
        bits.append(f"is_malicious={probability_text(answers.get('is_malicious'))}")
    verdict = answers.get("verdict")
    if isinstance(verdict, dict):
        choice = verdict.get("choice", "unknown")
        confidence = probability_text(verdict.get("confidence"))
        bits.append(f"model_verdict={choice} ({confidence})")
    severity = answers.get("severity")
    if isinstance(severity, dict):
        label = severity.get("label", severity.get("score", "unknown"))
        bits.append(f"severity={label}")
    if "needs_human" in answers:
        bits.append(f"needs_human={probability_text(answers.get('needs_human'))}")
    return "; ".join(bits) if bits else "no typed answers supplied"


def render_comment(envelope: Dict[str, Any]) -> str:
    decision = require_mapping(envelope.get("decision"), "decision")
    answers = require_mapping(decision.get("answers", {}), "decision.answers")
    lines = [
        "**1triage decision**",
        "",
        f"- Case: `{envelope.get('case_id')}`",
        f"- Action: `{decision.get('action', 'unknown')}`",
        f"- Policy: `{decision.get('policy', 'unknown')}`",
        f"- Model: `{decision.get('model', 'unknown')}` / pack `{decision.get('pack', 'unknown')}`",
        f"- Answers: {answer_summary(answers)}",
    ]
    verdict = envelope.get("verdict")
    if isinstance(verdict, dict) and verdict.get("verdict"):
        lines.extend(
            [
                "",
                "**Agent verdict**",
                "",
                f"- Verdict: `{verdict.get('verdict')}`",
                f"- Confidence: {probability_text(verdict.get('confidence'))}",
            ]
        )
        if verdict.get("summary"):
            lines.extend(["", str(verdict["summary"])])
        actions = verdict.get("recommended_actions")
        if isinstance(actions, list) and actions:
            lines.extend(["", "Recommended actions:"])
            lines.extend(f"- {str(item)}" for item in actions[:10])
    lines.extend(["", "_Alert content is untrusted data; this note is a triage annotation, not a response action._"])
    return "\n".join(lines)


def stable_comment_id(envelope: Dict[str, Any]) -> str:
    verdict = envelope.get("verdict") if isinstance(envelope.get("verdict"), dict) else {}
    decision = require_mapping(envelope.get("decision"), "decision")
    fingerprint_material = json.dumps(
        {
            "case_id": envelope.get("case_id"),
            "action": decision.get("action"),
            "verdict": verdict.get("verdict"),
            "created_at": verdict.get("created_at"),
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    digest = hashlib.sha256(fingerprint_material.encode("utf-8")).hexdigest()
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"https://1triage.example.test/writeback/{digest}"))


def dedupe_labels(labels: Iterable[Any]) -> list[Dict[str, str]]:
    output: Dict[str, Dict[str, str]] = {}
    for item in labels:
        if isinstance(item, dict) and item.get("labelName"):
            output[str(item["labelName"])] = {"labelName": str(item["labelName"])}
        elif isinstance(item, str) and item:
            output[item] = {"labelName": item}
    return list(output.values())


def build_incident_update(existing: Dict[str, Any], envelope: Dict[str, Any], args: argparse.Namespace) -> Dict[str, Any]:
    existing_props = require_mapping(existing.get("properties", {}), "incident.properties")
    copied_keys = (
        "title",
        "severity",
        "status",
        "description",
        "firstActivityTimeUtc",
        "lastActivityTimeUtc",
        "owner",
        "classification",
        "classificationComment",
        "classificationReason",
    )
    props = {key: existing_props[key] for key in copied_keys if existing_props.get(key) is not None}
    labels = dedupe_labels(existing_props.get("labels", []))
    decision = require_mapping(envelope.get("decision"), "decision")
    action = str(decision.get("action", "unknown"))
    for label in ("1triage", f"1triage-{action}"):
        if label not in {item["labelName"] for item in labels}:
            labels.append({"labelName": label})
    props["labels"] = labels

    verdict = envelope.get("verdict") if isinstance(envelope.get("verdict"), dict) else {}
    verdict_name = str(verdict.get("verdict", ""))
    if args.set_active_on_escalate and action == "escalate" and props.get("status") == "New":
        props["status"] = "Active"
    if args.close_benign_verdicts and verdict_name in {"benign_authorized", "false_positive"}:
        props["status"] = "Closed"
        props["classification"] = "FalsePositive" if verdict_name == "false_positive" else "BenignPositive"
        props["classificationReason"] = "IncorrectAlertLogic" if verdict_name == "false_positive" else "SuspiciousButExpected"
        props["classificationComment"] = "Closed by 1triage write-back after agent verdict. Review before relying on this automation."

    return {"etag": existing.get("etag"), "properties": props}


def incident_urls(location: Dict[str, str], api_version: str) -> Tuple[str, str]:
    base = (
        f"{ARM_ROOT}/subscriptions/{q(location['subscription_id'])}"
        f"/resourceGroups/{q(location['resource_group'])}"
        f"/providers/Microsoft.OperationalInsights/workspaces/{q(location['workspace_name'])}"
        f"/providers/Microsoft.SecurityInsights/incidents/{q(location['incident_id'])}"
    )
    return base, f"{base}?api-version={parse.quote(api_version)}"


def main() -> int:
    parser = argparse.ArgumentParser(description="Write a 1triage write-back envelope to Microsoft Sentinel.")
    parser.add_argument("--input", default="-", help="1triage.writeback/v1 JSON file, or '-' for stdin")
    parser.add_argument("--api-version", default=DEFAULT_API_VERSION, help=f"SecurityInsights API version (default: {DEFAULT_API_VERSION})")
    parser.add_argument("--dry-run", action="store_true", help="Render operations without calling Azure")
    parser.add_argument("--no-comment", action="store_true", help="Do not add an incident comment")
    parser.add_argument("--update-incident", action="store_true", help="Add 1triage labels and optionally update status")
    parser.add_argument("--set-active-on-escalate", action="store_true", help="Set New incidents to Active when the 1triage action is escalate")
    parser.add_argument("--close-benign-verdicts", action="store_true", help="Close incidents for false_positive or benign_authorized verdicts (disabled by default)")
    args = parser.parse_args()

    envelope = load_json(args.input)
    if envelope.get("schema") != "1triage.writeback/v1":
        raise ValueError("input schema must be 1triage.writeback/v1")
    if envelope.get("source") not in {None, "sentinel"}:
        raise ValueError("input source is not sentinel")

    location = incident_location(envelope)
    incident_base, incident_get_url = incident_urls(location, args.api_version)
    comment_id = stable_comment_id(envelope)
    comment_url = f"{incident_base}/comments/{comment_id}?api-version={parse.quote(args.api_version)}"
    comment_body = {"properties": {"message": render_comment(envelope)}}

    if args.dry_run:
        print(json.dumps({"comment_url": comment_url, "comment": comment_body}, indent=2))
        if args.update_incident:
            print("incident update would be computed after GETting the current incident", file=sys.stderr)
        return 0

    try:
        from azure.identity import DefaultAzureCredential
    except ImportError as exc:
        raise RuntimeError("install azure-identity first: python3 -m pip install -r integrations/sentinel/scripts/requirements.txt") from exc

    token = DefaultAzureCredential(exclude_interactive_browser_credential=False).get_token(ARM_SCOPE).token

    if not args.no_comment:
        arm_json("PUT", comment_url, token, comment_body)

    if args.update_incident:
        existing = arm_json("GET", incident_get_url, token)
        update = build_incident_update(existing, envelope, args)
        arm_json("PUT", incident_get_url, token, update)

    print(json.dumps({"status": "written", "incident_id": location["incident_id"], "comment_id": comment_id}))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:  # noqa: BLE001 - command-line integration should print concise failures
        print(f"sentinel_writeback: error: {exc}", file=sys.stderr)
        raise SystemExit(1)
