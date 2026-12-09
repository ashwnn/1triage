#!/usr/bin/env python3
"""Splunk modular alert action that posts alert results to 1triage.

The script implements the custom alert action protocol: it reads one JSON
payload from stdin, extracts result rows, and posts each row as a
1triage.ingest/v1 envelope to /v1/ingest/splunk.
"""

from __future__ import annotations

import csv
import gzip
import hashlib
import json
import os
import ssl
import sys
import time
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional
from urllib import error, request

INTEGRATION_VERSION = "0.1.0"
USER_AGENT = f"TA-1triage/{INTEGRATION_VERSION}"
csv.field_size_limit(min(sys.maxsize, 1024 * 1024 * 64))


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def parse_time(value: Any) -> str:
    if value in (None, ""):
        return utc_now()
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(float(value), timezone.utc).isoformat().replace("+00:00", "Z")
    text = str(value).strip()
    try:
        return datetime.fromtimestamp(float(text), timezone.utc).isoformat().replace("+00:00", "Z")
    except ValueError:
        pass
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    except ValueError:
        return utc_now()


def endpoint(base_or_endpoint: str) -> str:
    base = (base_or_endpoint or "").strip().rstrip("/")
    if not base:
        raise ValueError("triage_base_url is required")
    if base.endswith("/v1/ingest/splunk"):
        return base
    if base.endswith("/v1/ingest"):
        return base + "/splunk"
    if "/v1/ingest/" in base:
        return base
    return base + "/v1/ingest/splunk"


def compact_strings(values: Iterable[Any], limit: int = 64) -> List[str]:
    output: List[str] = []
    seen = set()
    for value in values:
        if value is None:
            continue
        if isinstance(value, (list, tuple)):
            candidates = value
        else:
            candidates = [value]
        for candidate in candidates:
            for piece in split_mv(candidate):
                if piece and piece not in seen and len(piece) <= 512:
                    seen.add(piece)
                    output.append(piece)
                    if len(output) >= limit:
                        return output
    return output


def split_mv(value: Any) -> List[str]:
    if value is None:
        return []
    text = str(value).strip()
    if not text:
        return []
    if "\n" in text:
        pieces = text.splitlines()
    elif "|" in text:
        pieces = text.split("|")
    else:
        pieces = [text]
    return [piece.strip() for piece in pieces if piece.strip()]


def first(row: Dict[str, Any], *names: str) -> Optional[str]:
    for name in names:
        value = row.get(name)
        if value not in (None, ""):
            return str(value)
    return None


def severity(row: Dict[str, Any]) -> str:
    text = (first(row, "severity", "urgency", "priority", "risk_severity") or "unknown").strip().lower()
    mapping = {
        "informational": "informational",
        "info": "informational",
        "low": "low",
        "medium": "medium",
        "moderate": "medium",
        "high": "high",
        "critical": "critical",
        "fatal": "critical",
    }
    if text in mapping:
        return mapping[text]
    try:
        numeric = float(text)
    except ValueError:
        return "unknown"
    if numeric >= 90:
        return "critical"
    if numeric >= 70:
        return "high"
    if numeric >= 50:
        return "medium"
    if numeric >= 30:
        return "low"
    return "informational"


def entity_values(row: Dict[str, Any], names: Iterable[str]) -> List[Any]:
    output: List[Any] = []
    for name in names:
        output.extend(split_mv(row.get(name)))
    return output


def entities(row: Dict[str, Any]) -> Dict[str, List[str]]:
    result = {
        "hosts": compact_strings(entity_values(row, ("host", "hostname", "dest", "destination", "dvc", "computer", "Computer"))),
        "users": compact_strings(entity_values(row, ("user", "username", "user_name", "src_user", "account", "Account_Name"))),
        "ips": compact_strings(entity_values(row, ("src", "src_ip", "source", "dest_ip", "destination_ip", "ip", "clientip"))),
        "domains": compact_strings(entity_values(row, ("domain", "dns", "query", "url_domain"))),
        "urls": compact_strings(entity_values(row, ("url", "uri", "web_url"))),
        "hashes": compact_strings(entity_values(row, ("hash", "md5", "sha1", "sha256", "file_hash"))),
        "processes": compact_strings(entity_values(row, ("process", "process_name", "image", "parent_process"))),
        "files": compact_strings(entity_values(row, ("file", "file_name", "file_path", "target_filename"))),
    }
    return {key: value for key, value in result.items() if value}


def row_external_id(payload: Dict[str, Any], row: Dict[str, Any], index: int) -> str:
    explicit = first(row, "event_id", "notable_event_id", "notable_id", "alert_id", "incident_id", "_cd")
    if explicit:
        return explicit
    material = json.dumps(
        {"sid": payload.get("sid"), "search_name": payload.get("search_name"), "index": index, "row": row},
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    return "splunk-" + hashlib.sha256(material.encode("utf-8")).hexdigest()[:24]


def normalize_row(payload: Dict[str, Any], row: Dict[str, Any], index: int) -> Dict[str, Any]:
    search_name = str(payload.get("search_name") or payload.get("search") or "Splunk alert")
    title = first(row, "rule_name", "rule_title", "signature", "notable", "alert_name") or search_name
    rule_id = first(row, "rule_id", "signature_id", "savedsearch_name", "search_name") or search_name
    row_tags = compact_strings(entity_values(row, ("tag", "tags", "mitre_tactic", "mitre_technique")))
    return {
        "schema": "1triage.ingest/v1",
        "source": "splunk",
        "external_id": row_external_id(payload, row, index),
        "occurred_at": parse_time(row.get("_time") or row.get("time") or row.get("timestamp")),
        "title": title,
        "severity": severity(row),
        "status": first(row, "status", "workflow_status") or "firing",
        "url": str(payload.get("results_link") or ""),
        "rule": {
            "id": rule_id,
            "name": title,
            "description": first(row, "rule_description", "description") or search_name,
            "tags": row_tags,
        },
        "entities": entities(row),
        "tags": ["splunk", "1triage"],
        "raw": {
            "row": row,
            "splunk": {
                "sid": payload.get("sid"),
                "search_name": payload.get("search_name"),
                "app": payload.get("app"),
                "owner": payload.get("owner"),
                "results_link": payload.get("results_link"),
            },
        },
        "metadata": {
            "integration": "TA-1triage-alert-action",
            "integration_version": INTEGRATION_VERSION,
            "splunk_app": payload.get("app"),
            "splunk_owner": payload.get("owner"),
        },
    }


def read_results_file(path: str) -> List[Dict[str, Any]]:
    with open(path, "rb") as handle:
        raw = handle.read()
    if raw.startswith(b"\x1f\x8b"):
        raw = gzip.decompress(raw)
    text = raw.decode("utf-8-sig", "replace")
    return [dict(row) for row in csv.DictReader(text.splitlines())]


def result_rows(payload: Dict[str, Any]) -> List[Dict[str, Any]]:
    path = payload.get("results_file")
    if path and os.path.exists(str(path)):
        rows = read_results_file(str(path))
        if rows:
            return rows
    result = payload.get("result")
    if isinstance(result, dict):
        return [result]
    results = payload.get("results")
    if isinstance(results, list):
        return [item for item in results if isinstance(item, dict)]
    return []


def default_token_file() -> str:
    splunk_home = os.environ.get("SPLUNK_HOME", "/opt/splunk")
    return os.path.join(splunk_home, "etc", "apps", "TA-1triage", "local", "1triage_token")


def strip_bearer_prefix(token: str) -> str:
    return token[7:].strip() if token.lower().startswith("bearer ") else token.strip()


def load_token(configuration: Dict[str, Any]) -> str:
    direct = str(configuration.get("bearer_token") or "").strip()
    if direct:
        return strip_bearer_prefix(direct)
    env_token = os.environ.get("TRIAGE_INGEST_TOKEN", "").strip()
    if env_token:
        return strip_bearer_prefix(env_token)
    token_file = str(configuration.get("bearer_token_file") or default_token_file())
    token_file = os.path.expandvars(os.path.expanduser(token_file))
    try:
        with open(token_file, "r", encoding="utf-8") as handle:
            token = handle.read().strip()
        if token:
            return strip_bearer_prefix(token)
    except OSError:
        pass
    raise ValueError(
        "no bearer token available; set TRIAGE_INGEST_TOKEN, bearer_token_file, "
        "or create " + default_token_file()
    )


def tls_context(configuration: Dict[str, Any]) -> ssl.SSLContext:
    verify = str(configuration.get("verify_tls") or os.environ.get("TRIAGE_VERIFY_TLS", "true")).lower()
    cafile = str(configuration.get("ca_bundle") or os.environ.get("TRIAGE_CA_BUNDLE") or "") or None
    if verify in {"0", "false", "no", "off"}:
        return ssl._create_unverified_context()  # noqa: SLF001 - explicit lab escape hatch
    return ssl.create_default_context(cafile=cafile)


def post_json(url: str, token: str, payload: Dict[str, Any], timeout: float, retries: int, context: ssl.SSLContext) -> None:
    body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    retryable = {429, 500, 502, 503, 504}
    last_error: Optional[BaseException] = None
    for attempt in range(retries + 1):
        req = request.Request(
            url,
            method="POST",
            data=body,
            headers={
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json",
                "Accept": "application/json",
                "User-Agent": USER_AGENT,
            },
        )
        try:
            with request.urlopen(req, timeout=timeout, context=context) as response:
                if 200 <= response.status < 300:
                    return
                raise RuntimeError(f"1triage returned HTTP {response.status}")
        except error.HTTPError as exc:
            last_error = exc
            if exc.code not in retryable or attempt >= retries:
                detail = exc.read().decode("utf-8", "replace")[:512]
                raise RuntimeError(f"POST {url} failed with HTTP {exc.code}: {detail}") from exc
        except (error.URLError, TimeoutError, RuntimeError) as exc:
            last_error = exc
            if attempt >= retries:
                raise RuntimeError(f"POST {url} failed: {exc}") from exc
        time.sleep(min(2.0, 0.25 * (2**attempt)))
    raise RuntimeError(f"POST {url} failed: {last_error}")


def as_int(value: Any, default: int) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def as_float(value: Any, default: float) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def main() -> int:
    try:
        payload = json.loads(sys.stdin.read())
        if not isinstance(payload, dict):
            raise ValueError("Splunk alert payload root is not an object")
        configuration = payload.get("configuration") if isinstance(payload.get("configuration"), dict) else {}
        rows = result_rows(payload)
        max_events = max(1, as_int(configuration.get("max_events"), 25))
        if not rows:
            print("TA-1triage: no result rows; nothing sent", file=sys.stderr)
            return 0
        token = load_token(configuration)
        url = endpoint(str(configuration.get("triage_base_url") or configuration.get("url") or ""))
        timeout = as_float(configuration.get("timeout_seconds"), 8.0)
        retries = as_int(configuration.get("retries"), 2)
        context = tls_context(configuration)
        failures = []
        sent = 0
        for index, row in enumerate(rows[:max_events]):
            try:
                post_json(url, token, normalize_row(payload, row, index), timeout, retries, context)
                sent += 1
            except Exception as exc:  # noqa: BLE001 - report all row failures and exit nonzero below
                failures.append(f"row {index}: {exc}")
        if len(rows) > max_events:
            print(f"TA-1triage: capped delivery at {max_events} of {len(rows)} rows", file=sys.stderr)
        if failures:
            print("TA-1triage: delivery failures: " + "; ".join(failures), file=sys.stderr)
            return 1
        print(f"TA-1triage: sent {sent} event(s) to 1triage")
        return 0
    except Exception as exc:  # noqa: BLE001 - Splunk surfaces stderr in the action log
        print(f"TA-1triage: error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
