#!/usr/bin/env python3
"""Write a 1triage write-back envelope to Splunk through HEC.

Splunk HEC has a product-native authorization scheme (`Authorization: Splunk
<token>`). That scheme is required by Splunk and is intentionally isolated to
this SIEM-facing helper; all 1triage-facing examples use bearer auth.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import ssl
import sys
import time
from datetime import datetime, timezone
from typing import Any, Dict, Optional
from urllib import error, request

USER_AGENT = "TA-1triage-hec-writeback/0.1.0"


def load_json(path: str) -> Dict[str, Any]:
    if path == "-":
        return json.load(sys.stdin)
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def utc_epoch() -> float:
    return datetime.now(timezone.utc).timestamp()


def parse_time(value: Any) -> float:
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str) and value:
        try:
            return float(value)
        except ValueError:
            pass
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            return parsed.timestamp()
        except ValueError:
            pass
    return utc_epoch()


def hec_url(value: str) -> str:
    base = (value or "").rstrip("/")
    if not base:
        raise ValueError("set --hec-url or SPLUNK_HEC_URL")
    if base.endswith("/services/collector/event"):
        return base
    if base.endswith("/services/collector"):
        return base + "/event"
    return base + "/services/collector/event"


def tls_context() -> ssl.SSLContext:
    verify = os.environ.get("SPLUNK_HEC_VERIFY_TLS", "true").lower()
    cafile = os.environ.get("SPLUNK_HEC_CA_BUNDLE") or None
    if verify in {"0", "false", "no", "off"}:
        return ssl._create_unverified_context()  # noqa: SLF001 - explicit lab escape hatch
    return ssl.create_default_context(cafile=cafile)


def stable_writeback_id(envelope: Dict[str, Any]) -> str:
    verdict = envelope.get("verdict") if isinstance(envelope.get("verdict"), dict) else {}
    material = json.dumps(
        {
            "case_id": envelope.get("case_id"),
            "external_id": envelope.get("external_id"),
            "verdict": verdict.get("verdict"),
            "created_at": verdict.get("created_at"),
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()[:24]


def require_envelope(envelope: Dict[str, Any]) -> None:
    if envelope.get("schema") != "1triage.writeback/v1":
        raise ValueError("input schema must be 1triage.writeback/v1")
    if envelope.get("source") not in {None, "splunk"}:
        raise ValueError("input source is not splunk")
    for key in ("case_id", "external_id", "decision"):
        if not envelope.get(key):
            raise ValueError(f"input is missing {key}")


def post_hec(url: str, token: str, event: Dict[str, Any], timeout: float, retries: int) -> Dict[str, Any]:
    body = json.dumps(event, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    retryable = {429, 500, 502, 503, 504}
    last_error: Optional[BaseException] = None
    for attempt in range(retries + 1):
        req = request.Request(
            url,
            method="POST",
            data=body,
            headers={
                "Authorization": f"Splunk {token}",
                "Content-Type": "application/json",
                "User-Agent": USER_AGENT,
            },
        )
        try:
            with request.urlopen(req, timeout=timeout, context=tls_context()) as response:
                raw = response.read().decode("utf-8")
                return json.loads(raw) if raw else {}
        except error.HTTPError as exc:
            last_error = exc
            if exc.code not in retryable or attempt >= retries:
                detail = exc.read().decode("utf-8", "replace")[:512]
                raise RuntimeError(f"HEC POST failed with HTTP {exc.code}: {detail}") from exc
        except (error.URLError, TimeoutError) as exc:
            last_error = exc
            if attempt >= retries:
                raise RuntimeError(f"HEC POST failed: {exc}") from exc
        time.sleep(min(2.0, 0.25 * (2**attempt)))
    raise RuntimeError(f"HEC POST failed: {last_error}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Write 1triage output to Splunk HEC.")
    parser.add_argument("--input", default="-", help="1triage.writeback/v1 JSON file, or '-' for stdin")
    parser.add_argument("--hec-url", default=os.environ.get("SPLUNK_HEC_URL", ""), help="HEC base URL or full /services/collector/event URL")
    parser.add_argument("--index", default=os.environ.get("SPLUNK_HEC_INDEX", ""), help="Optional Splunk index for write-back events")
    parser.add_argument("--host", default=os.environ.get("SPLUNK_HEC_HOST", "1triage"))
    parser.add_argument("--source", default=os.environ.get("SPLUNK_HEC_SOURCE", "1triage-writeback"))
    parser.add_argument("--sourcetype", default=os.environ.get("SPLUNK_HEC_SOURCETYPE", "1triage:writeback"))
    parser.add_argument("--timeout", type=float, default=float(os.environ.get("SPLUNK_HEC_TIMEOUT_SECONDS", "8")))
    parser.add_argument("--retries", type=int, default=int(os.environ.get("SPLUNK_HEC_RETRIES", "2")))
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    envelope = load_json(args.input)
    require_envelope(envelope)
    writeback_id = stable_writeback_id(envelope)
    verdict = envelope.get("verdict") if isinstance(envelope.get("verdict"), dict) else {}
    event_time = parse_time(verdict.get("created_at") or envelope.get("occurred_at"))
    event_body = dict(envelope)
    event_body["writeback_id"] = writeback_id
    event: Dict[str, Any] = {
        "time": event_time,
        "host": args.host,
        "source": args.source,
        "sourcetype": args.sourcetype,
        "event": event_body,
    }
    if args.index:
        event["index"] = args.index
    url = hec_url(args.hec_url)

    if args.dry_run:
        print(json.dumps({"url": url, "event": event}, indent=2))
        return 0

    token = os.environ.get("SPLUNK_HEC_TOKEN", "").strip()
    if token.lower().startswith("splunk "):
        token = token[7:].strip()
    if not token:
        raise ValueError("set SPLUNK_HEC_TOKEN")
    response = post_hec(url, token, event, timeout=args.timeout, retries=args.retries)
    print(json.dumps({"status": "written", "writeback_id": writeback_id, "response": response}))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:  # noqa: BLE001 - concise command-line failure
        print(f"ta_1triage_writeback_hec: error: {exc}", file=sys.stderr)
        raise SystemExit(1)
