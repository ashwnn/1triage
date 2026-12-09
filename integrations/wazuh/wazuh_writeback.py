#!/usr/bin/env python3
"""Write 1triage results back to the Wazuh indexer.

Two write-back styles are supported:

* annotation: create an idempotent document in a dedicated annotation index
* update: add a `triage` object to an existing Wazuh alert document when the
  exact index and document ID are known

The default authentication example is a bearer token, suitable for OpenSearch
installations with JWT/proxy bearer authentication enabled. See README.md for
version-specific validation notes.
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
from urllib import error, parse, request

DEFAULT_INDEX = "wazuh-1triage-annotations"
USER_AGENT = "1triage-wazuh-writeback/0.1.0"


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def load_json(path: str) -> Dict[str, Any]:
    if path == "-":
        return json.load(sys.stdin)
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def quote(value: str) -> str:
    return parse.quote(value, safe="")


def tls_context() -> ssl.SSLContext:
    verify = os.environ.get("WAZUH_INDEXER_VERIFY_TLS", "true").lower()
    cafile = os.environ.get("WAZUH_INDEXER_CA_BUNDLE") or None
    if verify in {"0", "false", "no", "off"}:
        return ssl._create_unverified_context()  # noqa: SLF001 - explicit lab escape hatch
    return ssl.create_default_context(cafile=cafile)


def http_json(
    method: str,
    url: str,
    token: str,
    body: Optional[Dict[str, Any]] = None,
    timeout: float = 10.0,
    retries: int = 2,
) -> Dict[str, Any]:
    payload = None if body is None else json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    retryable = {429, 500, 502, 503, 504}
    last_error: Optional[BaseException] = None
    for attempt in range(retries + 1):
        req = request.Request(
            url,
            method=method,
            data=payload,
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": "application/json",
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
                raise RuntimeError(f"{method} {url} -> HTTP {exc.code}: {detail}") from exc
        except (error.URLError, TimeoutError) as exc:
            last_error = exc
            if attempt >= retries:
                raise RuntimeError(f"{method} {url} failed: {exc}") from exc
        time.sleep(min(2.0, 0.25 * (2**attempt)))
    raise RuntimeError(f"{method} {url} failed: {last_error}")


def probability(value: Any) -> str:
    return f"{float(value):.2f}" if isinstance(value, (int, float)) else "n/a"


def render_note(envelope: Dict[str, Any]) -> str:
    decision = envelope.get("decision") if isinstance(envelope.get("decision"), dict) else {}
    verdict = envelope.get("verdict") if isinstance(envelope.get("verdict"), dict) else {}
    parts = [
        f"1triage action={decision.get('action', 'unknown')}",
        f"policy={decision.get('policy', 'unknown')}",
        f"case={envelope.get('case_id', 'unknown')}",
    ]
    answers = decision.get("answers") if isinstance(decision.get("answers"), dict) else {}
    if answers:
        parts.append("is_malicious=" + probability(answers.get("is_malicious")))
    if verdict.get("verdict"):
        parts.append(f"agent_verdict={verdict.get('verdict')}")
        parts.append("confidence=" + probability(verdict.get("confidence")))
    if verdict.get("summary"):
        parts.append(str(verdict["summary"]))
    return "; ".join(parts)


def stable_document_id(envelope: Dict[str, Any]) -> str:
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
    return "1triage-" + hashlib.sha256(material.encode("utf-8")).hexdigest()[:32]


def annotation_document(envelope: Dict[str, Any]) -> Dict[str, Any]:
    decision = envelope.get("decision") if isinstance(envelope.get("decision"), dict) else {}
    verdict = envelope.get("verdict") if isinstance(envelope.get("verdict"), dict) else {}
    answers = decision.get("answers") if isinstance(decision.get("answers"), dict) else {}
    timestamp = verdict.get("created_at") or envelope.get("occurred_at") or utc_now()
    return {
        "@timestamp": timestamp,
        "schema": "1triage.writeback/v1",
        "case_id": envelope.get("case_id"),
        "source": envelope.get("source"),
        "alert_external_id": envelope.get("external_id"),
        "title": envelope.get("title"),
        "triage": {
            "action": decision.get("action"),
            "policy": decision.get("policy"),
            "model": decision.get("model"),
            "pack": decision.get("pack"),
            "answers": answers,
            "verdict": verdict,
            "note": render_note(envelope),
        },
    }


def require_envelope(envelope: Dict[str, Any]) -> None:
    if envelope.get("schema") != "1triage.writeback/v1":
        raise ValueError("input schema must be 1triage.writeback/v1")
    if envelope.get("source") not in {None, "wazuh"}:
        raise ValueError("input source is not wazuh")
    for key in ("case_id", "external_id", "decision"):
        if not envelope.get(key):
            raise ValueError(f"input is missing {key}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Write 1triage output back to the Wazuh indexer.")
    parser.add_argument("--input", default="-", help="1triage.writeback/v1 JSON file, or '-' for stdin")
    parser.add_argument("--mode", choices=("annotation", "update", "both"), default="annotation")
    parser.add_argument("--indexer-url", default=os.environ.get("WAZUH_INDEXER_URL", ""), help="Example: https://wazuh-indexer.example.test:9200")
    parser.add_argument("--annotation-index", default=os.environ.get("WAZUH_INDEXER_ANNOTATION_INDEX", DEFAULT_INDEX))
    parser.add_argument("--timeout", type=float, default=float(os.environ.get("WAZUH_INDEXER_TIMEOUT_SECONDS", "10")))
    parser.add_argument("--retries", type=int, default=int(os.environ.get("WAZUH_INDEXER_RETRIES", "2")))
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    envelope = load_json(args.input)
    require_envelope(envelope)
    if not args.indexer_url:
        raise ValueError("set --indexer-url or WAZUH_INDEXER_URL")
    token = os.environ.get("WAZUH_INDEXER_BEARER_TOKEN", "")
    if not token and not args.dry_run:
        raise ValueError("set WAZUH_INDEXER_BEARER_TOKEN")

    base = args.indexer_url.rstrip("/")
    document = annotation_document(envelope)
    document_id = stable_document_id(envelope)
    operations = []

    if args.mode in {"annotation", "both"}:
        annotation_url = f"{base}/{quote(args.annotation_index)}/_doc/{quote(document_id)}"
        operations.append(("PUT", annotation_url, document))

    if args.mode in {"update", "both"}:
        siem = envelope.get("siem") if isinstance(envelope.get("siem"), dict) else {}
        alert_index = siem.get("alert_index")
        alert_id = siem.get("alert_id")
        if not alert_index or not alert_id:
            raise ValueError("update mode requires siem.alert_index and siem.alert_id in the write-back envelope")
        update_url = f"{base}/{quote(str(alert_index))}/_update/{quote(str(alert_id))}"
        update_body = {"doc": {"triage": document["triage"], "triage_case_id": envelope.get("case_id")}}
        operations.append(("POST", update_url, update_body))

    if args.dry_run:
        print(json.dumps({"operations": [{"method": op[0], "url": op[1], "body": op[2]} for op in operations]}, indent=2))
        return 0

    responses = []
    for method, url, body in operations:
        responses.append(http_json(method, url, token, body, timeout=args.timeout, retries=args.retries))
    print(json.dumps({"status": "written", "document_id": document_id, "responses": responses}, default=str))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:  # noqa: BLE001 - concise command-line failure
        print(f"wazuh_writeback: error: {exc}", file=sys.stderr)
        raise SystemExit(1)
