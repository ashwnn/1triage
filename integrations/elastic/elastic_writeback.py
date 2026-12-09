#!/usr/bin/env python3
"""Write 1triage decisions/verdicts back to Elastic Security.

Supported write-back targets:

* an annotation document in an Elasticsearch index (default: 1triage-writebacks)
* a user comment on an Elastic Security case when siem.case_id is supplied

The examples use bearer authentication for consistency with identity-aware
proxies and JWT-enabled deployments. Set ELASTIC_AUTH_SCHEME=ApiKey if your
cluster uses native Elastic API keys.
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

DEFAULT_INDEX = "1triage-writebacks"
USER_AGENT = "1triage-elastic-writeback/0.1.0"


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def load_json(path: str) -> Dict[str, Any]:
    if path == "-":
        return json.load(sys.stdin)
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def quote(value: str) -> str:
    return parse.quote(value, safe="")


def tls_context(ca_var: str, verify_var: str) -> ssl.SSLContext:
    verify = os.environ.get(verify_var, "true").lower()
    cafile = os.environ.get(ca_var) or os.environ.get("ELASTIC_CA_BUNDLE") or None
    if verify in {"0", "false", "no", "off"}:
        return ssl._create_unverified_context()  # noqa: SLF001 - explicit lab escape hatch
    return ssl.create_default_context(cafile=cafile)


def auth_header(token: str, scheme: str) -> str:
    return f"{scheme} {token}"


def http_json(
    method: str,
    url: str,
    token: str,
    scheme: str,
    body: Optional[Dict[str, Any]] = None,
    extra_headers: Optional[Dict[str, str]] = None,
    context: Optional[ssl.SSLContext] = None,
    timeout: float = 10.0,
    retries: int = 2,
) -> Dict[str, Any]:
    payload = None if body is None else json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    headers = {
        "Authorization": auth_header(token, scheme),
        "Accept": "application/json",
        "Content-Type": "application/json",
        "User-Agent": USER_AGENT,
    }
    if extra_headers:
        headers.update(extra_headers)
    retryable = {429, 500, 502, 503, 504}
    last_error: Optional[BaseException] = None
    for attempt in range(retries + 1):
        req = request.Request(url, method=method, data=payload, headers=headers)
        try:
            with request.urlopen(req, timeout=timeout, context=context or tls_context("ELASTIC_CA_BUNDLE", "ELASTIC_VERIFY_TLS")) as response:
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


def stable_digest(envelope: Dict[str, Any]) -> str:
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


def render_comment(envelope: Dict[str, Any], digest: str) -> str:
    decision = envelope.get("decision") if isinstance(envelope.get("decision"), dict) else {}
    answers = decision.get("answers") if isinstance(decision.get("answers"), dict) else {}
    verdict = envelope.get("verdict") if isinstance(envelope.get("verdict"), dict) else {}
    lines = [
        "**1triage decision**",
        "",
        f"- Case: `{envelope.get('case_id')}`",
        f"- Action: `{decision.get('action', 'unknown')}`",
        f"- Policy: `{decision.get('policy', 'unknown')}`",
        f"- Model: `{decision.get('model', 'unknown')}` / pack `{decision.get('pack', 'unknown')}`",
        f"- is_malicious: {probability(answers.get('is_malicious'))}",
    ]
    model_verdict = answers.get("verdict")
    if isinstance(model_verdict, dict):
        lines.append(f"- Model verdict: `{model_verdict.get('choice', 'unknown')}` ({probability(model_verdict.get('confidence'))})")
    if verdict.get("verdict"):
        lines.extend(
            [
                "",
                "**Agent verdict**",
                "",
                f"- Verdict: `{verdict.get('verdict')}`",
                f"- Confidence: {probability(verdict.get('confidence'))}",
            ]
        )
        if verdict.get("summary"):
            lines.extend(["", str(verdict["summary"])])
        if isinstance(verdict.get("recommended_actions"), list) and verdict["recommended_actions"]:
            lines.extend(["", "Recommended actions:"])
            lines.extend(f"- {item}" for item in verdict["recommended_actions"][:10])
    lines.extend(["", f"`1triage-id:{digest}`", "", "_Source alert content is untrusted data; this comment is an annotation, not a response action._"])
    return "\n".join(lines)


def annotation_document(envelope: Dict[str, Any], digest: str) -> Dict[str, Any]:
    decision = envelope.get("decision") if isinstance(envelope.get("decision"), dict) else {}
    verdict = envelope.get("verdict") if isinstance(envelope.get("verdict"), dict) else {}
    timestamp = verdict.get("created_at") or envelope.get("occurred_at") or utc_now()
    return {
        "@timestamp": timestamp,
        "schema": "1triage.writeback/v1",
        "writeback_id": digest,
        "case_id": envelope.get("case_id"),
        "source": envelope.get("source"),
        "alert_external_id": envelope.get("external_id"),
        "title": envelope.get("title"),
        "triage": {
            "decision": decision,
            "verdict": verdict,
        },
    }


def require_envelope(envelope: Dict[str, Any]) -> None:
    if envelope.get("schema") != "1triage.writeback/v1":
        raise ValueError("input schema must be 1triage.writeback/v1")
    if envelope.get("source") not in {None, "elastic"}:
        raise ValueError("input source is not elastic")
    for key in ("case_id", "external_id", "decision"):
        if not envelope.get(key):
            raise ValueError(f"input is missing {key}")


def kibana_case_prefix(base_url: str, space: str) -> str:
    base = base_url.rstrip("/")
    if space and space != "default":
        return f"{base}/s/{quote(space)}"
    return base


def existing_comment_present(
    base_url: str,
    token: str,
    scheme: str,
    case_id: str,
    digest: str,
    timeout: float,
    context: ssl.SSLContext,
) -> bool:
    url = f"{base_url}/api/cases/{quote(case_id)}/comments/_find?perPage=100&sortOrder=desc"
    result = http_json("GET", url, token, scheme, extra_headers={"kbn-xsrf": "true"}, context=context, timeout=timeout, retries=1)
    for comment in result.get("comments", []):
        if isinstance(comment, dict) and digest in str(comment.get("comment", "")):
            return True
    return False


def main() -> int:
    parser = argparse.ArgumentParser(description="Write 1triage output back to Elastic Security.")
    parser.add_argument("--input", default="-", help="1triage.writeback/v1 JSON file, or '-' for stdin")
    parser.add_argument("--mode", choices=("annotation", "case-comment", "both"), default="both")
    parser.add_argument("--elasticsearch-url", default=os.environ.get("ELASTICSEARCH_URL", ""))
    parser.add_argument("--kibana-url", default=os.environ.get("KIBANA_URL", ""))
    parser.add_argument("--annotation-index", default=os.environ.get("ELASTIC_ANNOTATION_INDEX", DEFAULT_INDEX))
    parser.add_argument("--kibana-space", default=os.environ.get("KIBANA_SPACE", "default"))
    parser.add_argument("--case-id", default=os.environ.get("ELASTIC_CASE_ID", ""), help="Override siem.case_id in the envelope")
    parser.add_argument("--timeout", type=float, default=float(os.environ.get("ELASTIC_TIMEOUT_SECONDS", "10")))
    parser.add_argument("--retries", type=int, default=int(os.environ.get("ELASTIC_RETRIES", "2")))
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    envelope = load_json(args.input)
    require_envelope(envelope)
    digest = stable_digest(envelope)
    document = annotation_document(envelope, digest)
    comment = render_comment(envelope, digest)

    siem = envelope.get("siem") if isinstance(envelope.get("siem"), dict) else {}
    case_id = args.case_id or str(siem.get("case_id") or "")

    operations = []
    if args.mode in {"annotation", "both"}:
        if not args.elasticsearch_url:
            raise ValueError("set --elasticsearch-url or ELASTICSEARCH_URL for annotation mode")
        operations.append(
            {
                "kind": "annotation",
                "method": "PUT",
                "url": f"{args.elasticsearch_url.rstrip('/')}/{quote(args.annotation_index)}/_doc/{quote('1triage-' + digest)}",
                "body": document,
            }
        )
    if args.mode in {"case-comment", "both"}:
        if not case_id:
            if args.mode == "case-comment":
                raise ValueError("case-comment mode requires siem.case_id or --case-id")
        elif not args.kibana_url:
            raise ValueError("set --kibana-url or KIBANA_URL for case comments")
        else:
            prefix = kibana_case_prefix(args.kibana_url, args.kibana_space)
            operations.append(
                {
                    "kind": "case-comment",
                    "method": "POST",
                    "url": f"{prefix}/api/cases/{quote(case_id)}/comments",
                    "find_url": f"{prefix}",
                    "body": {"type": "user", "owner": "securitySolution", "comment": comment},
                }
            )

    if args.dry_run:
        print(json.dumps({"operations": operations}, indent=2))
        return 0

    shared_token = os.environ.get("ELASTIC_BEARER_TOKEN", "")
    es_token = os.environ.get("ELASTICSEARCH_BEARER_TOKEN", shared_token)
    kib_token = os.environ.get("KIBANA_BEARER_TOKEN", shared_token)
    shared_scheme = os.environ.get("ELASTIC_AUTH_SCHEME", "Bearer")
    es_scheme = os.environ.get("ELASTICSEARCH_AUTH_SCHEME", shared_scheme)
    kib_scheme = os.environ.get("KIBANA_AUTH_SCHEME", shared_scheme)

    responses = []
    for operation in operations:
        if operation["kind"] == "annotation":
            if not es_token:
                raise ValueError("set ELASTICSEARCH_BEARER_TOKEN or ELASTIC_BEARER_TOKEN")
            response = http_json(
                operation["method"],
                operation["url"],
                es_token,
                es_scheme,
                operation["body"],
                context=tls_context("ELASTICSEARCH_CA_BUNDLE", "ELASTICSEARCH_VERIFY_TLS"),
                timeout=args.timeout,
                retries=args.retries,
            )
            responses.append({"kind": operation["kind"], "response": response})
        else:
            if not kib_token:
                raise ValueError("set KIBANA_BEARER_TOKEN or ELASTIC_BEARER_TOKEN")
            prefix = str(operation["find_url"])
            kib_context = tls_context("KIBANA_CA_BUNDLE", "KIBANA_VERIFY_TLS")
            if existing_comment_present(prefix, kib_token, kib_scheme, case_id, digest, args.timeout, kib_context):
                responses.append({"kind": operation["kind"], "response": {"skipped": "duplicate"}})
                continue
            response = http_json(
                operation["method"],
                operation["url"],
                kib_token,
                kib_scheme,
                operation["body"],
                extra_headers={"kbn-xsrf": "true"},
                context=tls_context("KIBANA_CA_BUNDLE", "KIBANA_VERIFY_TLS"),
                timeout=args.timeout,
                retries=args.retries,
            )
            responses.append({"kind": operation["kind"], "response": response})

    print(json.dumps({"status": "written", "writeback_id": digest, "responses": responses}, default=str))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:  # noqa: BLE001 - concise command-line failure
        print(f"elastic_writeback: error: {exc}", file=sys.stderr)
        raise SystemExit(1)
