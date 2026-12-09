#!/usr/bin/env python3
"""Example Elastic writeback for a 1triage/agent verdict.

This is intentionally an example integration primitive, not a hosted-service
component: it can post a formatted verdict as a Kibana case comment and/or index
the structured verdict into an Elasticsearch `1triage-*` index. It uses only the
Python standard library and never prints API keys.
"""

import argparse
import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime

MAX_VERDICT_BYTES = 1024 * 1024
MAX_COMMENT_FIELD = 4000


class WritebackError(Exception):
    pass


class HttpStatusError(WritebackError):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


def utc_now():
    return datetime.utcnow().replace(microsecond=0).isoformat() + "Z"


def redact(text, secrets):
    result = str(text)
    for secret in secrets:
        if secret:
            result = result.replace(secret, "<redacted>")
    return result


def is_localhost(hostname):
    return (hostname or "").lower() in ("localhost", "127.0.0.1", "::1")


def validate_url(url, label, allow_insecure_http=False):
    try:
        parsed = urllib.parse.urlsplit(url)
    except ValueError as exc:
        raise WritebackError(label + " is not a valid URL: " + str(exc))
    if parsed.scheme not in ("https", "http") or not parsed.netloc:
        raise WritebackError(label + " must be an absolute http(s) URL")
    if parsed.username or parsed.password:
        raise WritebackError(label + " must not contain embedded credentials")
    if parsed.scheme == "http" and not is_localhost(parsed.hostname) and not allow_insecure_http:
        raise WritebackError(label + " must use HTTPS outside localhost")
    return urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, parsed.path.rstrip("/"), "", ""))


def read_verdict(path):
    try:
        with open(path, "rb") as handle:
            raw = handle.read(MAX_VERDICT_BYTES + 1)
    except OSError as exc:
        raise WritebackError("could not read verdict file: " + exc.__class__.__name__)
    if len(raw) > MAX_VERDICT_BYTES:
        raise WritebackError("verdict file is too large")
    try:
        verdict = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise WritebackError("verdict file is not valid JSON: " + str(exc))
    if not isinstance(verdict, dict):
        raise WritebackError("verdict JSON must be an object")
    if not isinstance(verdict.get("verdict"), str) or not verdict.get("verdict"):
        raise WritebackError("verdict JSON must contain a non-empty string field named verdict")
    return verdict


def truncate_text(value, maximum=MAX_COMMENT_FIELD):
    if value is None:
        return ""
    text = str(value)
    return text if len(text) <= maximum else text[: maximum - 15] + "\n[truncated]"


def safe_code_block(value):
    # Keep agent/model text inside a code block and prevent premature block exit.
    return truncate_text(value).replace("```", "'''").replace("`", "'")


def format_case_comment(verdict):
    confidence = verdict.get("confidence", "not supplied")
    actions = verdict.get("recommended_actions") or []
    if not isinstance(actions, list):
        actions = [str(actions)]
    action_lines = "\n".join("- " + truncate_text(item, 300) for item in actions[:10]) or "- none supplied"
    return (
        "**1triage verdict**\n\n"
        "- Verdict: `" + truncate_text(verdict.get("verdict"), 100) + "`\n"
        "- Confidence: `" + truncate_text(confidence, 100) + "`\n"
        "- Case: `" + truncate_text(verdict.get("case_id", "not supplied"), 200) + "`\n\n"
        "**Summary (agent-generated; treat as untrusted data):**\n\n"
        "```text\n" + safe_code_block(verdict.get("summary", "not supplied")) + "\n```\n\n"
        "**Recommended actions (review before use):**\n" + action_lines + "\n"
    )[:30000]


def build_ssl_context(ca_file):
    if not ca_file:
        return None
    if not os.path.isfile(ca_file):
        raise WritebackError("CA file does not exist: " + ca_file)
    return ssl.create_default_context(cafile=ca_file)


def http_json(method, url, token, payload, timeout, retries, secrets, ssl_context=None, kibana=False):
    scheme = "ApiKey "
    headers = {
        "Authorization": scheme + token,
        "Accept": "application/json",
        "Content-Type": "application/json",
        "User-Agent": "1triage-elastic-writeback-example/0.1.0",
    }
    if kibana:
        headers["kbn-xsrf"] = "true"
    data = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    handlers = []
    if ssl_context is not None:
        handlers.append(urllib.request.HTTPSHandler(context=ssl_context))
    opener = urllib.request.build_opener(*handlers)

    for attempt in range(1, retries + 2):
        request = urllib.request.Request(url, data=data, headers=headers, method=method)
        response = None
        try:
            response = opener.open(request, timeout=timeout)
            response.read(1024)
            return
        except urllib.error.HTTPError as exc:
            status = int(exc.code)
            retryable = status in (408, 429) or 500 <= status <= 599
            if retryable and attempt <= retries:
                time.sleep(0.25 * attempt)
                continue
            detail = ""
            try:
                detail = exc.read(2048).decode("utf-8", errors="replace")[:200]
            except Exception:
                pass
            raise HttpStatusError(status, "HTTP " + str(status) + (" " + redact(detail, secrets) if detail else ""))
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            if attempt <= retries:
                time.sleep(0.25 * attempt)
                continue
            reason = getattr(exc, "reason", exc)
            raise WritebackError(exc.__class__.__name__ + ": " + redact(str(reason), secrets))
        finally:
            if response is not None:
                try:
                    response.close()
                except Exception:
                    pass


def post_case_comment(kibana_base, space, api_key, case_id, verdict, timeout, retries, secrets, ssl_context):
    base = kibana_base.rstrip("/")
    if space:
        base += "/s/" + urllib.parse.quote(space, safe="")
    url = base + "/api/cases/" + urllib.parse.quote(case_id, safe="") + "/comments"
    payload = {
        "comment": format_case_comment(verdict),
        "type": "user",
        "owner": "securitySolution",
    }
    http_json("POST", url, api_key, payload, timeout, retries, secrets, ssl_context, kibana=True)


def index_verdict(elasticsearch_base, api_key, index, verdict, installation_id, timeout, retries, secrets, ssl_context):
    if not index or "/" in index or index.startswith("."):
        raise WritebackError("Elasticsearch writeback index must be a simple non-hidden index or data-stream name")
    url = elasticsearch_base.rstrip("/") + "/" + urllib.parse.quote(index, safe="") + "/_doc"
    document = {
        "@timestamp": utc_now(),
        "schema": "1triage.writeback/v1",
        "siem": "elastic",
        "installation_id": installation_id or None,
        "verdict": verdict,
        "writeback": {
            "mechanism": "writeback-example.py",
            "artifact_version": "0.1.0"
        }
    }
    http_json("POST", url, api_key, document, timeout, retries, secrets, ssl_context, kibana=False)


def parse_args(argv):
    parser = argparse.ArgumentParser(description="Example Elastic writeback for 1triage verdicts.")
    parser.add_argument("--verdict-file", required=True, help="JSON verdict file with verdict, confidence, summary, recommended_actions")
    parser.add_argument("--case-id", help="Kibana case ID to comment on")
    parser.add_argument("--kibana-url", default=os.environ.get("KIBANA_URL"), help="Kibana base URL")
    parser.add_argument("--kibana-api-key", default=os.environ.get("KIBANA_API_KEY"), help="Kibana API key; prefer KIBANA_API_KEY env")
    parser.add_argument("--space", default=os.environ.get("KIBANA_SPACE"), help="Kibana space id; omit for default space")
    parser.add_argument("--elasticsearch-url", default=os.environ.get("ELASTICSEARCH_URL"), help="optional Elasticsearch base URL for structured writeback")
    parser.add_argument("--elasticsearch-api-key", default=os.environ.get("ELASTICSEARCH_API_KEY"), help="Elasticsearch API key; prefer ELASTICSEARCH_API_KEY env")
    parser.add_argument("--index", default=os.environ.get("ONETRIAGE_ELASTIC_INDEX", "1triage-decisions"), help="target index or data stream for structured verdicts")
    parser.add_argument("--installation-id", default=os.environ.get("ONETRIAGE_INSTALLATION_ID", ""), help="optional installation id stored with indexed verdicts")
    parser.add_argument("--timeout", type=float, default=10.0, help="HTTP timeout in seconds")
    parser.add_argument("--retries", type=int, default=1, help="small retry count, 0-2")
    parser.add_argument("--ca-file", default=os.environ.get("ELASTIC_CA_CERT"), help="optional PEM CA bundle")
    parser.add_argument("--allow-insecure-http", action="store_true", help="allow non-localhost plain HTTP URLs for controlled tests")
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv or sys.argv[1:])
    if not args.case_id and not args.elasticsearch_url:
        raise WritebackError("specify --case-id and/or --elasticsearch-url")

    verdict = read_verdict(args.verdict_file)
    timeout = max(1.0, min(60.0, float(args.timeout)))
    retries = max(0, min(2, int(args.retries)))
    ssl_context = build_ssl_context(args.ca_file)
    secrets = [args.kibana_api_key, args.elasticsearch_api_key]
    completed = []

    if args.case_id:
        if not args.kibana_url or not args.kibana_api_key:
            raise WritebackError("case comments require --kibana-url and --kibana-api-key")
        kibana_base = validate_url(args.kibana_url, "Kibana URL", args.allow_insecure_http)
        post_case_comment(kibana_base, args.space, args.kibana_api_key, args.case_id, verdict, timeout, retries, secrets, ssl_context)
        completed.append("case comment")

    if args.elasticsearch_url:
        if not args.elasticsearch_api_key:
            raise WritebackError("Elasticsearch indexing requires --elasticsearch-api-key")
        elasticsearch_base = validate_url(args.elasticsearch_url, "Elasticsearch URL", args.allow_insecure_http)
        index_verdict(
            elasticsearch_base,
            args.elasticsearch_api_key,
            args.index,
            verdict,
            args.installation_id,
            timeout,
            retries,
            secrets,
            ssl_context,
        )
        completed.append("indexed verdict")

    print("writeback completed: " + ", ".join(completed))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except WritebackError as exc:
        sys.stderr.write("writeback-example.py: " + str(exc) + "\n")
        sys.exit(1)
    except KeyboardInterrupt:
        sys.stderr.write("writeback-example.py: interrupted\n")
        sys.exit(130)
    except Exception as exc:
        sys.stderr.write("writeback-example.py: unexpected " + exc.__class__.__name__ + "; no secrets were printed\n")
        sys.exit(1)
