#!/usr/bin/env python3
"""Splunk custom alert action that forwards batched results to hosted 1triage.

The Splunk platform invokes this script as `triage_alert.py --execute` and sends
a JSON configuration payload on stdin. Only Python standard-library modules are
used. Splunk session keys and tenant tokens are redacted before anything is
written or forwarded.
"""

import csv
import gzip
import hashlib
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime

PLUGIN_NAME = "1triage-splunk"
PLUGIN_VERSION = "0.1.0"
PLUGIN_KIND = "splunk-app"
SIEM = "splunk"
ACTION_NAME = "triage_alert"

MAX_STDIN_BYTES = 2 * 1024 * 1024
MAX_COMPRESSED_RESULTS_BYTES = 32 * 1024 * 1024
MAX_RESULTS_TEXT_BYTES = 8 * 1024 * 1024
MAX_FIELD_CHARS = 4096
DEFAULT_MAX_ROWS = 500
DEFAULT_TIMEOUT_SECONDS = 10.0
DEFAULT_RETRIES = 1

EXIT_OK = 0
EXIT_USAGE = 2
EXIT_PAYLOAD = 3
EXIT_NETWORK = 4


class ResultReadError(Exception):
    pass


def utc_now():
    return datetime.utcnow().replace(microsecond=0).isoformat() + "Z"


def stderr(message):
    sys.stderr.write("triage_alert: " + message + "\n")


def truthy(value):
    return str(value or "").strip().lower() in ("1", "true", "yes", "on")


def non_empty(value):
    if value is None:
        return None
    value = str(value).strip()
    return value or None


def first_configured(*values):
    for value in values:
        value = non_empty(value)
        if value:
            return value
    return None


def numeric_config(value, default, minimum, maximum, integer=False):
    try:
        number = int(value) if integer else float(value)
    except (TypeError, ValueError):
        return default
    return max(minimum, min(maximum, number))


def resolve_endpoint(base_or_endpoint):
    value = non_empty(base_or_endpoint)
    if not value:
        return None
    value = value.rstrip("/")
    if "/v1/ingest/" in value:
        return value
    return value + "/v1/ingest/" + SIEM


def is_localhost(hostname):
    return (hostname or "").lower() in ("localhost", "127.0.0.1", "::1")


def validate_endpoint(endpoint, allow_insecure_http=False):
    try:
        parsed = urllib.parse.urlsplit(endpoint)
    except ValueError:
        return False
    if parsed.scheme not in ("https", "http") or not parsed.netloc or parsed.username or parsed.password:
        return False
    if parsed.scheme == "http" and not is_localhost(parsed.hostname) and not allow_insecure_http:
        return False
    return True


def redacted_url(url):
    try:
        parsed = urllib.parse.urlsplit(url)
        netloc = parsed.hostname or ""
        if parsed.port:
            netloc += ":" + str(parsed.port)
        return urllib.parse.urlunsplit((parsed.scheme, netloc, parsed.path, "", ""))
    except Exception:
        return "<unparseable-url>"


def sensitive_key(key):
    lowered = str(key).lower()
    sensitive_markers = ("token", "password", "secret", "session_key", "api_key", "apikey", "credential")
    return any(marker in lowered for marker in sensitive_markers)


def sanitize_control_payload(value):
    """Redact credentials in Splunk's control payload before forwarding it."""
    if isinstance(value, dict):
        cleaned = {}
        for key, item in value.items():
            if sensitive_key(key):
                cleaned[str(key)] = "<redacted>"
            else:
                cleaned[str(key)] = sanitize_control_payload(item)
        return cleaned
    if isinstance(value, list):
        return [sanitize_control_payload(item) for item in value]
    return value


def read_stdin_payload(stream):
    raw = stream.read(MAX_STDIN_BYTES + 1)
    if isinstance(raw, bytes):
        raw_bytes = raw
    else:
        raw_bytes = raw.encode("utf-8", errors="replace")
    if len(raw_bytes) > MAX_STDIN_BYTES:
        raise ValueError("stdin payload is too large")
    if not raw_bytes.strip():
        raise ValueError("stdin payload is empty")
    try:
        payload = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ValueError("stdin payload is not valid JSON: " + str(exc))
    if not isinstance(payload, dict):
        raise ValueError("stdin payload must be a JSON object")
    return payload


def read_limited(stream, maximum):
    chunks = []
    total = 0
    while total <= maximum:
        chunk = stream.read(min(1024 * 1024, maximum + 1 - total))
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
    return b"".join(chunks)


def read_result_bytes(path):
    if os.path.islink(path):
        raise ResultReadError("results file is a symlink")
    if not os.path.isfile(path):
        raise ResultReadError("results file is missing or not a regular file")
    compressed_size = os.path.getsize(path)
    if compressed_size > MAX_COMPRESSED_RESULTS_BYTES:
        raise ResultReadError("results file exceeds compressed size limit")

    try:
        with open(path, "rb") as raw_stream:
            magic = raw_stream.read(2)
            raw_stream.seek(0)
            if magic == b"\x1f\x8b":
                with gzip.GzipFile(fileobj=raw_stream, mode="rb") as gzip_stream:
                    data = read_limited(gzip_stream, MAX_RESULTS_TEXT_BYTES + 1)
            else:
                data = read_limited(raw_stream, MAX_RESULTS_TEXT_BYTES + 1)
    except (OSError, EOFError, gzip.BadGzipFile) as exc:
        raise ResultReadError("could not read results file: " + exc.__class__.__name__)

    truncated_bytes = len(data) > MAX_RESULTS_TEXT_BYTES
    if truncated_bytes:
        data = data[:MAX_RESULTS_TEXT_BYTES]
    return data, compressed_size, truncated_bytes


def truncate_field(value):
    if value is None:
        return ""
    text = str(value)
    if len(text) > MAX_FIELD_CHARS:
        return text[:MAX_FIELD_CHARS] + "…[truncated]"
    return text


def clean_row(row):
    cleaned = {}
    for key, value in row.items():
        if key is None:
            key = "_extra"
            if isinstance(value, list):
                value = ",".join(str(item) for item in value)
        cleaned[truncate_field(key)] = truncate_field(value)
    return cleaned


def parse_results_csv(data, max_rows):
    text = data.decode("utf-8-sig", errors="replace")
    rows = []
    rows_seen = 0
    field_count = 0
    if not text.strip():
        return rows, rows_seen, field_count

    csv.field_size_limit(min(len(text) + 1, 16 * 1024 * 1024))
    reader = csv.DictReader(text.splitlines())
    field_count = len(reader.fieldnames or [])
    try:
        for row in reader:
            rows_seen += 1
            if len(rows) < max_rows:
                cleaned_row = clean_row(row)
                cleaned_row["_row_number"] = rows_seen
                rows.append(cleaned_row)
    except csv.Error as exc:
        raise ResultReadError("could not parse results CSV: " + str(exc))
    return rows, rows_seen, field_count


def read_results(path, max_rows):
    result = {
        "rows": [],
        "rows_included": 0,
        "rows_seen": 0,
        "field_count": 0,
        "truncated": False,
        "read_error": None,
        "compressed_bytes": 0,
        "sha256": None,
    }
    path_value = non_empty(path)
    if not path_value:
        result["read_error"] = "no_results_file_supplied"
        return result

    try:
        data, compressed_size, truncated_bytes = read_result_bytes(path_value)
        result["compressed_bytes"] = compressed_size
        result["sha256"] = hashlib.sha256(data).hexdigest()
        rows, rows_seen, field_count = parse_results_csv(data, max_rows)
        result["rows"] = rows
        result["rows_included"] = len(rows)
        result["rows_seen"] = rows_seen
        result["field_count"] = field_count
        result["truncated"] = truncated_bytes or rows_seen > len(rows)
    except ResultReadError as exc:
        result["read_error"] = str(exc)
    return result


def build_envelope(payload, results, installation_id=None, tenant_id=None):
    sanitized = sanitize_control_payload(payload)
    envelope = {
        "schema": "1triage.ingest/v1",
        "siem": SIEM,
        "sent_at": utc_now(),
        "plugin": {
            "name": PLUGIN_NAME,
            "version": PLUGIN_VERSION,
            "kind": PLUGIN_KIND,
        },
        "payload": {
            "splunk": sanitized,
            "results": results,
        },
        "transport": {
            "mechanism": "splunk-custom-alert-action",
            "action": ACTION_NAME,
            "search_name": payload.get("search_name"),
            "sid": payload.get("sid"),
            "app": payload.get("app"),
            "owner": payload.get("owner"),
            "results_link": payload.get("results_link"),
        },
    }
    if installation_id:
        envelope["installation_id"] = installation_id
    if tenant_id:
        envelope["tenant_id"] = tenant_id
    return envelope


def should_retry_status(status):
    return status == 429 or 500 <= status <= 599


def post_json(endpoint, token, envelope, timeout, retries, urlopen_func=None):
    opener = urlopen_func or urllib.request.urlopen
    body = json.dumps(envelope, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    headers = {
        "Authorization": "Bearer " + token,
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": PLUGIN_NAME + "/" + PLUGIN_VERSION,
    }
    attempts = retries + 1
    last_error = "unknown network error"

    for attempt in range(1, attempts + 1):
        request = urllib.request.Request(endpoint, data=body, headers=headers)
        response = None
        try:
            response = opener(request, timeout=timeout)
            status = getattr(response, "status", getattr(response, "code", None))
            if status is not None and 200 <= int(status) < 300:
                return int(status)
            last_error = "missing HTTP status" if status is None else "HTTP " + str(status)
            if status is not None and should_retry_status(int(status)) and attempt < attempts:
                time.sleep(0.25 * attempt)
                continue
            break
        except urllib.error.HTTPError as exc:
            status = int(exc.code)
            last_error = "HTTP " + str(status)
            if should_retry_status(status) and attempt < attempts:
                time.sleep(0.25 * attempt)
                continue
            break
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            reason = getattr(exc, "reason", exc)
            last_error = exc.__class__.__name__ + ": " + str(reason)
            if attempt < attempts:
                time.sleep(0.25 * attempt)
                continue
            break
        finally:
            if response is not None:
                try:
                    response.close()
                except Exception:
                    pass
    raise RuntimeError(last_error)


def configuration_from_payload(payload):
    configuration = payload.get("configuration")
    return configuration if isinstance(configuration, dict) else {}


def main(argv, stdin=None, urlopen_func=None):
    stream = stdin if stdin is not None else sys.stdin
    if len(argv) < 2 or argv[1] != "--execute":
        stderr("expected invocation: triage_alert.py --execute")
        return EXIT_USAGE

    try:
        payload = read_stdin_payload(stream)
    except ValueError as exc:
        stderr(str(exc))
        return EXIT_PAYLOAD

    configuration = configuration_from_payload(payload)
    token = first_configured(
        configuration.get("tenant_token"),
        os.environ.get("ONETRIAGE_TENANT_TOKEN"),
    )
    endpoint = resolve_endpoint(first_configured(
        configuration.get("base_url"),
        os.environ.get("ONETRIAGE_BASE_URL"),
    ))
    installation_id = first_configured(
        configuration.get("installation_id"),
        os.environ.get("ONETRIAGE_INSTALLATION_ID"),
    )
    tenant_id = first_configured(
        configuration.get("tenant_id"),
        os.environ.get("ONETRIAGE_TENANT_ID"),
    )
    timeout = numeric_config(
        first_configured(configuration.get("timeout_seconds"), os.environ.get("ONETRIAGE_TIMEOUT_SECONDS")),
        DEFAULT_TIMEOUT_SECONDS,
        1.0,
        30.0,
    )
    retries = numeric_config(
        first_configured(configuration.get("retries"), os.environ.get("ONETRIAGE_RETRIES")),
        DEFAULT_RETRIES,
        0,
        2,
        integer=True,
    )
    max_rows = numeric_config(
        first_configured(configuration.get("max_rows"), os.environ.get("ONETRIAGE_MAX_ROWS")),
        DEFAULT_MAX_ROWS,
        1,
        5000,
        integer=True,
    )
    allow_insecure_http = truthy(os.environ.get("ONETRIAGE_ALLOW_INSECURE_HTTP"))

    if not token:
        stderr("missing tenant ingestion token in action configuration or ONETRIAGE_TENANT_TOKEN")
        return EXIT_USAGE
    if not endpoint or not validate_endpoint(endpoint, allow_insecure_http):
        stderr("missing or invalid HTTPS ingestion endpoint")
        return EXIT_USAGE

    results = read_results(payload.get("results_file"), int(max_rows))
    envelope = build_envelope(payload, results, installation_id, tenant_id)

    try:
        status = post_json(endpoint, token, envelope, timeout, int(retries), urlopen_func=urlopen_func)
    except Exception as exc:
        # Error text deliberately excludes headers, tokens, session keys, and row data.
        stderr("delivery to " + redacted_url(endpoint) + " failed: " + str(exc))
        return EXIT_NETWORK

    if truthy(configuration.get("debug")) or truthy(os.environ.get("ONETRIAGE_DEBUG")):
        stderr("delivered batched alert envelope to " + redacted_url(endpoint) + " with HTTP " + str(status))
    return EXIT_OK


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv))
    except KeyboardInterrupt:
        stderr("interrupted")
        sys.exit(130)
    except Exception as exc:
        # Splunk should receive a concise failure, not a Python traceback.
        stderr("unexpected " + exc.__class__.__name__ + "; no secrets were printed")
        sys.exit(1)
