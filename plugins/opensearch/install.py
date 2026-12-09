#!/usr/bin/env python3
"""Create or update an OpenSearch Notifications webhook channel for 1triage."""
import argparse
import base64
import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

VERSION = "0.1.0"


class InstallError(Exception):
    pass


class ApiError(InstallError):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


def redact(text, secrets):
    text = str(text)
    for secret in secrets:
        if secret:
            text = text.replace(secret, "<redacted>")
    return text


def redact_json(value, secrets):
    if isinstance(value, dict):
        return {k: redact_json(v, secrets) for k, v in value.items()}
    if isinstance(value, list):
        return [redact_json(v, secrets) for v in value]
    if isinstance(value, str):
        return redact(value, secrets)
    return value


def valid_url(url, label, allow_http=False):
    try:
        parsed = urllib.parse.urlsplit(url)
    except ValueError as exc:
        raise InstallError(label + " is invalid: " + str(exc))
    host = (parsed.hostname or "").lower()
    local = host in ("localhost", "127.0.0.1", "::1")
    if parsed.scheme not in ("https", "http") or not parsed.netloc or parsed.username or parsed.password:
        raise InstallError(label + " must be an absolute http(s) URL without embedded credentials")
    if parsed.scheme == "http" and not local and not allow_http:
        raise InstallError(label + " must use HTTPS outside localhost")
    return urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, parsed.path.rstrip("/"), "", ""))


def endpoint(base):
    clean = base.rstrip("/")
    return clean if "/v1/ingest/" in clean else clean + "/v1/ingest/opensearch"


def render(value, replacements):
    if isinstance(value, dict):
        return {k: render(v, replacements) for k, v in value.items()}
    if isinstance(value, list):
        return [render(v, replacements) for v in value]
    if isinstance(value, str):
        for key, replacement in replacements.items():
            value = value.replace(key, replacement)
        return value
    return value


def request(method, url, auth_header, payload, timeout, retries, secrets, context):
    data = None
    headers = {"Accept": "application/json", "Authorization": auth_header, "User-Agent": "1triage-opensearch-installer/" + VERSION}
    if payload is not None:
        data = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        headers["Content-Type"] = "application/json"
    handlers = [urllib.request.HTTPSHandler(context=context)] if context else []
    opener = urllib.request.build_opener(*handlers)
    for attempt in range(1, retries + 2):
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        response = None
        try:
            response = opener.open(req, timeout=timeout)
            raw = response.read(1024 * 1024)
            return json.loads(raw.decode("utf-8")) if raw.strip() else {}
        except urllib.error.HTTPError as exc:
            status = int(exc.code)
            try:
                detail = exc.read(2048).decode("utf-8", "replace")[:200]
            except Exception:
                detail = ""
            if (status in (408, 429) or status >= 500) and attempt <= retries:
                time.sleep(0.25 * attempt)
                continue
            raise ApiError(status, "OpenSearch API " + method + " failed with HTTP " + str(status) + (" " + redact(detail, secrets) if detail else ""))
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            if attempt <= retries:
                time.sleep(0.25 * attempt)
                continue
            reason = getattr(exc, "reason", exc)
            raise InstallError("OpenSearch API " + method + " failed: " + redact(str(reason), secrets))
        finally:
            if response is not None:
                try:
                    response.close()
                except Exception:
                    pass


def parse_args(argv):
    p = argparse.ArgumentParser(description="Install the 1triage OpenSearch notification channel.")
    p.add_argument("--opensearch-url", default=os.environ.get("OPENSEARCH_URL"))
    p.add_argument("--username", default=os.environ.get("OPENSEARCH_USERNAME"))
    p.add_argument("--password", default=os.environ.get("OPENSEARCH_PASSWORD"))
    p.add_argument("--bearer-token", default=os.environ.get("OPENSEARCH_BEARER_TOKEN"))
    p.add_argument("--base-url", default=os.environ.get("ONETRIAGE_BASE_URL"))
    p.add_argument("--token", default=os.environ.get("ONETRIAGE_TENANT_TOKEN"))
    p.add_argument("--channel-id", default=os.environ.get("ONETRIAGE_OPENSEARCH_CHANNEL_ID", "1triage-webhook"))
    p.add_argument("--timeout", type=float, default=10.0)
    p.add_argument("--retries", type=int, default=1)
    p.add_argument("--ca-file", default=os.environ.get("OPENSEARCH_CA_CERT"))
    p.add_argument("--allow-insecure-http", action="store_true")
    p.add_argument("--dry-run", action="store_true")
    return p.parse_args(argv)


def main(argv=None):
    args = parse_args(argv or sys.argv[1:])
    if not args.opensearch_url or not args.base_url or not args.token:
        raise InstallError("OPENSEARCH_URL, ONETRIAGE_BASE_URL, and ONETRIAGE_TENANT_TOKEN are required")
    if args.bearer_token:
        auth_header = "Bearer " + args.bearer_token
        auth_secret = args.bearer_token
    elif args.username and args.password:
        auth_header = "Basic " + base64.b64encode((args.username + ":" + args.password).encode()).decode()
        auth_secret = args.password
    else:
        raise InstallError("provide OPENSEARCH_BEARER_TOKEN or OPENSEARCH_USERNAME/OPENSEARCH_PASSWORD")
    if any(c.isspace() for c in args.token):
        raise InstallError("tenant token must not contain whitespace")
    os_url = valid_url(args.opensearch_url, "OpenSearch URL", args.allow_insecure_http)
    ingest_url = endpoint(valid_url(args.base_url, "hosted 1triage URL", args.allow_insecure_http))
    secrets = [args.token, auth_secret]
    here = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(here, "channel.json"), "r", encoding="utf-8") as handle:
        template = json.load(handle)
    payload = render(template, {
        "__CHANNEL_ID__": args.channel_id,
        "__ONETRIAGE_INGEST_URL__": ingest_url,
        "__ONETRIAGE_AUTHORIZATION_HEADER__": "Bearer " + args.token,
    })
    if args.dry_run:
        print(json.dumps(redact_json(payload, secrets), indent=2, sort_keys=True))
        print("dry run; secrets were not printed")
        return 0
    timeout = max(1.0, min(60.0, args.timeout))
    retries = max(0, min(2, args.retries))
    context = ssl.create_default_context(cafile=args.ca_file) if args.ca_file else None
    base = os_url + "/_plugins/_notifications/configs"
    config_url = base + "/" + urllib.parse.quote(args.channel_id, safe="")
    exists = False
    try:
        request("GET", config_url, auth_header, None, timeout, retries, secrets, context)
        exists = True
    except ApiError as exc:
        if exc.status != 404:
            raise
    if exists:
        update_payload = {"config": payload["config"]}
        request("PUT", config_url, auth_header, update_payload, timeout, retries, secrets, context)
        print("updated notification channel " + args.channel_id)
    else:
        request("POST", base, auth_header, payload, timeout, retries, secrets, context)
        print("created notification channel " + args.channel_id)
    print("next: attach this channel id to selected Security Analytics detector trigger actions; see detector-action-template.json")
    print("secrets were not printed")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except InstallError as exc:
        sys.stderr.write("install.py: " + str(exc) + "\n")
        sys.exit(1)
    except KeyboardInterrupt:
        sys.exit(130)
    except Exception as exc:
        sys.stderr.write("install.py: unexpected " + exc.__class__.__name__ + "; no secrets were printed\n")
        sys.exit(1)
