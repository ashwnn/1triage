#!/usr/bin/env python3
"""Create or update Kibana webhook connectors for hosted 1triage.

Uses only the Python standard library. The script never prints the Kibana API key
or the 1triage tenant ingestion token.
"""

import argparse
import json
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

PLUGIN_NAME = "1triage-elastic"
PLUGIN_VERSION = "0.1.0"
SIEM = "elastic"
CONNECTOR_ID_PATTERN = re.compile(r"^[A-Za-z0-9._-]{1,36}$")


class InstallError(Exception):
    pass


class ApiError(InstallError):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


def redact_text(text, secrets):
    result = str(text)
    for secret in secrets:
        if secret:
            result = result.replace(secret, "<redacted>")
    return result


def redact_json(value, secrets):
    if isinstance(value, dict):
        return {key: redact_json(item, secrets) for key, item in value.items()}
    if isinstance(value, list):
        return [redact_json(item, secrets) for item in value]
    if isinstance(value, str):
        return redact_text(value, secrets)
    return value


def load_json_file(path, description):
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError) as exc:
        raise InstallError("could not load " + description + " at " + path + ": " + str(exc))


def load_config(path):
    if not path:
        return {}
    data = load_json_file(path, "installer config")
    if not isinstance(data, dict):
        raise InstallError("installer config must be a JSON object")
    return data


def choose_value(cli_value, env_name, config, config_key):
    if cli_value not in (None, ""):
        return cli_value
    env_value = os.environ.get(env_name)
    if env_value not in (None, ""):
        return env_value
    value = config.get(config_key)
    return value if value not in (None, "") else None


def validate_connector_id(value, label):
    if not CONNECTOR_ID_PATTERN.match(value or ""):
        raise InstallError(label + " must be 1-36 characters using letters, numbers, dot, underscore, or hyphen")


def is_localhost(hostname):
    return (hostname or "").lower() in ("localhost", "127.0.0.1", "::1")


def validate_url(url, label, allow_insecure_http=False):
    try:
        parsed = urllib.parse.urlsplit(url)
    except ValueError as exc:
        raise InstallError(label + " is not a valid URL: " + str(exc))
    if parsed.scheme not in ("https", "http") or not parsed.netloc:
        raise InstallError(label + " must be an absolute http(s) URL")
    if parsed.username or parsed.password:
        raise InstallError(label + " must not contain embedded credentials")
    if parsed.scheme == "http" and not is_localhost(parsed.hostname) and not allow_insecure_http:
        raise InstallError(label + " must use HTTPS outside localhost; pass --allow-insecure-http only for controlled tests")
    return urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, parsed.path.rstrip("/"), "", ""))


def normalize_triage_endpoint(base_or_endpoint, allow_insecure_http=False):
    clean = validate_url(base_or_endpoint, "hosted 1triage URL", allow_insecure_http)
    if "/v1/ingest/" in clean:
        root = clean.split("/v1/ingest/", 1)[0]
        endpoint = clean
    else:
        root = clean
        endpoint = root + "/v1/ingest/" + SIEM
    return root, endpoint


def render_template(value, replacements):
    if isinstance(value, dict):
        return {key: render_template(item, replacements) for key, item in value.items()}
    if isinstance(value, list):
        return [render_template(item, replacements) for item in value]
    if isinstance(value, str):
        for placeholder, replacement in replacements.items():
            value = value.replace(placeholder, replacement)
        return value
    return value


def json_dumps_compact(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def kibana_url(kibana_base, space, path):
    base = kibana_base.rstrip("/")
    if space:
        base += "/s/" + urllib.parse.quote(space, safe="")
    return base + path


def kibana_request(method, url, api_key, payload, timeout, retries, secrets, ssl_context=None):
    headers = {
        "Authorization": "ApiKey " + api_key,
        "Accept": "application/json",
        "kbn-xsrf": "true",
        "User-Agent": PLUGIN_NAME + "-installer/" + PLUGIN_VERSION,
    }
    data = None
    if payload is not None:
        headers["Content-Type"] = "application/json"
        data = json_dumps_compact(payload)

    handlers = []
    if ssl_context is not None:
        handlers.append(urllib.request.HTTPSHandler(context=ssl_context))
    opener = urllib.request.build_opener(*handlers)
    attempts = retries + 1
    last_error = "unknown Kibana API error"

    for attempt in range(1, attempts + 1):
        request = urllib.request.Request(url, data=data, headers=headers, method=method)
        response = None
        try:
            response = opener.open(request, timeout=timeout)
            raw = response.read(1024 * 1024)
            if not raw:
                return {}
            try:
                return json.loads(raw.decode("utf-8"))
            except ValueError:
                raise InstallError("Kibana returned non-JSON response for " + method + " connector request")
        except urllib.error.HTTPError as exc:
            status = int(exc.code)
            try:
                error_body = exc.read(4096).decode("utf-8", errors="replace")
            except Exception:
                error_body = ""
            error_body = redact_text(error_body, secrets)
            last_error = "HTTP " + str(status) + (" " + error_body[:240] if error_body else "")
            if status in (408, 429) or 500 <= status <= 599:
                if attempt < attempts:
                    time.sleep(0.25 * attempt)
                    continue
            raise ApiError(status, "Kibana API " + method + " failed: " + last_error)
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            reason = getattr(exc, "reason", exc)
            last_error = exc.__class__.__name__ + ": " + redact_text(str(reason), secrets)
            if attempt < attempts:
                time.sleep(0.25 * attempt)
                continue
            raise InstallError("Kibana API " + method + " failed: " + last_error)
        finally:
            if response is not None:
                try:
                    response.close()
                except Exception:
                    pass

    raise InstallError("Kibana API " + method + " failed: " + redact_text(last_error, secrets))


def connector_path(connector_id):
    return "/api/actions/connector/" + urllib.parse.quote(connector_id, safe="")


def upsert_connector(kibana_base, space, connector_id, payload, api_key, timeout, retries, dry_run, secrets, ssl_context):
    validate_connector_id(connector_id, "connector id")
    url = kibana_url(kibana_base, space, connector_path(connector_id))
    secrets = list(secrets) + [api_key]

    if dry_run:
        rendered = redact_json(payload, secrets)
        print("DRY RUN connector " + connector_id + " payload:")
        print(json.dumps(rendered, indent=2, sort_keys=True))
        return "dry-run"

    exists = False
    current_type = None
    try:
        current = kibana_request("GET", url, api_key, None, timeout, retries, secrets, ssl_context)
        exists = True
        current_type = current.get("connector_type_id")
    except ApiError as exc:
        if exc.status != 404:
            raise
    wanted_type = payload.get("connector_type_id")

    if exists and current_type and current_type != wanted_type:
        raise InstallError(
            "connector " + connector_id + " already exists as " + current_type +
            "; refusing to replace it with " + str(wanted_type)
        )

    if exists:
        update_payload = dict(payload)
        update_payload.pop("connector_type_id", None)
        kibana_request("PUT", url, api_key, update_payload, timeout, retries, secrets, ssl_context)
        return "updated"

    kibana_request("POST", url, api_key, payload, timeout, retries, secrets, ssl_context)
    return "created"


def write_rendered_rule_action(path, template_path, connector_id, installation_id):
    data = load_json_file(template_path, "rule action example")
    replacements = {
        "__CONNECTOR_ID__": connector_id,
        "__ONETRIAGE_INSTALLATION_ID__": installation_id or "",
    }
    rendered = render_template(data, replacements)
    try:
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(rendered, handle, indent=2)
            handle.write("\n")
        os.chmod(path, 0o600)
    except OSError as exc:
        raise InstallError("could not write rendered rule action example: " + str(exc))


def parse_args(argv):
    parser = argparse.ArgumentParser(
        description="Create or update Kibana webhook connectors for hosted 1triage.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument("--config", help="optional JSON config file; environment and CLI values override it")
    parser.add_argument("--kibana-url", help="Kibana base URL (or KIBANA_URL)")
    parser.add_argument("--api-key", help="Kibana API key (or KIBANA_API_KEY; preferably use env/config)")
    parser.add_argument("--space", help="Kibana space id; omit for the default space")
    parser.add_argument("--base-url", help="hosted 1triage base or full ingestion URL (or ONETRIAGE_BASE_URL)")
    parser.add_argument("--token", help="1triage tenant ingestion token (or ONETRIAGE_TENANT_TOKEN; preferably use env/config)")
    parser.add_argument("--installation-id", help="stable installation id used when rendering a rule-action example")
    parser.add_argument("--connector-id", default="1triage-webhook", help="id for the detection forwarding webhook connector")
    parser.add_argument("--with-cases", action="store_true", help="also create/update the optional Webhook-Case-Management connector")
    parser.add_argument("--cases-connector-id", default="1triage-cases-webhook", help="id for the optional cases webhook connector")
    parser.add_argument("--cases-base-url", help="base URL of the hosted 1triage Elastic case-management adapter; required with --with-cases")
    parser.add_argument("--render-rule-action", metavar="PATH", help="write a rendered copy of rule-action.example.json with connector id and installation id")
    parser.add_argument("--timeout", type=float, default=10.0, help="Kibana API timeout in seconds")
    parser.add_argument("--retries", type=int, default=1, help="small retry count for transient Kibana API failures, 0-2")
    parser.add_argument("--ca-file", help="optional PEM CA bundle for Kibana TLS verification")
    parser.add_argument("--allow-insecure-http", action="store_true", help="allow non-localhost plain HTTP URLs; intended only for controlled test environments")
    parser.add_argument("--dry-run", action="store_true", help="print redacted connector payloads without calling Kibana")
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv or sys.argv[1:])
    here = os.path.dirname(os.path.abspath(__file__))
    config = load_config(args.config)

    kibana_base = choose_value(args.kibana_url, "KIBANA_URL", config, "kibana_url")
    api_key = choose_value(args.api_key, "KIBANA_API_KEY", config, "kibana_api_key")
    triage_base = choose_value(args.base_url, "ONETRIAGE_BASE_URL", config, "base_url")
    token = choose_value(args.token, "ONETRIAGE_TENANT_TOKEN", config, "tenant_token")
    space = choose_value(args.space, "KIBANA_SPACE", config, "space")
    installation_id = choose_value(args.installation_id, "ONETRIAGE_INSTALLATION_ID", config, "installation_id") or ""
    cases_base = choose_value(args.cases_base_url, "ONETRIAGE_ELASTIC_CASES_BASE_URL", config, "cases_base_url")
    ca_file = choose_value(args.ca_file, "KIBANA_CA_CERT", config, "ca_file")

    missing = []
    if not kibana_base:
        missing.append("Kibana URL")
    if not api_key:
        missing.append("Kibana API key")
    if not triage_base:
        missing.append("hosted 1triage base URL")
    if not token:
        missing.append("1triage tenant ingestion token")
    if missing:
        raise InstallError("missing required value(s): " + ", ".join(missing))
    if any(character.isspace() for character in token):
        raise InstallError("1triage tenant ingestion token must not contain whitespace")

    allow_http = args.allow_insecure_http or os.environ.get("ONETRIAGE_ALLOW_INSECURE_HTTP") == "1"
    kibana_base = validate_url(kibana_base, "Kibana URL", allow_http)
    _, ingest_endpoint = normalize_triage_endpoint(triage_base, allow_http)
    timeout = max(1.0, min(60.0, float(args.timeout)))
    retries = max(0, min(2, int(args.retries)))

    ssl_context = None
    if ca_file:
        if not os.path.isfile(ca_file):
            raise InstallError("CA file does not exist: " + ca_file)
        ssl_context = ssl.create_default_context(cafile=ca_file)

    secrets = [token, api_key]
    replacements = {
        "__ONETRIAGE_INGEST_URL__": ingest_endpoint,
        "__ONETRIAGE_AUTHORIZATION_HEADER__": "Bearer " + token,
    }

    webhook_template = load_json_file(os.path.join(here, "connector.webhook.json"), "webhook connector template")
    webhook_payload = render_template(webhook_template, replacements)

    result = upsert_connector(
        kibana_base,
        space,
        args.connector_id,
        webhook_payload,
        api_key,
        timeout,
        retries,
        args.dry_run,
        secrets,
        ssl_context,
    )
    print("webhook connector " + args.connector_id + ": " + result)

    if args.with_cases:
        if not cases_base:
            raise InstallError("--with-cases requires --cases-base-url or ONETRIAGE_ELASTIC_CASES_BASE_URL")
        cases_base = validate_url(cases_base, "cases adapter base URL", allow_http).rstrip("/")
        cases_replacements = dict(replacements)
        cases_replacements["__ONETRIAGE_CASES_BASE_URL__"] = cases_base
        cases_template = load_json_file(os.path.join(here, "connector.cases-webhook.json"), "cases webhook connector template")
        cases_payload = render_template(cases_template, cases_replacements)
        cases_result = upsert_connector(
            kibana_base,
            space,
            args.cases_connector_id,
            cases_payload,
            api_key,
            timeout,
            retries,
            args.dry_run,
            secrets,
            ssl_context,
        )
        print("cases webhook connector " + args.cases_connector_id + ": " + cases_result)

    if args.render_rule_action:
        write_rendered_rule_action(
            args.render_rule_action,
            os.path.join(here, "rule-action.example.json"),
            args.connector_id,
            installation_id,
        )
        print("rendered rule action example: " + args.render_rule_action)

    print("Next: attach connector id " + args.connector_id + " to chosen Elastic Security detection rules.")
    print("Rule-action attachment is environment-specific; see README.md and rule-action.example.json.")
    print("Secrets were not printed.")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except InstallError as exc:
        sys.stderr.write("install.py: " + str(exc) + "\n")
        sys.exit(1)
    except KeyboardInterrupt:
        sys.stderr.write("install.py: interrupted\n")
        sys.exit(130)
    except Exception as exc:
        sys.stderr.write("install.py: unexpected " + exc.__class__.__name__ + "; no secrets were printed\n")
        sys.exit(1)
