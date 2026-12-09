# Wazuh custom integration for 1triage

This artifact is a Wazuh-native **custom integration script**. It is installed as `/var/ossec/integrations/custom-1triage` and configured through Wazuh's documented `<integration>` mechanism. It forwards JSON alert files to hosted 1triage at:

```http
POST {base_url}/v1/ingest/wazuh
Authorization: Bearer <tenant ingestion token>
```

It uses only the Python standard library and does not require a virtualenv or third-party package installation on the Wazuh manager.

## Files

| Path | Purpose |
| --- | --- |
| `bin/custom-1triage` | Integration script copied to the Wazuh manager |
| `install.sh` | Root installer that copies the script and writes a local config/snippet |
| `ossec.conf.example` | Annotated integration stanza with placeholders |
| `test_custom_1triage.py` | Standard-library unit tests with network access stubbed |
| `plugin.yaml` | Machine-readable artifact metadata |

## Install

Interactive install on the Wazuh manager:

```sh
cd plugins/wazuh
sudo ./install.sh
```

Non-interactive install:

```sh
sudo env \
  ONETRIAGE_BASE_URL="https://1triage.example.com" \
  ONETRIAGE_TENANT_TOKEN="<tenant ingestion token>" \
  ONETRIAGE_INSTALLATION_ID="wazuh-prod-01" \
  ./install.sh --non-interactive
```

The installer:

1. Copies `bin/custom-1triage` to `$WAZUH_HOME/integrations/custom-1triage`.
2. Uses mode `750` and group `wazuh` when present, falling back to `ossec` for older installs.
3. Writes `$WAZUH_HOME/etc/1triage-integration.json` with the endpoint and installation id.
4. Writes `$WAZUH_HOME/etc/1triage-integration.snippet.xml` containing the token-bearing `<integration>` block, mode `640`.
5. Does **not** rewrite `ossec.conf` automatically and does **not** print the token.

Merge the generated snippet into the active manager `ossec.conf`, validate configuration using the Wazuh version's normal validation tooling, and restart `wazuh-manager` (or pass `--restart`).

## Configuration contract

Wazuh invokes the script using the documented argv shape:

```text
custom-1triage <alert-file> <api-key> <hook-url> [debug]
```

The script interprets those arguments as:

| Argument | Meaning |
| --- | --- |
| `<alert-file>` | JSON alert file written by Wazuh |
| `<api-key>` | 1triage tenant ingestion token |
| `<hook-url>` | Hosted 1triage base URL or full `/v1/ingest/wazuh` URL |
| `[debug]` | Optional truthy value such as `1`, `true`, or `--debug` |

A minimal `ossec.conf` block is in `ossec.conf.example`:

```xml
<integration>
  <name>custom-1triage</name>
  <hook_url>https://1triage.example.com/v1/ingest/wazuh</hook_url>
  <api_key>REPLACE_WITH_TENANT_INGESTION_TOKEN</api_key>
  <alert_format>json</alert_format>
</integration>
```

Optional Wazuh filters (`<level>`, `<rule_id>`, `<group>`) can reduce which alerts invoke the integration.

### Environment and sidecar fallback

The primary configuration source is the Wazuh integration stanza. For tests or unusual deployments the script also reads:

| Variable | Purpose |
| --- | --- |
| `ONETRIAGE_BASE_URL` | Fallback base/full ingestion URL |
| `ONETRIAGE_TENANT_TOKEN` | Fallback token if Wazuh passed an empty API key |
| `ONETRIAGE_INSTALLATION_ID` | Stable installation identifier added to the envelope |
| `ONETRIAGE_TENANT_ID` | Optional tenant identifier if the hosted service uses externally visible tenant ids |
| `ONETRIAGE_TIMEOUT_SECONDS` | HTTP timeout, default `8`, clamped to 1–30 seconds |
| `ONETRIAGE_RETRIES` | Retry count, default `1`, clamped to 0–2 |
| `ONETRIAGE_WAZUH_CONFIG` | Sidecar config path, default `/var/ossec/etc/1triage-integration.json` |
| `ONETRIAGE_ALLOW_INSECURE_HTTP` | Set to `1` only for non-localhost test endpoints; HTTPS is otherwise required |

The sidecar is JSON and may contain `endpoint`, `installation_id`, `tenant_id`, and optionally `tenant_token` for local testing. If a token is placed there, it must remain root-readable only. The generated sidecar does not include the token because Wazuh already passes it as `<api_key>`.

## Payload sent to 1triage

The POST body is a compact envelope preserving the original alert JSON:

```json
{
  "schema": "1triage.ingest/v1",
  "siem": "wazuh",
  "sent_at": "2026-01-01T00:00:00Z",
  "installation_id": "wazuh-prod-01",
  "plugin": {
    "name": "1triage-wazuh",
    "version": "0.1.0",
    "kind": "integration-script"
  },
  "payload": {
    "alert": {"rule": {"id": "5710"}},
    "alert_sha256": "...",
    "bytes_read": 1234,
    "truncated": false
  },
  "transport": {
    "mechanism": "wazuh-custom-integration",
    "alert_format": "json",
    "parse_error": null
  }
}
```

Empty or malformed alert files are not allowed to crash the manager integration path. They are wrapped with `parse_error` and a bounded raw excerpt, then forwarded when possible so the hosted service can record ingestion-edge failures. Alert files larger than 4 MiB are truncated and marked `truncated: true`.

## Failure behavior and exit codes

The script catches expected operational failures instead of emitting tracebacks:

| Exit | Meaning |
| --- | --- |
| `0` | Envelope accepted by hosted 1triage with a 2xx response |
| `2` | Missing/invalid arguments, endpoint, or token |
| `3` | Alert file missing or unreadable |
| `4` | Network, timeout, or non-2xx delivery failure after the small retry budget |

HTTP 429 and 5xx responses or transient network errors are retried once by default. The token is never printed, even in debug mode. URLs are logged without query strings.

## Test without Wazuh

Run the standard-library tests:

```sh
python3 plugins/wazuh/test_custom_1triage.py
```

The tests use a fake `urlopen` implementation and do not contact the network.

A manual local smoke test can use any localhost HTTP receiver:

```sh
printf '%s\n' '{"rule":{"id":"1002"},"agent":{"name":"demo"}}' >/tmp/alert.json
ONETRIAGE_ALLOW_INSECURE_HTTP=1 \
  /var/ossec/integrations/custom-1triage \
  /tmp/alert.json test-token http://127.0.0.1:8080 1
```

Use real tenant tokens only in the target deployment environment.

## Vendor references

- Wazuh external API integration documentation: <https://documentation.wazuh.com/current/user-manual/manager/integration-with-external-apis.html>
- Wazuh `ossec.conf` integration reference: <https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/integration.html>
