# Splunk `TA-1triage` app

`TA-1triage` is a real installable Splunk app containing a custom alert action. Splunk invokes `bin/triage_alert.py --execute`, passes a JSON payload on stdin, and the script posts one batched ingestion envelope to hosted 1triage:

```http
POST {base_url}/v1/ingest/splunk
Authorization: Bearer <tenant ingestion token>
```

The app uses only Python standard-library modules. It is also suitable as the forwarding half of a Splunk Enterprise Security adaptive-response-style integration because ES adaptive response builds on the same alert-action/common-action model, but ES-specific registration and UI behavior must still be tested in the target ES version.

## App layout

| Path | Purpose |
| --- | --- |
| `TA-1triage/bin/triage_alert.py` | Custom alert action script |
| `TA-1triage/bin/test_triage_alert.py` | Standard-library unit tests with fake stdin/network |
| `TA-1triage/default/app.conf` | Splunk app metadata |
| `TA-1triage/default/alert_actions.conf` | `[triage_alert]` custom action stanza, `payload_format=json`, `python.version=python3` |
| `TA-1triage/README/alert_actions.conf.spec` | Custom parameter specification |
| `TA-1triage/metadata/default.meta` | `[alert_actions] export = system` global export |
| `package.sh` | Builds a `.spl` gzipped tar package and refuses obvious embedded secrets |

## Install

Build a package:

```sh
cd plugins/splunk
./package.sh
```

Install `dist/TA-1triage-0.1.0.spl` through Splunk Web or copy `TA-1triage/` into `$SPLUNK_HOME/etc/apps/TA-1triage`, then restart Splunk Enterprise or perform the equivalent app/configuration reload for your deployment. For Splunk Cloud Platform, use the current app validation/installation process; this repository artifact has not been submitted to Splunkbase or AppInspect.

## Configure the action

The custom parameters are:

| Parameter | Required | Meaning |
| --- | --- | --- |
| `base_url` | yes, unless env fallback exists | Hosted 1triage base URL or full `/v1/ingest/splunk` URL |
| `tenant_token` | yes, unless env fallback exists | Per-tenant ingestion bearer token |
| `installation_id` | recommended | Stable identifier for this Splunk installation/customer tenant |
| `max_rows` | no | Maximum rows included in the single batched request, default 500 |
| `timeout_seconds` | no | HTTP timeout, default 10, clamped 1–30 |
| `retries` | no | Retry count for transient errors, default 1, clamped 0–2 |

Example `savedsearches.conf` fragment for a test alert (do not commit the populated token):

```ini
[1triage test alert]
search = index=_internal earliest=-5m | head 2
cron_schedule = */5 * * * *
enableSched = 1
counttype = always
relation =
quantity =
action.triage_alert = 1
action.triage_alert.param.base_url = https://1triage.example.com
action.triage_alert.param.tenant_token = REPLACE_WITH_TENANT_INGESTION_TOKEN
action.triage_alert.param.installation_id = splunk-prod-01
action.triage_alert.param.max_rows = 500
```

The equivalent values can be supplied through the alert action configuration surface in Splunk Web when custom action fields are available. This initial app does not yet ship a polished `default/data/ui/alerts/triage_alert.html` form; that UI hardening remains a packaging improvement. Configuration-file installation is fully supported by the custom alert action mechanism.

### Secret handling

No token is present in the app. Splunk custom alert action parameters are configuration values and may be visible to administrators who can read the relevant saved search/app configuration. Restrict configuration-file permissions and Splunk RBAC, use a least-privilege ingestion token, and rotate it if access is uncertain. Environment fallbacks `ONETRIAGE_BASE_URL` and `ONETRIAGE_TENANT_TOKEN` are also supported, but Splunk-controlled process environments may not reliably preserve arbitrary variables on every platform; native action parameters are the portable path.

The Splunk stdin payload contains a splunkd `session_key`. The script treats that as secret material and redacts it, along with token/password/secret-like keys, before including the control payload in the hosted envelope. It never logs or forwards either the Splunk session key or tenant token in plaintext.

## Payload behavior

The script:

1. requires `--execute`;
2. reads a bounded JSON stdin payload;
3. extracts `configuration` parameters;
4. reads `results_file` if present, accepting plain CSV or gzip-compressed CSV;
5. refuses symlinks, caps compressed/decompressed input sizes, caps field lengths, and handles empty/malformed files without tracebacks;
6. batches up to `max_rows` rows into one POST rather than one request per row;
7. preserves the sanitized Splunk payload plus result rows in a `1triage.ingest/v1` envelope;
8. uses timeouts and at most two retries for HTTP 429/5xx or transient network failures;
9. exits nonzero on configuration, input, or delivery failure.

Example envelope shape:

```json
{
  "schema": "1triage.ingest/v1",
  "siem": "splunk",
  "installation_id": "splunk-prod-01",
  "plugin": {"name": "1triage-splunk", "version": "0.1.0", "kind": "splunk-app"},
  "payload": {
    "splunk": {"session_key": "<redacted>", "configuration": {"tenant_token": "<redacted>"}},
    "results": {
      "rows": [{"host": "h1", "_row_number": 1}],
      "rows_included": 1,
      "rows_seen": 1,
      "truncated": false,
      "read_error": null
    }
  },
  "transport": {"mechanism": "splunk-custom-alert-action", "action": "triage_alert"}
}
```

## Exit codes

| Exit | Meaning |
| --- | --- |
| `0` | Hosted 1triage accepted the batch with a 2xx response |
| `2` | Missing `--execute`, token, or valid HTTPS endpoint |
| `3` | Empty/oversized/malformed stdin JSON |
| `4` | Network or non-2xx delivery failure after retry budget |

Missing or unreadable results files are reported inside the forwarded envelope (`read_error`) rather than crashing the alert action path. Missing stdin JSON is a nonzero failure because there is no trustworthy alert payload to forward.

## Test locally

```sh
cd plugins/splunk/TA-1triage/bin
python3 test_triage_alert.py
```

The tests use fake stdin and fake `urlopen` functions; no network or Splunk installation is required. They cover batching, gzip results, missing files, malformed stdin, retry behavior, row limits, empty files, and secret redaction.

## Splunk ES notes

Splunk Enterprise Security adaptive response actions are built around the alert-action/common-action model. This app therefore provides the right primitive, but the following remain environment-specific:

- ES adaptive-response registration/metadata and any ES-specific UI affordances;
- notable-event parameter conventions and writeback to notable events;
- AppInspect, Splunk Cloud vetting, Splunkbase packaging/signing, and version compatibility;
- deployment on clustered search heads through the correct deployer mechanism.

## Vendor references

- Configure app settings for custom alert actions: <https://dev.splunk.com/enterprise/docs/devtools/customalertactions/configappcaa>
- Write custom alert action scripts: <https://dev.splunk.com/enterprise/docs/devtools/customalertactions/writescriptcaa>
- Splunk Enterprise Security adaptive response framework: <https://dev.splunk.com/enterprise/docs/devtools/enterprisesecurity/adaptiveresponseframework>
