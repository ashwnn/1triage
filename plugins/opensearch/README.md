# OpenSearch Security Analytics artifacts for 1triage

OpenSearch Security Analytics does not require a conventional installed plugin for this forwarding path. The native mechanism is a Notifications **webhook channel** attached to detector trigger actions.

```text
Security Analytics detector trigger
  → OpenSearch Notifications webhook channel
  → POST {base_url}/v1/ingest/opensearch
  → hosted 1triage
```

## Files

| Path | Purpose |
| --- | --- |
| `install.py` | Standard-library installer for the notification channel |
| `channel.json` | `POST /_plugins/_notifications/configs` template |
| `detector-action-template.json` | Trigger action fragment with a Mustache JSON message template |
| `plugin.yaml` | Machine-readable artifact metadata |

## Install the channel

```sh
export OPENSEARCH_URL="https://opensearch.example.com"
export OPENSEARCH_USERNAME="<user>"
export OPENSEARCH_PASSWORD="<password>"
export ONETRIAGE_BASE_URL="https://1triage.example.com"
export ONETRIAGE_TENANT_TOKEN="<tenant ingestion token>"

python3 plugins/opensearch/install.py --channel-id 1triage-webhook
```

`OPENSEARCH_BEARER_TOKEN` can be used instead of username/password where the deployment supports bearer authentication. `--dry-run` prints a redacted channel payload without calling OpenSearch. The installer uses `POST /_plugins/_notifications/configs` for a new fixed channel id, or `GET` plus `PUT /_plugins/_notifications/configs/{id}` for an update. It has timeouts, a small retry budget, redacted errors, and nonzero failure exits.

OpenSearch webhook channel headers are connector configuration. Treat the ingestion token as visible to administrators who can read notification configuration; use a least-privilege token and restrict security plugin permissions. If `notification.core.http.host_deny_list` blocks private or link-local destinations, use a properly routed hosted endpoint rather than weakening the deny list.

## Attach to detector triggers

Detector/rule selection is environment-specific, so the installer intentionally does not rewrite detectors. Merge `detector-action-template.json` into selected detector trigger `actions` arrays after replacing:

- `__CHANNEL_ID__` with `1triage-webhook` or your chosen channel id;
- `__INSTALLATION_ID__` with a stable installation identifier.

The action uses Mustache templates and posts a JSON-encoded `1triage.ingest/v1` envelope containing available detector/trigger context. OpenSearch Security Analytics does not expose the same rich `ctx.results` document model as general Alerting monitors in every version; validate exactly which `ctx.*` values are populated in your version. Empty values remain JSON strings and do not break the envelope.

The template enables a ten-minute notification throttle as a starting point. Tune throttling and trigger severity/rule filters before production rollout.

## Validation and limitations

```sh
python3 -m py_compile plugins/opensearch/install.py
python3 -m json.tool plugins/opensearch/channel.json >/dev/null
python3 -m json.tool plugins/opensearch/detector-action-template.json >/dev/null
python3 plugins/opensearch/install.py --dry-run \
  --opensearch-url https://opensearch.example.com \
  --username example --password example \
  --base-url https://1triage.example.com \
  --token example
```

Remaining environment-specific work: OpenSearch security permissions, notification host allow/deny behavior, detector schema differences across versions, writeback index mappings, and end-to-end detector tests. Writeback is expected to use a dedicated `1triage-*` index or document update adapter; it is not implemented by the notification channel.

## Vendor references

- OpenSearch Notifications API: <https://docs.opensearch.org/latest/observing-your-data/notifications/api/>
- Creating Security Analytics detectors: <https://docs.opensearch.org/latest/security-analytics/sec-analytics-config/detectors-config/>
- Security Analytics detector API: <https://docs.opensearch.org/latest/security-analytics/api-tools/detector-api/>
