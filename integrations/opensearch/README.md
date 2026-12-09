# OpenSearch Security Analytics integration

The concise push path uses an OpenSearch Notifications custom webhook channel pointed at:

```http
POST /v1/ingest/opensearch
Authorization: Bearer <1triage-ingest-token>
Content-Type: application/json
```

Because Security Analytics notification templates do not consistently expose full finding documents across OpenSearch versions, the included tested path is an Alerting monitor over Security Analytics findings indices. It forwards stable alert/finding metadata to the source-specific ingest adapter.

## Contents

| Path | Purpose |
| --- | --- |
| `notification-channel.json` | Notifications API body for the `1triage-ingest` webhook channel |
| `findings-monitor.example.json` | Disabled example query-level monitor over `.opensearch-sap-windows-findings*` |
| `writeback-index-document.example.json` | Example document for write-back into a `1triage-writebacks` index |

## Setup

1. Verify 1triage:

   ```bash
   curl -fsS https://1triage.example.test/healthz
   curl -fsS https://1triage.example.test/readyz
   ```

2. Create the notification channel. Replace the placeholder token in a temporary copy first:

   ```bash
   curl -fsS -X POST 'https://opensearch.example.test:9200/_plugins/_notifications/configs' \
     -H 'Authorization: Bearer <opensearch-api-token>' \
     -H 'Content-Type: application/json' \
     --data @integrations/opensearch/notification-channel.json
   ```

   The channel is explicitly named `1triage-ingest`, matching `destination_id` in the monitor example.

3. Adapt `findings-monitor.example.json`:

   - Pick the correct log type index pattern. Security Analytics uses `.opensearch-sap-<logType>-findings*`; the example uses `windows`.
   - Check the timestamp field in a real finding document. Most deployments use `timestamp`, but mappings differ by version and log type.
   - Keep `enabled: false` until the query returns only the intended new findings.
   - Create it with:

     ```bash
     curl -fsS -X POST 'https://opensearch.example.test:9200/_plugins/_alerting/monitors' \
       -H 'Authorization: Bearer <opensearch-api-token>' \
       -H 'Content-Type: application/json' \
       --data @integrations/opensearch/findings-monitor.example.json
     ```

4. Inspect one rendered webhook payload at 1triage before enabling additional monitors. Then set `enabled` to `true`.

## Payload shape

The source-specific endpoint receives the detector/trigger shape expected by the current 1triage OpenSearch normalizer, for example:

```json
{
  "detector": {"id": "monitor-001", "name": "1triage - forward Security Analytics findings"},
  "trigger": {"id": "trigger-001", "name": "Security Analytics finding observed", "severity": "2"},
  "period_start": "...",
  "period_end": "...",
  "findings": [
    {"id": "finding-001", "timestamp": "...", "queries": [], "document": {}, "index": ".opensearch-sap-windows-findings-..."}
  ]
}
```

The adapter accepts sparse findings and uses monitor/trigger metadata for rule and severity mapping. This is intentional: Mustache cannot reliably serialize arbitrary result objects as valid JSON across OpenSearch versions. Correlate the finding ID back in OpenSearch Dashboards for full raw detail.

## Write-back

Use an index-write sink for write-back. A concrete document shape is in `writeback-index-document.example.json`.

Create the destination index if auto-create is disabled:

```bash
curl -fsS -X PUT 'https://opensearch.example.test:9200/1triage-writebacks' \
  -H 'Authorization: Bearer <opensearch-api-token>' \
  -H 'Content-Type: application/json' \
  --data '{
    "settings": {"number_of_shards": 1, "number_of_replicas": 1},
    "mappings": {
      "properties": {
        "@timestamp": {"type": "date"},
        "case_id": {"type": "keyword"},
        "source": {"type": "keyword"},
        "alert_external_id": {"type": "keyword"},
        "triage": {"type": "object", "dynamic": true}
      }
    }
  }'
```

Write one annotation idempotently with a deterministic ID derived by the write-back implementation:

```bash
curl -fsS -X PUT 'https://opensearch.example.test:9200/1triage-writebacks/_doc/1triage-<stable-id>' \
  -H 'Authorization: Bearer <opensearch-api-token>' \
  -H 'Content-Type: application/json' \
  --data @integrations/opensearch/writeback-index-document.example.json
```

## Validation notes

- Notifications channel schema validated against the OpenSearch Notifications API (`POST /_plugins/_notifications/configs`) using `config_type: webhook`, `webhook.url`, `webhook.method`, and `webhook.header_params`.
- Alerting action schemas have used both `destination_id` and `channel_id` in different OpenSearch generations. The example uses `destination_id`, which remains common in 2.x/3.x API examples. Check the action object produced by one UI-created monitor on your exact version and mirror that key if necessary.
- Hidden Security Analytics indices and wildcard expansion are permission- and version-dependent. If `.opensearch-sap-windows-findings*` returns no hits in the monitor input, use the exact findings index or grant the monitor role `read` and `view_index_metadata` on `.opensearch-sap-*` indices.
- Native Security Analytics detector notifications are simpler to configure but can expose only sparse trigger metadata; full findings in `ctx.results` have historically been version-dependent. The monitor-over-findings path is therefore the more testable integration path.
- OpenSearch security defaults often use internal users/basic authentication rather than bearer JWT. Examples use bearer consistently; validate against your security plugin or identity-aware proxy and adapt the Authorization scheme locally if needed.
- Never send a notification template containing unescaped raw hit objects without testing. Mustache object serialization is not guaranteed to produce valid JSON.
