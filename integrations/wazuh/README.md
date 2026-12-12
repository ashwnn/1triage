# Wazuh integration

Wazuh forwards matching alerts through integratord to:

```http
POST /v1/ingest/wazuh
Authorization: Bearer <1triage-ingest-token>
Content-Type: application/json
```

The integration script normalizes the Wazuh alert into `1triage.ingest/v1` while preserving the original alert in `raw`.

> **Reference integration:** `plugins/wazuh/` (installer, `custom-1triage` envelope script, tests) is the integration validated end to end against a real Wazuh 4.14 manager in `deploy/wazuh-lab/` and documented in `docs/wazuh.md`. The `custom-1triage` in this directory is an older, client-side-normalizing variant kept for compatibility. Do not install both under the same name. Differences: it sends a canonical `1triage.ingest/v1` alert (`external_id`, `raw`, client-computed `severity` using the table below) instead of the plugin envelope, so its severities differ from the server-side Wazuh normalizer (which maps levels 3-4 low, 5-7 medium, 8-11 high, 12+ critical); it reads `TRIAGE_TIMEOUT_SECONDS`/`TRIAGE_RETRIES` from the environment (which integratord does not pass through); and it has no plain-HTTP guard. The write-back helper `wazuh_writeback.py` is independent of which forwarder you use.

## Contents

| Path | Purpose |
| --- | --- |
| `custom-1triage` | Dependency-free Python integration script invoked by Wazuh integratord |
| `ossec.conf.example.xml` | `<integration>` block for `/var/ossec/etc/ossec.conf` |
| `wazuh_writeback.py` | Writes `1triage.writeback/v1` to the Wazuh indexer as annotations or alert-document updates |
| `examples/wazuh-alert.json` | Realistic sample alert for local testing |

## Install the ingest integration

1. Confirm 1triage is reachable from the Wazuh manager:

   ```bash
   curl -fsS https://1triage.example.test/healthz
   curl -fsS https://1triage.example.test/readyz
   ```

2. Install the script on the Wazuh manager:

   ```bash
   sudo install -o root -g wazuh -m 0750 \
     integrations/wazuh/custom-1triage \
     /var/ossec/integrations/custom-1triage
   ```

3. Merge `ossec.conf.example.xml` into `/var/ossec/etc/ossec.conf` inside the existing `<ossec_config>` element. Replace:

   - `https://1triage.example.test` with your service URL
   - `REPLACE_WITH_INGEST_BEARER_TOKEN` with the ingest token for the `wazuh` source

   The script accepts either a base URL such as `https://1triage.example.test` or the full `.../v1/ingest/wazuh` endpoint in `<hook_url>`.

4. Restart the manager:

   ```bash
   sudo systemctl restart wazuh-manager
   ```

5. Start with a restrictive filter. The example uses `<level>7</level>`; add `rule_id`, `group`, or `event_location` filters while validating. Keep 1triage in shadow mode until the decision quality is measured.

## Payload mapping

The script maps common Wazuh fields as follows:

| Wazuh field | 1triage field |
| --- | --- |
| `timestamp` | `occurred_at` |
| `rule.id`, `rule.description`, `rule.groups` | `rule.id`, `rule.name`, `rule.tags` |
| `rule.level` | normalized `severity` (`13+` critical, `10-12` high, `7-9` medium, `4-6` low) |
| `agent.name` | `entities.hosts` |
| `data.srcip`, `data.dstip` | `entities.ips` |
| `data.user`, `data.dstuser`, `data.srcuser` | `entities.users` |
| `rule.mitre` | `rule.mitre` |
| complete alert object | `raw` |

Because many Wazuh alerts do not include a globally unique alert ID, the script derives a stable SHA-256 external ID from timestamp, rule, agent, location, and full log when no explicit ID exists. This supports deduplication without maintaining local state.

## Write-back to the Wazuh indexer

`wazuh_writeback.py` consumes a `1triage.writeback/v1` JSON object and supports two modes:

- `annotation` (default): idempotently writes a document to `wazuh-1triage-annotations`
- `update`: adds a `triage` object to an existing alert document when `siem.alert_index` and `siem.alert_id` are known
- `both`: performs both operations

Dry run:

```bash
python3 integrations/wazuh/wazuh_writeback.py \
  --input writeback.json \
  --indexer-url https://wazuh-indexer.example.test:9200 \
  --dry-run
```

Write annotations:

```bash
export WAZUH_INDEXER_BEARER_TOKEN='<indexer-bearer-token>'
python3 integrations/wazuh/wazuh_writeback.py \
  --input writeback.json \
  --mode annotation \
  --indexer-url https://wazuh-indexer.example.test:9200
```

Create the annotation index explicitly if your indexer does not allow automatic index creation:

```bash
curl -fsS -X PUT 'https://wazuh-indexer.example.test:9200/wazuh-1triage-annotations' \
  -H 'Authorization: Bearer <indexer-bearer-token>' \
  -H 'Content-Type: application/json' \
  --data '{
    "settings": {"number_of_shards": 1, "number_of_replicas": 1},
    "mappings": {
      "dynamic": true,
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

Optional environment variables:

| Variable | Default | Purpose |
| --- | --- | --- |
| `WAZUH_INDEXER_BEARER_TOKEN` | none | Bearer token used for indexer writes |
| `WAZUH_INDEXER_ANNOTATION_INDEX` | `wazuh-1triage-annotations` | Annotation index name |
| `WAZUH_INDEXER_TIMEOUT_SECONDS` | `10` | HTTP timeout |
| `WAZUH_INDEXER_RETRIES` | `2` | Retry count for 429/5xx |
| `WAZUH_INDEXER_CA_BUNDLE` | system trust | CA bundle for private TLS |
| `WAZUH_INDEXER_VERIFY_TLS` | `true` | Set `false` only for disposable labs |

## Validation notes

- Tested shape target: Wazuh 4.x integratord with `<alert_format>json</alert_format>`. Wazuh passes the alert file as `argv[1]`, `<api_key>` as `argv[2]`, and `<hook_url>` as `argv[3]`; later versions may pass additional arguments, which this script ignores.
- Wazuh indexer versions are OpenSearch-derived. Default Wazuh deployments often configure the indexer with internal basic-auth users rather than JWT bearer authentication. The write-back helper and examples intentionally use bearer authentication; validate that your indexer security plugin or reverse proxy accepts it. If not, place a small identity-aware proxy in front of the indexer or adapt the helper locally. Do not put credentials in command-line arguments.
- Alert document IDs are not present in every Wazuh alert JSON payload. Use annotation mode unless your ingest pipeline captures both `siem.alert_index` and `siem.alert_id`.
- The exact index API is OpenSearch-compatible. Index templates, ISM policies, field limits, and `action.auto_create_index` are site-specific.
- Wazuh integratord does not provide a rich delivery queue. The script performs bounded retries, but 1triage should still treat ingest as at-least-once and deduplicate by `external_id`.
