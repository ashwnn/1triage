# Elastic Security integration

Elastic Security detection rules forward alerts to 1triage through a Kibana webhook connector:

```http
POST /v1/ingest/elastic
Authorization: Bearer <1triage-ingest-token>
Content-Type: application/json
```

Write-back can create annotation documents in Elasticsearch and user comments on Elastic Security cases.

## Contents

| Path | Purpose |
| --- | --- |
| `connector-webhook.json` | Kibana Actions API body for a `.webhook` connector using an encrypted `Authorization` header |
| `rule-action.snippet.json` | Detection-rule action object that posts a `1triage.ingest/v1` envelope |
| `examples/detection-rule-with-action.json` | Complete disabled example rule showing where the action belongs |
| `elastic_writeback.py` | Helper for annotation-index writes and case comments |

## Create the webhook connector

Prerequisites:

- Kibana can reach the 1triage HTTPS endpoint.
- The host is permitted by `xpack.actions.allowedHosts` if you restrict connector destinations.
- Kibana supports encrypted webhook secret headers (Elastic Stack 9.2+). For older versions, use the connector's OAuth client-credentials mode or put a reverse proxy with bearer injection in front of 1triage; do not place the token in plain `config.headers`.

Create a connector with the API:

```bash
export KIBANA_URL='https://kibana.example.test'
export KIBANA_TOKEN='<kibana-api-or-bearer-token>'

curl -fsS -X POST "$KIBANA_URL/api/actions/connector/1triage-webhook" \
  -H "Authorization: Bearer $KIBANA_TOKEN" \
  -H 'kbn-xsrf: true' \
  -H 'Content-Type: application/json' \
  --data @integrations/elastic/connector-webhook.json
```

Before running the command, replace `REPLACE_WITH_INGEST_BEARER_TOKEN` inside a temporary copy of `connector-webhook.json`; do not write the real token back to this repository. Record the connector ID. If you use the fixed path shown above, the ID is `1triage-webhook`.

Test the connector from Kibana or with the Actions execute API. Also verify the service directly:

```bash
curl -fsS https://1triage.example.test/healthz
curl -fsS https://1triage.example.test/readyz
```

## Attach the rule action

`rule-action.snippet.json` is the object to add to a detection rule's `actions` array. Replace `REPLACE_WITH_CONNECTOR_ID` with the connector ID.

A complete but deliberately disabled create-rule example is provided:

```bash
jq '.actions[0].id = "1triage-webhook"' \
  integrations/elastic/examples/detection-rule-with-action.json \
  > /tmp/1triage-detection-rule.json

curl -fsS -X POST "$KIBANA_URL/api/detection_engine/rules" \
  -H "Authorization: Bearer $KIBANA_TOKEN" \
  -H 'kbn-xsrf: true' \
  -H 'Content-Type: application/json' \
  --data @/tmp/1triage-detection-rule.json
```

The example query (`user.name: *`) is only wiring documentation. Replace it with a production detection, or copy the `actions` object onto an existing high-fidelity rule. When updating an existing rule through `PUT /api/detection_engine/rules`, remember that unspecified fields are deleted; GET the full rule first and send the complete replacement body.

The action uses per-alert frequency (`summary: false`, `notifyWhen: onActiveAlert`) so each alert has a stable `alert.id`. It sends this envelope:

```json
{
  "schema": "1triage.ingest/v1",
  "source": "elastic",
  "external_id": "<alert-id>",
  "occurred_at": "<action-time>",
  "title": "<rule-name>",
  "severity": "<rule-severity>",
  "entities": {},
  "raw": {
    "context": {"...": "Kibana action context"},
    "alert": {"...": "per-alert fields"},
    "rule": {"...": "rule fields"}
  }
}
```

Entity extraction is performed by the 1triage Elastic adapter because the alert fields depend on the source event and rule type.

## Write-back

`elastic_writeback.py` consumes `1triage.writeback/v1` and supports:

- `annotation`: write an idempotent document to `1triage-writebacks`
- `case-comment`: add a Markdown user comment to an Elastic Security case when `siem.case_id` is available
- `both` (default): write the annotation and add a case comment if a case ID is present

Dry run:

```bash
python3 integrations/elastic/elastic_writeback.py \
  --input writeback.json \
  --elasticsearch-url https://es.example.test:9200 \
  --kibana-url https://kibana.example.test \
  --dry-run
```

Write annotations and comments:

```bash
export ELASTIC_BEARER_TOKEN='<elastic-bearer-or-token-value>'

python3 integrations/elastic/elastic_writeback.py \
  --input writeback.json \
  --mode both \
  --elasticsearch-url https://es.example.test:9200 \
  --kibana-url https://kibana.example.test \
  --kibana-space default
```

Create the annotation index explicitly if auto-create is restricted:

```bash
curl -fsS -X PUT 'https://es.example.test:9200/1triage-writebacks' \
  -H 'Authorization: Bearer <elastic-bearer-or-token-value>' \
  -H 'Content-Type: application/json' \
  --data '{
    "settings": {"number_of_shards": 1, "number_of_replicas": 1},
    "mappings": {
      "dynamic": true,
      "properties": {
        "@timestamp": {"type": "date"},
        "case_id": {"type": "keyword"},
        "alert_external_id": {"type": "keyword"},
        "writeback_id": {"type": "keyword"}
      }
    }
  }'
```

The case comment includes a stable `1triage-id:<digest>` marker. Before posting, the helper searches recent comments for that marker so retries do not duplicate comments. The marker is not analyst-facing content and does not contain secrets.

Useful environment variables:

| Variable | Default | Purpose |
| --- | --- | --- |
| `ELASTIC_BEARER_TOKEN` | none | Shared token value if separate tokens are not set |
| `ELASTICSEARCH_BEARER_TOKEN` | shared | Token for Elasticsearch writes |
| `KIBANA_BEARER_TOKEN` | shared | Token for Kibana case comments |
| `ELASTIC_AUTH_SCHEME` | `Bearer` | Authorization scheme; set `ApiKey` for native Elastic API keys |
| `ELASTICSEARCH_AUTH_SCHEME` | shared scheme | Override scheme for Elasticsearch |
| `KIBANA_AUTH_SCHEME` | shared scheme | Override scheme for Kibana |
| `ELASTIC_ANNOTATION_INDEX` | `1triage-writebacks` | Annotation index |
| `KIBANA_SPACE` | `default` | Kibana space for cases |
| `*_CA_BUNDLE`, `*_VERIFY_TLS` | system trust / true | TLS controls for lab or private-CA deployments |

## Validation notes

- Connector shape validated against current Kibana `.webhook` connector documentation. Encrypted `secrets.secretHeaders` requires a Kibana version that includes the encrypted-header feature (9.2 or later). Older versions do not encrypt arbitrary config headers.
- Detection rule action frequency keys appear as `notifyWhen` in the Detection Engine API. Kibana classic alerting APIs sometimes render snake_case (`notify_when`) in responses; do not rewrite them blindly when round-tripping rules.
- The action body uses triple-brace Mustache variables (`{{{context}}}`, `{{{alert}}}`, `{{{rule}}}`) so JSON objects are inserted without string escaping. Validate one real firing in a test space. If your Kibana version renders a variable as text rather than JSON, remove that member and rely on `context`.
- Native Elastic APIs commonly expect `Authorization: ApiKey ...`, while the examples use bearer for consistency. The helper supports `ELASTIC_AUTH_SCHEME=ApiKey` without code changes. If you use an identity-aware proxy or JWT realm, bearer may already be correct.
- Case comments require Cases feature privilege for the case owner. This helper uses owner `securitySolution`.
- Direct mutation of `.alerts-security.alerts-*` documents is intentionally not the default; use case comments and the annotation index unless you have tested alert-document updates for your exact Elastic version.
