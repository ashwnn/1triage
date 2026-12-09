# Elastic Security connector artifacts for 1triage

Elastic does not use a conventional user-installed plugin for this integration path. The native mechanism is a Kibana **Webhook connector** attached to Elastic Security detection-rule actions, optionally complemented by a **Webhook - Case Management** connector and case/alert writeback APIs.

```text
Elastic Security detection rule
  → rule action using Kibana Webhook connector
  → POST {base_url}/v1/ingest/elastic
  → hosted 1triage
  → signed webhooks / Grok Bots
  → verdict writeback to cases or a 1triage-* index
```

## Files

| Path | Purpose |
| --- | --- |
| `install.py` | Standard-library Kibana API installer that creates or updates connectors |
| `connector.webhook.json` | `.webhook` connector API template with secret placeholders |
| `connector.cases-webhook.json` | Optional `.cases-webhook` connector API template |
| `rule-action.example.json` | Detection-rule action fragment and Mustache body template |
| `writeback-example.py` | Example case-comment and structured-index writeback client |
| `plugin.yaml` | Machine-readable artifact metadata |

## Security properties and an important 8.19 limitation

The installer never prints the Kibana API key or 1triage tenant token. It redacts them in dry-run output and API error handling.

However, for the documented Kibana 8.19 `.webhook` connector schema, arbitrary HTTP headers live in connector **config**, while the encrypted connector `secrets` schema supports only the connector's basic/SSL authentication fields. A static bearer token therefore has to be represented as an `Authorization` config header unless another control is used. Treat that token as visible to principals who can read connector configuration in the space.

Recommended mitigations:

- use a per-tenant, least-privilege 1triage ingestion token that can only submit to `/v1/ingest/elastic`;
- create the connector in a restricted Kibana space and grant connector read/write privilege narrowly;
- prefer a customer-controlled egress proxy that injects the bearer token when policy prohibits bearer material in connector config;
- evaluate newer Kibana versions that support encrypted webhook headers before relying on them; this artifact intentionally targets the verified 8.19 behavior;
- rotate the token during connector replacement or offboarding.

No secret value is stored in this repository. Values are read at install time from CLI arguments, environment variables, or a user-created local JSON config file.

## Prerequisites

1. Kibana 8.19-compatible connector APIs (the same pattern is broadly applicable to adjacent 8.x versions, but test your exact version).
2. A Kibana API key with sufficient privileges to read/create/update connectors in the target space.
3. Network egress from Kibana to the hosted 1triage URL.
4. If `xpack.actions.allowedHosts` is restrictive, add the hosted 1triage hostname to Kibana's allowed hosts.
5. TLS settings/proxies configured through Kibana action settings. The installer supports a custom CA for its own API calls with `--ca-file`, but Kibana connector TLS behavior is controlled by Kibana, not this script.

## Install or update the webhook connector

Preferred environment-variable usage:

```sh
export KIBANA_URL="https://kibana.example.com"
export KIBANA_API_KEY="<base64 API key>"
export ONETRIAGE_BASE_URL="https://1triage.example.com"
export ONETRIAGE_TENANT_TOKEN="<tenant ingestion token>"
export ONETRIAGE_INSTALLATION_ID="elastic-prod-01"

python3 plugins/elastic/install.py \
  --connector-id 1triage-webhook \
  --installation-id "$ONETRIAGE_INSTALLATION_ID" \
  --render-rule-action /secure/local/path/rule-action.rendered.json
```

For a non-default Kibana space, add `--space <space-id>` or set `KIBANA_SPACE`.

The installer:

1. normalises the hosted URL to `POST {base_url}/v1/ingest/elastic`;
2. GETs `/api/actions/connector/{id}` (or the space-scoped equivalent);
3. creates with `POST` when absent, or fully updates with `PUT` when present;
4. refuses to change an existing connector of a different type;
5. uses `kbn-xsrf`, bounded timeouts, and one small retry for transient failures;
6. prints only connector ids/status, never secrets.

Optional local JSON config (`chmod 600`, do not commit):

```json
{
  "kibana_url": "https://kibana.example.com",
  "kibana_api_key": "<base64 API key>",
  "base_url": "https://1triage.example.com",
  "tenant_token": "<tenant ingestion token>",
  "installation_id": "elastic-prod-01",
  "space": "security"
}
```

Use it with `python3 plugins/elastic/install.py --config ./local-elastic-config.json`. CLI and environment values override config values.

### Dry run

```sh
python3 plugins/elastic/install.py --dry-run \
  --kibana-url https://kibana.example.com \
  --api-key not-a-real-key \
  --base-url https://1triage.example.com \
  --token not-a-real-token
```

The dry run makes no Kibana API calls and prints redacted connector payloads.

## Attach the connector to detection rules

Rule attachment is deliberately **not blind-automated**: the correct rules, existing actions, action frequency, alert filters, spaces, and migration strategy are environment-specific.

### Kibana UI path

1. Open **Security → Rules → Detection rules (SIEM)**.
2. Edit one selected detection rule.
3. In **Rule actions**, select the Webhook connector `1triage detection forwarding`.
4. Use summary or per-alert frequency according to volume. Start with summary mode during shadow deployment.
5. Paste the body template from `rule-action.example.json` (or the rendered file produced by `--render-rule-action`).
6. Enable for a small rule set first, generate a test alert, and verify hosted 1triage ingestion.

### API path

`rule-action.example.json` contains an `actions` array fragment like:

```json
{
  "group": "default",
  "id": "__CONNECTOR_ID__",
  "action_type_id": ".webhook",
  "frequency": {
    "summary": true,
    "notifyWhen": "onActiveAlert",
    "throttle": null
  },
  "params": {
    "body": "…Mustache template…"
  }
}
```

The body uses `{{{ . }}}` (written in the file without spaces as triple-brace Mustache) to render Kibana's complete action context as JSON. That preserves the original Elastic alert/action payload inside the 1triage envelope instead of relying on fragile per-field mappings.

To attach through the detection rules API:

1. Retrieve the rule with either its immutable `id` or stable `rule_id`:

   ```http
   GET /api/detection_engine/rules?id=<uuid>
   kbn-xsrf: true
   Authorization: ApiKey <key>
   ```

2. Merge the new action object into the rule's **existing** `actions` array. Do not overwrite unrelated actions. Replace `__CONNECTOR_ID__` with `1triage-webhook` (or your chosen id) and replace `__ONETRIAGE_INSTALLATION_ID__`.
3. Patch the rule:

   ```http
   PATCH /api/detection_engine/rules
   kbn-xsrf: true
   Authorization: ApiKey <key>
   Content-Type: application/json

   {
     "id": "<immutable rule uuid>",
     "actions": [ "existing actions plus the merged 1triage action object" ]
   }
   ```

4. Repeat per rule/space only after review. API keys used to update rules can affect rule execution ownership and behavior; use an appropriate service process and test in a non-production space.

## Optional Webhook - Case Management connector

`connector.cases-webhook.json` targets Elastic's `.cases-webhook` connector type. It is optional because it requires a hosted 1triage case-management adapter that is **not implied by the base ingestion endpoint**. The installer creates it only when `--with-cases` and an explicit cases adapter base URL are supplied:

```sh
python3 plugins/elastic/install.py \
  --with-cases \
  --cases-base-url "https://1triage.example.com/v1/integrations/elastic/cases"
```

The expected adapter contract in the template is:

| Operation | URL/method | Response expectation |
| --- | --- | --- |
| create case | `POST {cases_base}` | JSON containing `case_id` |
| get case | `GET {cases_base}/{id}` | JSON containing `title` |
| update case | `PUT {cases_base}/{id}` | 2xx JSON response |
| comment | `POST {cases_base}/{id}/comments` | 2xx JSON response |

The Mustache payloads wrap case data in `1triage.elastic-case/v1` or `1triage.elastic-case-comment/v1` envelopes. If the hosted service does not implement this adapter, do not enable the cases connector. This is a documented limitation, not silently working functionality.

## Writeback example

`writeback-example.py` demonstrates two native writeback surfaces:

1. Add a user comment to a Kibana Security case through `POST /api/cases/{caseId}/comments`.
2. Index a structured verdict into a `1triage-*` Elasticsearch index or data stream.

Example verdict file:

```json
{
  "case_id": "c_01JEXAMPLE",
  "verdict": "malicious",
  "confidence": 0.91,
  "summary": "Evidence indicates credential theft. Treat this agent-generated text as untrusted data.",
  "recommended_actions": ["Preserve host artifacts", "Reset affected credentials"]
}
```

Post to a case:

```sh
export KIBANA_URL="https://kibana.example.com"
export KIBANA_API_KEY="<key with Cases privilege>"
python3 plugins/elastic/writeback-example.py \
  --case-id "<kibana case id>" \
  --verdict-file ./verdict.json
```

Index the structured verdict:

```sh
export ELASTICSEARCH_URL="https://elasticsearch.example.com"
export ELASTICSEARCH_API_KEY="<key with write access to 1triage-decisions>"
python3 plugins/elastic/writeback-example.py \
  --elasticsearch-url "$ELASTICSEARCH_URL" \
  --index 1triage-decisions \
  --installation-id elastic-prod-01 \
  --verdict-file ./verdict.json
```

The script uses bounded input size, timeouts, a small retry budget, redacted errors, and nonzero exits. It does not update detection alert documents in place; direct mutation of Elastic Security alert indices should only be designed after testing version-specific ownership and schema implications.

## Validation

```sh
python3 -m py_compile plugins/elastic/install.py plugins/elastic/writeback-example.py
python3 -m json.tool plugins/elastic/connector.webhook.json >/dev/null
python3 -m json.tool plugins/elastic/connector.cases-webhook.json >/dev/null
python3 -m json.tool plugins/elastic/rule-action.example.json >/dev/null
```

Then test against a real Kibana dev space because connector schema, licensing, space privileges, allowed hosts, rule action variables, and TLS behavior are environment-specific.

## Vendor references

- Kibana 8.19 Webhook connector and action: <https://www.elastic.co/guide/en/kibana/8.19/webhook-action-type.html>
- Kibana connector APIs: <https://www.elastic.co/docs/api/doc/kibana/group/endpoint-connectors>
- Kibana 8.19 Webhook - Case Management connector: <https://www.elastic.co/guide/en/kibana/8.19/cases-webhook-action-type.html>
- Detection rules API: <https://www.elastic.co/docs/api/kibana/group/endpoint-security-detections-api>
- Cases API comment operation: <https://www.elastic.co/docs/api/doc/kibana/v8/operation/operation-addcasecommentdefaultspace>
