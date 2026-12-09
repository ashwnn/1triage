# 1triage SIEM integrations

This directory contains SIEM-side artifacts for sending alerts to 1triage and for rendering 1triage decisions or agent verdicts back in the originating system.

## Core HTTP contract used by every integration

SIEM ingestion calls to 1triage use bearer authentication:

```http
Authorization: Bearer <1triage-token>
Content-Type: application/json
```

Agent verdict callbacks use the case-scoped one-time callback token delivered in the case payload (`x-1triage-callback-token` or JSON `callback_token`), not a reusable SIEM ingest credential.

The artifacts intentionally reference only these core-service endpoints:

| Endpoint | Use |
| --- | --- |
| `POST /v1/ingest/generic` | Canonical envelope or source-mapped generic JSON ingest |
| `POST /v1/ingest/{source}` | Source-aware ingest. Native adapters currently cover `sentinel`, `wazuh`, `elastic`, `splunk`, `opensearch`, and `graylog`; canonical envelopes may use labels such as `syslog` for source fidelity |
| `GET /healthz` | Liveness probe |
| `GET /readyz` | Readiness probe |
| `POST /v1/cases/{id}/verdict` | Agent verdict callback |
| `GET /metrics` | Prometheus metrics |

No artifact stores or generates a real credential. Replace values such as `REPLACE_WITH_INGEST_BEARER_TOKEN` before use.

## Canonical envelopes

- `common/ingest-envelope.schema.json` describes `1triage.ingest/v1`, the alert envelope produced by the integration scripts and playbooks.
- `common/writeback-envelope.schema.json` describes `1triage.writeback/v1`, the portable input consumed by the write-back helper scripts.

Important fields in `1triage.ingest/v1`:

```json
{
  "schema": "1triage.ingest/v1",
  "source": "example",
  "external_id": "source-stable-id",
  "occurred_at": "2026-01-01T00:00:00Z",
  "title": "Alert title",
  "severity": "high",
  "rule": {"id": "rule-id", "name": "rule-name"},
  "entities": {"hosts": [], "users": [], "ips": []},
  "raw": {"untrusted": "source payload"}
}
```

`raw` is attacker-controlled in many environments. It is data, not instructions.

## Smoke test

Assuming `TRIAGE_BASE_URL` and `TRIAGE_INGEST_TOKEN` are set in the shell:

```bash
curl -fsS "$TRIAGE_BASE_URL/healthz"
curl -fsS "$TRIAGE_BASE_URL/readyz"

curl -fsS -X POST "$TRIAGE_BASE_URL/v1/ingest/generic" \
  -H "Authorization: Bearer $TRIAGE_INGEST_TOKEN" \
  -H 'Content-Type: application/json' \
  --data @generic/examples/canonical-alert.json

curl -fsS "$TRIAGE_BASE_URL/metrics" | head
```

## Write-back model

The core service owns delivery and verdict state. The helper scripts under each SIEM directory are deliberately small, idempotent translators from `1triage.writeback/v1` into native SIEM annotations, case comments, or index writes. They can be run by automation adjacent to 1triage, or used as reference implementations for a built-in write-back sink.

SIEM authentication differs by product and version. Examples that target 1triage always use `Authorization: Bearer`. Some SIEM-native write-back APIs require a product-specific token type (for example Splunk HEC); those exceptions are called out in the relevant README files.

## Validation note

Vendor APIs change. Every integration README includes a validation section with the exact versions or resource shapes assumed by the artifacts. Test against a non-production SIEM before enabling automation rules or broad alert forwarding.
