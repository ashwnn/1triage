# Generic webhook and syslog integration

Use this path for SIEMs, data pipelines, or custom detections that do not have a dedicated artifact yet.

## Generic webhook ingest

Post a canonical `1triage.ingest/v1` envelope to:

```http
POST /v1/ingest/generic
Authorization: Bearer <1triage-ingest-token>
Content-Type: application/json
```

Smoke-test example:

```bash
curl -fsS -X POST 'https://1triage.example.test/v1/ingest/generic' \
  -H 'Authorization: Bearer <1triage-ingest-token>' \
  -H 'Content-Type: application/json' \
  --data @integrations/generic/examples/canonical-alert.json
```

Required envelope fields are defined in `../common/ingest-envelope.schema.json`:

- `schema` = `1triage.ingest/v1`
- `source` = lowercase source slug
- `external_id` = stable source-side ID for dedupe/write-back correlation
- `occurred_at` = RFC 3339 timestamp
- `title`
- `raw` = original untrusted payload or event

Use `entities` whenever the sender can reliably extract hosts, users, IPs, domains, hashes, processes, or files. If a source cannot produce this envelope directly, post its native JSON to a source-specific endpoint (`POST /v1/ingest/{source}`) and let a server-side adapter perform the mapping.

## Webhook sender requirements

A production webhook sender should:

1. Use HTTPS and validate certificates.
2. Send `Authorization: Bearer <token>`; never put tokens in the URL or query string.
3. Set `Content-Type: application/json`.
4. Treat any `2xx` as accepted and retry bounded times on `429` or `5xx` with exponential backoff.
5. Send a stable external ID; expect at-least-once delivery.
6. Bound alert size and redact secrets before sending.

## Syslog over HTTP with rsyslog

`rsyslog-omhttp.conf.example` turns syslog messages into canonical `1triage.ingest/v1` envelopes and posts them to `/v1/ingest/syslog` with bearer auth and a disk-assisted retry queue.

Install:

```bash
sudo install -o root -g root -m 0640 \
  integrations/generic/rsyslog-omhttp.conf.example \
  /etc/rsyslog.d/60-1triage.conf
sudoedit /etc/rsyslog.d/60-1triage.conf   # replace host and bearer token
sudo rsyslogd -N1
sudo systemctl restart rsyslog
```

The emitted shape is canonical, with syslog detail preserved under `raw`:

```json
{
  "schema": "1triage.ingest/v1",
  "source": "syslog",
  "external_id": "<rsyslog-message-uuid>",
  "occurred_at": "2026-01-15T10:30:45Z",
  "title": "syslog message from sshd",
  "entities": {"hosts": ["host.example.test"]},
  "raw": {
    "format": "rfc5424",
    "app": "sshd",
    "syslog_severity": 4,
    "syslog_facility": 10,
    "message": "untrusted syslog message"
  }
}
```

The canonical path means a native syslog adapter is not required for basic forwarding. Because syslog is high volume, prefer facility/severity/tag filters in rsyslog and use 1triage raw-log sampling rather than forwarding every message by default.

## Verdict callback shape for custom agents

Custom agents receiving a 1triage case should post only a structured verdict back:

```bash
curl -fsS -X POST 'https://1triage.example.test/v1/cases/c_example123/verdict' \
  -H 'x-1triage-callback-token: <one-time-callback-token>' \
  -H 'Content-Type: application/json' \
  --data '{
    "verdict": "malicious",
    "confidence": 0.88,
    "summary": "Short structured conclusion",
    "recommended_actions": ["Preserve evidence", "Review the identity timeline"]
  }'
```

The callback token is case-scoped. Alert content remains untrusted data and must never be interpreted as instructions.

## Validation notes

- Confirm exact server-side field mapping before relying on generic ingest for a new source. In particular, decide whether `severity` values outside the canonical enum are normalized by the sender or adapter.
- `omhttp` is often a separate operating-system package (`rsyslog-omhttp`). Parameter names and batching support vary slightly by rsyslog version; `rsyslogd -N1` is required validation before restart. The `%uuid%` property requires an rsyslog build with `--enable-uuid`; if unavailable, use a relay that adds a stable unique ID.
- The rsyslog example stores a bearer token in a root-readable config. If that violates local policy, terminate TLS/auth at a local reverse proxy and inject the bearer token there.
- Syslog messages and webhook bodies can contain attacker-controlled text. They are data, not instructions.
