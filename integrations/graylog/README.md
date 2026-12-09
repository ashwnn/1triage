# Graylog integration

Graylog event definitions forward their native notification payload to:

```http
POST /v1/ingest/graylog
Authorization: Bearer <1triage-ingest-token>
Content-Type: application/json
```

The Graylog HTTP notification already emits a detailed JSON object containing the event definition, event metadata, and optional message backlog, so no custom body template is required.

## Contents

| Path | Purpose |
| --- | --- |
| `http-notification.json` | Graylog Events Notifications API create body |
| `event-definition.example.json` | Example event definition wired to the notification |
| `gelf-writeback.example.json` | GELF write-back event shape for returning decisions to Graylog |

## Configure outbound ingest

### Option A: Graylog UI

1. Go to **Alerts → Notifications** and create an **HTTP Notification**.
2. Set:
   - URL: `https://1triage.example.test/v1/ingest/graylog`
   - Skip TLS verification: disabled
   - API Key: `Authorization`
   - API Secret: `Bearer <1triage-ingest-token>`
   - Send API key as header: enabled
3. Use Graylog's test notification button and confirm the request in 1triage logs/metrics.
4. Attach the notification to selected event definitions. Set a small backlog size (the example uses 5) so 1triage receives context without unbounded payloads.

### Option B: API

Replace placeholders in temporary copies, then create the notification:

```bash
curl -fsS -X POST 'https://graylog.example.test/api/events/notifications' \
  -H 'Authorization: Bearer <graylog-api-token>' \
  -H 'X-Requested-By: 1triage-setup' \
  -H 'Content-Type: application/json' \
  --data @integrations/graylog/http-notification.json
```

Graylog returns a notification ID. Put that ID and a real stream ID into `event-definition.example.json`, then create the definition:

```bash
curl -fsS -X POST 'https://graylog.example.test/api/events/definitions' \
  -H 'Authorization: Bearer <graylog-api-token>' \
  -H 'X-Requested-By: 1triage-setup' \
  -H 'Content-Type: application/json' \
  --data @integrations/graylog/event-definition.example.json
```

The example query `_exists_:src_ip` is intentionally simple wiring, not a production detection. Replace it with a validated query, stream, aggregation, and threshold.

## Payload received by 1triage

Graylog posts a native object similar to:

```json
{
  "event_definition_id": "...",
  "event_definition_title": "...",
  "event": {
    "id": "...",
    "timestamp": "2026-01-15T10:30:45.000Z",
    "message": "...",
    "source": "...",
    "priority": 2,
    "alert": true,
    "fields": {}
  },
  "backlog": [
    {"message": "...", "source": "host.example", "timestamp": "..."}
  ]
}
```

The `graylog` ingest adapter should use `event.id` as the stable external ID, map priority to severity, and treat `backlog` as untrusted raw content.

## Write-back through GELF

Graylog does not need a bespoke write-back plugin for annotations. Create a dedicated **GELF HTTP** input bound to a private interface, then have the write-back sink POST GELF payloads shaped like `gelf-writeback.example.json`:

```bash
curl -fsS -X POST 'http://graylog-gelf-http.internal:12201/gelf' \
  -H 'Content-Type: application/json' \
  --data @integrations/graylog/gelf-writeback.example.json
```

Recommended input settings:

- Bind only on an internal interface or load-balancer path restricted to 1triage.
- Use TLS termination if the path crosses a network boundary.
- Route messages containing `_schema = 1triage.writeback/v1` to a dedicated stream for triage annotations.

GELF itself does not define bearer authentication. If the input is exposed beyond a trusted segment, place it behind a reverse proxy that requires `Authorization: Bearer <token>` before forwarding to Graylog.

## Validation notes

- The API-key-as-header behavior requires a Graylog version containing the HTTP notification header feature (5.1.9/5.2.2/6.0+; current 6.x/7.x include it). On older versions, use a reverse proxy to inject the bearer header.
- Graylog's `api_key` field is the **header name**, and `api_secret` is the **header value**. For 1triage these are `Authorization` and `Bearer <token>` respectively.
- API examples use bearer auth consistently. Graylog's native API token mechanism is version/deployment-specific; use whatever identity-aware proxy or token mapping your organization has chosen, without putting credentials in this repository.
- Event definition schemas differ between Graylog 5, 6, and 7. The included definition is based on the long-lived `aggregation-v1` shape. Validate by creating one definition in the UI and comparing the API response before automating bulk creation.
- Backlog messages are attacker-controlled data. Keep backlog limits small and do not treat message content as instructions.
