# Graylog notification artifacts for 1triage

Graylog does not require a conventional plugin installation for this forwarding path. Use Graylog's native **Custom HTTP Notification** on event definitions. Graylog POSTs JSON-encoded event data to the configured endpoint.

```text
Graylog event definition
  → Custom HTTP notification
  → POST {base_url}/v1/ingest/graylog
  → hosted 1triage
```

## Files

| Path | Purpose |
| --- | --- |
| `http-notification.example.json` | Example `http-notification-v2` notification API payload |
| `event-definition.example.json` | Example event-definition skeleton showing notification attachment |
| `plugin.yaml` | Machine-readable artifact metadata |

## Configure

1. In Graylog, create a notification using the Custom HTTP Notification type, or adapt `http-notification.example.json` for `POST /api/events/notifications`.
2. Set URL to `https://<hosted-1triage>/v1/ingest/graylog`.
3. Set method `POST` and content type `JSON`.
4. In the headers field, replace `REPLACE_WITH_TENANT_INGESTION_TOKEN` with the tenant token and `REPLACE_WITH_INSTALLATION_ID` with a stable installation id. Graylog's custom header format is semicolon-delimited `Name: Value` pairs.
5. Create or edit an event definition and attach the returned notification id. `event-definition.example.json` is only a skeleton: replace stream ids, query, aggregation, grace period, backlog size, and storage settings for the environment.
6. Trigger a test event and verify both Graylog notification execution and hosted 1triage ingestion.

Example API creation shape (after editing placeholders in a local copy):

```sh
curl -u "<graylog-access-token>:token" \
  -H 'Content-Type: application/json' \
  -H 'X-Requested-By: api' \
  -X POST "$GRAYLOG_URL/api/events/notifications" \
  --data @http-notification.local.json
```

Do not put real tokens in the repository copy. Graylog stores notification secrets/headers as notification configuration; use a least-privilege ingestion token and restrict Graylog notification administration. Keep TLS verification enabled except in controlled tests.

## Payload notes

The example uses the custom body template to wrap key Graylog event fields in a `1triage.ingest/v1` envelope with plugin metadata. Graylog's JSON-safe template engine escapes substituted values. Complex objects such as `event.fields`, stream arrays, and backlog entries may render as escaped strings rather than typed JSON depending on Graylog version and model behavior. If exact structured backlog forwarding is required, validate the rendering in the target Graylog version and adjust the template.

Leaving the body template empty causes Graylog to POST its default JSON encoded notification event model, which preserves more of the original event structure but does not include the 1triage envelope metadata. The hosted ingestion adapter should therefore tolerate both shapes; the enclosed template is the preferred starting point because it carries explicit plugin metadata and installation id.

## Validation and limitations

```sh
python3 -m json.tool plugins/graylog/http-notification.example.json >/dev/null
python3 -m json.tool plugins/graylog/event-definition.example.json >/dev/null
```

Not validated here: exact Graylog version schema differences, event-definition condition semantics, notification execution, template rendering, backlog serialization, RBAC, TLS behavior, or URL allow-listing. Graylog writeback is not natively defined in this artifact; use decisions delivered to a GELF/JSON input or a separate writeback adapter if required.

## Vendor reference

- Graylog alert/notification types and HTTP notification behavior: <https://go2docs.graylog.org/current/interacting_with_your_log_data/alert_types.htm>
