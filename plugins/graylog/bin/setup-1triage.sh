#!/bin/sh
set -eu
: "${GRAYLOG_URL:?}"; : "${GRAYLOG_TOKEN:?}"; : "${TRIAGE_URL:?}"; : "${INGEST_KEY:?}"
curl -sS -X POST "$GRAYLOG_URL/api/events/notifications" -u "$GRAYLOG_TOKEN:token" \
 -H 'Content-Type: application/json' -d '{"title":"1triage","description":"Forward alerts to hosted 1triage","config":{"type":"http-notification-v1","url":"'"${TRIAGE_URL%/}"'/v1/ingest/graylog","http_headers":{"Authorization":"Bearer '"$INGEST_KEY"'"}}}'
