#!/bin/sh
set -eu
: "${OPENSEARCH_URL:?}"; : "${OPENSEARCH_AUTH:?}"; : "${TRIAGE_URL:?}"; : "${INGEST_KEY:?}"
curl -sS -X PUT "$OPENSEARCH_URL/_plugins/_alerting/destinations/1triage" \
 -H 'Content-Type: application/json' -u "$OPENSEARCH_AUTH" -d '{"type":"custom_webhook","name":"1triage","url":"'"${TRIAGE_URL%/}"'/v1/ingest/opensearch","header_params":{"Authorization":"Bearer '"$INGEST_KEY"'"}}'
