# Security Onion integration

The tested community-compatible path uses a custom ElastAlert 2 rule on the Security Onion manager and posts generic-normalized alert objects to:

```http
POST /v1/ingest/generic
Authorization: Bearer <1triage-ingest-token>
Content-Type: application/json
```

Security Onion Pro users can evaluate the vendor-supported external notification feature instead; the custom ElastAlert path below does not require modifying generated Detections rules.

## Contents

| Path | Purpose |
| --- | --- |
| `elastalert2-1triage.yaml` | Custom ElastAlert 2 HTTP POST rule |
| `connect-case-comment.example.json` | Security Onion Connect API case-comment body |

## Install outbound ingest

1. Confirm reachability from the manager:

   ```bash
   curl -fsS https://1triage.example.test/healthz
   curl -fsS https://1triage.example.test/readyz
   ```

2. Copy the rule into a custom subdirectory. Security Onion documentation warns not to add files directly under the generated `/opt/so/rules/elastalert/rules/` directory:

   ```bash
   sudo mkdir -p /opt/so/rules/elastalert/rules/custom
   sudo install -o root -g root -m 0640 \
     integrations/securityonion/elastalert2-1triage.yaml \
     /opt/so/rules/elastalert/rules/custom/1triage.yaml
   ```

3. Edit the installed copy. Replace:
   - `https://1triage.example.test` with the service URL (the configured endpoint intentionally remains `/v1/ingest/generic`)
   - `REPLACE_WITH_INGEST_BEARER_TOKEN` with the `securityonion` ingest token
   - `index` and `filter` with a narrow production detection selection

   Keep file permissions restrictive because the installed rule contains a credential.

4. Restart or reload ElastAlert if your Security Onion version does not pick up custom rules automatically:

   ```bash
   sudo docker restart so-elastalert
   sudo docker logs -f so-elastalert
   ```

5. Trigger one controlled test alert and inspect 1triage metrics/logs before widening the filter.

## Payload shape

ElastAlert's `post` alerter sends a flat JSON object containing static fields plus the matched document because `http_post_all_values: true` is set:

```json
{
  "schema": "securityonion.elastalert.alert/v1",
  "source": "securityonion",
  "integration": "securityonion-elastalert2",
  "rule": {"name": "..."},
  "source.ip": "198.51.100.10",
  "destination.ip": "192.0.2.20",
  "event": {"dataset": "sigma.alert"},
  "@timestamp": "2026-01-15T10:30:45.000Z"
}
```

The built-in `generic` ingest adapter normalizes the flat output keys (`alert_id`, `rule`, `severity`, `time`, `host`, `user`, `src_ip`, and related fields). Because `http_post_all_values: true` is set, the full original row is preserved in the generic raw payload as untrusted data. A native `securityonion` adapter does not currently exist in the core registry.

## Write-back to Cases

Security Onion's supported Connect API is a Pro feature. After obtaining an OAuth access token through the documented client-credentials flow, case comments use bearer auth:

```bash
curl -fsS -X POST 'https://security-onion.example.test/connect/case/comments/' \
  -H 'Authorization: Bearer <security-onion-connect-access-token>' \
  -H 'Content-Type: application/json' \
  --data @integrations/securityonion/connect-case-comment.example.json
```

Request body shape validated against the Security Onion Connect API schema:

```json
{
  "caseId": "<security-onion-case-id>",
  "description": "**1triage decision**\n\n- Action: `escalate`"
}
```

The API client needs at least `cases/read` and `cases/write`. Include a stable `1triage-id:<digest>` marker in comments so retries can be deduplicated by the write-back implementation.

## Validation notes

- Security Onion 2.4 documentation states that custom ElastAlert 2 rules belong in a custom subdirectory under `/opt/so/rules/elastalert/rules/`; generated Detections rules are overwritten and must not be edited.
- Index patterns vary by grid and version. SOC commonly searches `*:so-*,*:endgame-*,*:logs-*`, but ElastAlert normally queries the local Elasticsearch node. Start with `so-*` and validate with one Hunt query.
- `http_post_headers` are stored in the rule file. Restrict file permissions or place a local reverse proxy with secret injection between ElastAlert and 1triage if your security standard forbids this.
- The Connect API is Pro-licensed and versioned separately from community Security Onion. Validate the interactive API reference on your grid before automating write-back. New API versions may add response fields.
- Security Onion's OAuth token exchange uses client credentials; API calls after token issuance are bearer-authenticated. This README intentionally shows only the bearer-authenticated API call.
