# Grok Bot setup

This guide connects a Grok Bot routine to 1triage. It is written for the architecture in `PLAN.md`; validate each step against the build you are deploying before relying on it operationally.

## What is being connected

1. 1triage sends an escalation to a Grok routine webhook as a `1triage.case/v1` JSON payload.
2. The routine instruction in `agents/grok/routine.md` tells the Bot to investigate read-only with the 1triage MCP tools.
3. The Bot submits one structured verdict through `post_verdict` or the one-time callback URL.
4. 1triage records the verdict and writes it back to the SIEM according to the configured sink.

A separate scheduled catch-up routine uses `agents/grok/catchup-routine.md` to recover cases missed because of rate limits, webhook failures, or routine outages.

## Prerequisites

- A reachable 1triage server deployment.
- A public HTTPS base URL for that server, for example `https://1triage.example.com`.
- The MCP endpoint enabled at `https://1triage.example.com/mcp`.
- A Grok Bot/routine environment that supports webhook-triggered routines and custom MCP connectors.
- Permission to create or rotate secrets in both systems.
- A non-production test case or test SIEM source for the first end-to-end check.

Grok connector requirements matter here: the MCP URL must be publicly reachable by Grok. `localhost`, private DNS names, and RFC1918 addresses are not usable directly. For a proof of concept, use a temporary public tunnel only if your security policy permits it; for production, use a normal HTTPS endpoint behind your ingress controls.

## Step 1 — choose and protect URLs

Set the canonical external URL in 1triage:

```yaml
server:
  public_base_url: "https://1triage.example.com"
  mcp:
    enabled: true
    path: "/mcp"
```

1triage uses `public_base_url` when it creates `context_url` and `callback_url` in outbound cases. If this value is wrong or unreachable, the Bot may receive the webhook but be unable to investigate or submit a verdict.

Use HTTPS with a certificate Grok can validate. Do not put callback tokens, webhook keys, or MCP credentials in URLs.

## Step 2 — create the investigation routine

In your Grok Bot routine configuration:

1. Create a new webhook-triggered routine.
2. Paste the entire contents of `agents/grok/routine.md` into the routine instruction.
3. Enable or attach the 1triage MCP connector described in Step 4.
4. Save the routine.
5. Copy the generated webhook URL and webhook key.

Treat both values as sensitive. The key is a bearer credential; anyone possessing it can attempt to trigger the routine.

Store them in your secret store or environment, not in the repository:

```bash
# Example names only. Use your secret manager in production.
export GROK_ROUTINE_WEBHOOK_URL="<webhook URL copied from Grok>"
export GROK_ROUTINE_WEBHOOK_KEY="<webhook key copied from Grok>"
```

## Step 3 — configure the Grok sink in 1triage

Add a sink with a rate limit below Grok's routine cap:

```yaml
sinks:
  grok-soc-bot:
    type: grok
    enabled: true
    webhook_url: "${GROK_ROUTINE_WEBHOOK_URL}"   # secret-ref: sensitive URL
    webhook_key: "${GROK_ROUTINE_WEBHOOK_KEY}"   # secret-ref: bearer key
    rate_limit:
      runs_per_hour: 150
      burst: 1
    grouping:
      enabled: true
      window: "10m"
      max_alerts_per_case: 25
    delivery:
      timeout: "10s"
      retry_backoff: "exponential"
      max_attempts: 5
      verdict_timeout: "2h"
```

Restart or reload 1triage after changing configuration.

Why these values matter:

- Grok's documented limits used in the plan are 200 runs/hour per routine and 300 runs/hour across all routines.
- Webhook runs that exceed the limit fail and are not retried by Grok.
- 1triage therefore defaults to a lower token-bucket rate, groups related alerts into one case, prioritizes severe cases, and holds overflow in its durable outbox.
- A `200` response from the webhook means accepted; it does not prove that a run started or finished. 1triage treats the case as delivered only when a verdict returns, and otherwise re-notifies or falls back according to policy.

Adjust `runs_per_hour` downward if the same Grok environment has other routines or if the catch-up routine shares the same account-level budget.

## Step 4 — expose and connect MCP

The MCP-style endpoint is:

```text
POST https://1triage.example.com/mcp
```

Configure strong authentication before exposing it. The recommended production option is OAuth/OIDC with audience validation. If your Grok connector only supports static bearer credentials, use a long random API key and restrict it to the minimum scopes:

```yaml
auth:
  mcp:
    api_keys:
      - name: grok-soc-bot
        tenant_id: default
        value: "${TRIAGE_MCP_KEY_GROK}"   # secret-ref: bearer credential
        scopes:
          - case:read
          - raw:read
          - enrichment:read
          - enrichment:request
          - verdict:write
```

For rotation after bootstrap, prefer the admin key endpoint (`POST /v1/admin/tenants/{tenant}/keys`); it returns the plaintext key once and stores only its hash. Then attach the MCP server as a connector in the Grok routine using the public URL and the authentication mechanism supported by Grok. If Grok requires OAuth and your 1triage deployment only issues static keys, put the endpoint behind an OAuth-capable ingress or identity-aware proxy rather than weakening authentication.

Verify that Grok can see these tools:

- `get_case`
- `get_raw_alert`
- `get_enrichment`
- `enrich_entity`
- `search_related`
- `post_verdict`
- `list_open_cases`

Do not grant additional write-capable tools to this connector. The Bot's only intended write is `post_verdict`.

## Step 5 — create the catch-up routine

Create a second, scheduled routine in Grok:

1. Paste the entire contents of `agents/grok/catchup-routine.md` into the routine instruction.
2. Attach the same least-privilege 1triage MCP connector.
3. Schedule it every 15 minutes as a starting point.

A 15-minute schedule costs four runs per hour. Keep those runs in mind when sizing the main routine's hourly cap. The catch-up routine intentionally processes at most five cases per run so a backlog is drained gradually without consuming the entire run budget or performing unbounded on-demand enrichment.

## Step 6 — configure write-back and auditing

Before relying on Bot verdicts, configure how 1triage records and returns them:

- SIEM write-back sink for comments/tags/status or custom-table events.
- Durable outbox retry and dead-letter behavior.
- Audit retention for decisions, deliveries, callback attempts, and verdicts.
- Shadow or enforce policy mode. Keep `mode: shadow` until replay/evaluation supports the intended thresholds.

The verdict callback must remain a recording/annotation path. It must not itself trigger containment.

## Step 7 — send one controlled test case

Use a non-production alert or the generic ingest endpoint with a test payload that your policy is guaranteed to escalate. A minimal flow is:

```bash
NOW="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
curl -fsS -X POST "https://1triage.example.com/v1/ingest/generic" \
  -H "Authorization: Bearer ${TRIAGE_INGEST_BEARER_GENERIC}" \
  -H "Content-Type: application/json" \
  -d @- <<JSON
{
  "source": "grok-setup-test",
  "alert_id": "setup-test-001",
  "rule": "1triage setup verification",
  "severity": "high",
  "time": "${NOW}",
  "host": "test-host",
  "user": "test-user",
  "src_ip": "203.0.113.10",
  "message": "controlled test alert; no action required"
}
JSON
```

The exact normalized field names may vary with your generic-ingest field map. The important verification is that a test case reaches the Grok routine and returns a verdict.

## Verification checklist

Use this checklist for the first deployment and after credential or URL rotation:

- [ ] `https://1triage.example.com/healthz` returns success from outside your private network.
- [ ] `https://1triage.example.com/mcp` rejects unauthenticated requests.
- [ ] The Grok MCP connector authenticates and lists exactly the seven documented 1triage tools.
- [ ] The investigation routine instruction is the current contents of `agents/grok/routine.md`.
- [ ] The catch-up routine instruction is the current contents of `agents/grok/catchup-routine.md`.
- [ ] A test alert creates one grouped case in 1triage.
- [ ] The Grok webhook receiver returns `2xx` to 1triage.
- [ ] A Grok run actually starts; do not treat webhook `200` alone as proof.
- [ ] The run invokes `get_case` and `get_enrichment` rather than relying only on the webhook excerpt.
- [ ] The run invokes `post_verdict` or posts to the case-specific `callback_url`.
- [ ] The verdict appears in the 1triage audit/store with the correct `case_id`.
- [ ] The verdict is written back to the SIEM using the configured write-back sink.
- [ ] Reusing the same callback token is rejected or treated as an idempotent duplicate; it must not create a second independent verdict.
- [ ] The callback token is not present in logs, verdict summaries, or SIEM comments.
- [ ] No containment or SIEM-close action occurs without a separate human-approved workflow.
- [ ] Metrics/logs show the Grok sink token bucket below the configured hourly cap.
- [ ] During a forced backlog, overflow remains in the outbox or is digested rather than dropped silently.
- [ ] The catch-up routine runs on schedule and calls `list_open_cases`.
- [ ] Secrets resolve from environment or a secret manager; no real keys are present in YAML or git.

## Troubleshooting

| Symptom | Likely cause | Check |
|---|---|---|
| 1triage logs a webhook `2xx`, but no verdict arrives | Grok accepted the webhook but did not start or finish a run | Routine narrowing, account/routine caps, run records, MCP connector health |
| Bot says it cannot fetch context | `public_base_url` incorrect, MCP URL private, or MCP auth misconfigured | External reachability, TLS certificate, OAuth audience/scopes, API key |
| Verdict callback returns unauthorized | Token missing, expired, already consumed, or sent to the wrong case | Case ID/token pairing, token rotation, duplicate routine runs |
| Cases stop during an alert storm | Grok hourly cap or 1triage sink cap reached | Sink metrics, outbox depth, grouping window, severity priority |
| Repeated verdicts conflict | Duplicate webhook delivery or concurrent catch-up processing | Idempotent verdict handling, `already_completed` responses, delivery audit |
| Bot attempts unsafe actions | Routine instruction was edited or too many tools were attached | Re-paste `routine.md`; remove non-1triage write tools |
| Raw secrets appear in logs | Logging/redaction misconfiguration | Disable request-body logging for auth headers and callback tokens before re-enabling the integration |
