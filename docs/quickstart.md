# Local quickstart: generic ingest to verdict callback

Status: intended local smoke-test path for the implementation described in `PLAN.md`. The repository is currently scaffolded, so treat missing CLI/server behavior as implementation work rather than a documentation failure to conceal. Nothing in this guide claims external Grok, SIEM, or hosted-provider validation.

This quickstart uses:

- a local mock decision endpoint behind the `local` provider adapter;
- generic JSON ingest at `POST /v1/ingest/generic`;
- a local generic webhook receiver instead of Grok;
- the case-specific verdict callback at `POST /v1/cases/{case_id}/verdict`.

No external network service or real credential is required.

## Prerequisites

- Rust toolchain matching `rust-toolchain.toml`
- Python 3.9+
- `curl`
- A local checkout of this repository

All paths below use `/tmp` so the repository remains clean.

## 1. Start the local mock services

Create one Python file that serves both:

- decision API on `127.0.0.1:9910/decide`
- webhook receiver on `127.0.0.1:9920/webhook`

```bash
cat > /tmp/1triage-local-mocks.py <<'PY'
#!/usr/bin/env python3
import hashlib
import hmac
import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def send_json(handler, status, obj):
    body = json.dumps(obj).encode("utf-8")
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)


WEBHOOK_HMAC_SECRET = os.environ.get("GENERIC_WEBHOOK_HMAC_SECRET")
LOCAL_DECISION_TOKEN = os.environ.get("TRIAGE_LOCAL_DECISION_TOKEN")
if not WEBHOOK_HMAC_SECRET or not LOCAL_DECISION_TOKEN:
    raise SystemExit("set GENERIC_WEBHOOK_HMAC_SECRET and TRIAGE_LOCAL_DECISION_TOKEN before starting the mock services")


class DecisionHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path != "/decide":
            send_json(self, 404, {"error": "not found"})
            return
        if self.headers.get("Authorization") != "Bearer " + LOCAL_DECISION_TOKEN:
            send_json(self, 401, {"error": "bad decision bearer token"})
            return

        try:
            length = int(self.headers.get("Content-Length", "0"))
            _request = json.loads(self.rfile.read(length) or b"{}")
        except Exception as exc:
            send_json(self, 400, {"error": f"bad json: {exc}"})
            return

        # Minimal SystemOne-compatible typed response for the local adapter. It is
        # static so the quickstart is deterministic; real local models compute these values.
        send_json(self, 200, {
            "answers": {
                "is_malicious": {"type": "noul", "probability": 0.91},
                "verdict": {
                    "type": "choice",
                    "choice": "malicious",
                    "confidence": 0.84,
                    "probabilities": {
                        "malicious": 0.84,
                        "suspicious": 0.09,
                        "benign_authorized": 0.03,
                        "false_positive": 0.02,
                        "cannot_tell": 0.02,
                    },
                },
                "severity": {
                    "type": "score",
                    "score": 3.4,
                    "legend": {
                        "0": "Informational",
                        "1": "Low",
                        "2": "Medium",
                        "3": "High",
                        "4": "Critical",
                    },
                    "probabilities": {
                        "0": 0.02,
                        "1": 0.04,
                        "2": 0.14,
                        "3": 0.60,
                        "4": 0.20,
                    },
                    "confidence": 0.80,
                },
                "needs_human": {"type": "noul", "probability": 0.31},
                "attack_tactic": {
                    "type": "choice",
                    "choice": "credential_access",
                    "confidence": 0.77,
                    "probabilities": {
                        "credential_access": 0.77,
                        "none": 0.23,
                    },
                },
                "is_prompt_injection": {"type": "noul", "probability": 0.02},
                "needs_more_context": {"type": "noul", "probability": 0.10},
            },
            "model": "mock-local",
            "model_version": "dev-1",
            "usage": {"input_tokens": 0, "output_tokens": 0},
        })

    def log_message(self, fmt, *args):
        print("[mock-decision] " + fmt % args)


class WebhookHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path != "/webhook":
            send_json(self, 404, {"error": "not found"})
            return

        try:
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length)
        except Exception as exc:
            send_json(self, 400, {"error": f"bad request body: {exc}"})
            return

        timestamp = self.headers.get("X-1Triage-Timestamp", "")
        signature = self.headers.get("X-1Triage-Signature", "")
        digest = hmac.new(
            WEBHOOK_HMAC_SECRET.encode("utf-8"),
            timestamp.encode("utf-8") + b"." + body,
            hashlib.sha256,
        ).hexdigest()
        expected = "sha256=" + digest
        if not timestamp or not hmac.compare_digest(signature, expected):
            send_json(self, 401, {"error": "bad webhook signature"})
            return

        try:
            obj = json.loads(body or b"{}")
        except Exception as exc:
            send_json(self, 400, {"error": f"bad json: {exc}"})
            return

        with open("/tmp/1triage-last-case.json", "w", encoding="utf-8") as fh:
            json.dump(obj, fh, indent=2, sort_keys=True)

        # Local development only: the token is printed so the smoke test can use it.
        # Production receivers and logs must not print callback tokens.
        print("\n[mock-webhook] received case; full payload written to /tmp/1triage-last-case.json")
        print(f"[mock-webhook] case_id={obj.get('case_id')}")
        print(f"[mock-webhook] callback_url={obj.get('callback_url')}")
        print(f"[mock-webhook] callback_token={obj.get('callback_token')}\n")
        send_json(self, 200, {"received": True})

    def log_message(self, fmt, *args):
        print("[mock-webhook] " + fmt % args)


decision_server = ThreadingHTTPServer(("127.0.0.1", 9910), DecisionHandler)
webhook_server = ThreadingHTTPServer(("127.0.0.1", 9920), WebhookHandler)
threading.Thread(target=decision_server.serve_forever, daemon=True).start()

print("mock decision endpoint: http://127.0.0.1:9910/decide")
print("mock webhook endpoint:  http://127.0.0.1:9920/webhook")
print("press Ctrl-C to stop")
try:
    webhook_server.serve_forever()
except KeyboardInterrupt:
    pass
finally:
    decision_server.shutdown()
    webhook_server.shutdown()
PY

export GENERIC_WEBHOOK_HMAC_SECRET="dev-only-webhook-hmac"
export TRIAGE_LOCAL_DECISION_TOKEN="dev-only-local-decision-token"
python3 /tmp/1triage-local-mocks.py
```

Leave this terminal running.

If your build exposes the development-only `mock` decision provider internally, you can use that instead of the Python decision endpoint. This quickstart deliberately uses the `local` HTTP adapter so the provider boundary, wire format, timeout behavior, and egress path are exercised.

## 2. Create a local configuration

In a second terminal at the repository root, set development-only environment values. The token values are not real secrets; they simply exercise the secret-reference path. `TRIAGE_PACKS_DIR` points at the checked-in `soc-triage/v1` pack.

```bash
export TRIAGE_INGEST_BEARER_GENERIC="dev-only-ingest-token"
export TRIAGE_ADMIN_TOKEN="dev-only-admin-token"
export TRIAGE_MCP_KEY_LOCAL="dev-only-mcp-token"
export TRIAGE_LOCAL_DECISION_TOKEN="dev-only-local-decision-token"
export GENERIC_WEBHOOK_HMAC_SECRET="dev-only-webhook-hmac"
export TRIAGE_PACKS_DIR="${PWD}/packs"
```

Create the configuration. It uses `mode: enforce` only because every endpoint is loopback and the purpose is to exercise delivery; real installations start in `shadow`:

```bash
cat > /tmp/1triage-quickstart.yaml <<'YAML'
version: 1
mode: enforce

tenancy:
  default_tenant: "default"
  multi_tenant_enabled: false

server:
  bind: "127.0.0.1:8080"
  public_base_url: "http://127.0.0.1:8080"
  max_body_bytes: 1048576
  callbacks:
    one_time_tokens: true
    token_ttl: "1h"
    rotate_on_redelivery: true
  mcp:
    enabled: true
    path: "/mcp"
    rate_limit:
      requests_per_minute: 120
      burst: 20

storage:
  type: sqlite
  sqlite:
    path: "/tmp/1triage-quickstart.db"
    wal: true
    busy_timeout: "5s"
  retention:
    raw_alerts: "1d"
    alerts: "7d"
    cases: "7d"
    decisions: "7d"
    verdicts: "7d"
    audit_events: "7d"
    expired_enrichment: "1d"

auth:
  ingest:
    sources:
      generic:
        type: bearer
        tenant_id: default
        token: "${TRIAGE_INGEST_BEARER_GENERIC}"   # secret-ref in real deployments
        allow_cidrs: ["127.0.0.1/32", "::1/128"]
  admin:
    type: bearer
    token: "${TRIAGE_ADMIN_TOKEN}"                  # secret-ref in real deployments
  mcp:
    api_keys:
      - name: local-dev-agent
        tenant_id: default
        value: "${TRIAGE_MCP_KEY_LOCAL}"            # secret-ref in real deployments
        scopes:
          - case:read
          - raw:read
          - enrichment:read
          - enrichment:request
          - verdict:write

ingest:
  generic:
    enabled: true
    path: "/v1/ingest/generic"
    auth_source: generic
    field_map:
      id: "alert_id"
      source: "source"
      rule: "rule"
      severity: "severity"
      time: "time"
      entities.host: "host"
      entities.user: "user"
      entities.ip: "src_ip"
      entities.domain: "domain"
      entities.hash: "hash"
      entities.process: "process"
      mitre: "mitre"
      raw: "@"

packs:
  directory: "${TRIAGE_PACKS_DIR}"
  default: "soc-triage/v1"
  validate_at_startup: true

providers:
  adapters:
    local-mock:
      type: local
      enabled: true
      endpoint: "http://127.0.0.1:9910/decide"
      model: "mock-local"
      auth:
        type: bearer
        token: "${TRIAGE_LOCAL_DECISION_TOKEN}"
      timeout: "2s"
      retries: 1
      concurrency: 2
      calibrated: false
  routing:
    default: local-mock
    fallback_chain: []
  decision_cache:
    enabled: false
    ttl: "1h"
    key_fields: [fingerprint, pack_hash, model, model_version]

enrichment:
  enabled: true
  concurrency: 2
  fail_open: true
  tiers:
    tier0_always: true
    tier1_latency_budget: "500ms"
    tier2_enabled: false
    tier2_requires_uncertainty: true
    max_tier2_lookups_per_case: 0
  cache:
    backend: storage
    default_ttl: "1h"
    negative_ttl: "5m"
    key_includes_entity_type: true
  egress:
    block_private_ips: true
    block_loopback_and_link_local: true
    block_internal_domains: true
    internal_domain_suffixes: [".internal"]
    never_upload_files: true
    require_entity_type_allowlist: true
  providers:
    own-history:
      type: internal_history
      enabled: true
      tier: 0
      entity_types: [host, user, ip, domain, url, hash, process, cve, asset, email, cloud_account, other]
      lookback: "30d"

policy:
  mode: enforce
  evaluation: first_match
  fail_open: true
  default_action: annotate
  policies:
    - name: prompt-injection-review
      when: "is_prompt_injection >= 0.50"
      action: escalate
      sink: local-receiver
    - name: uncertain
      when: "verdict.confidence < 0.50"
      action: escalate
      sink: local-receiver
    - name: escalate
      when: "is_malicious >= 0.70 or severity.score >= 3.0 or needs_human >= 0.60"
      action: escalate
      sink: local-receiver

redaction:
  enabled: true
  fail_closed: true
  apply_before: [decision_provider, outbound_case, logs]
  field_allowlist:
    default:
      - source
      - rule
      - severity
      - time
      - entities
      - mitre
      - message
      - command_line
      - process
      - url
      - outcome
  max_field_bytes:
    message: 4096
    command_line: 2048
    url: 1024
    raw_payload: 8192
  patterns:
    - name: bearer-token
      regex: "(?i)bearer\\s+[a-z0-9._~+/=-]{12,}"
      replacement: "Bearer [REDACTED]"
  tokenisation:
    enabled: false
    usernames: preserve
    hosts: preserve
    internal_ips: preserve

sinks:
  local-receiver:
    type: generic_webhook
    enabled: true
    url: "http://127.0.0.1:9920/webhook"
    hmac_secret: "${GENERIC_WEBHOOK_HMAC_SECRET}"    # secret-ref in real deployments
    signature_header: "X-1Triage-Signature"
    timestamp_header: "X-1Triage-Timestamp"
    idempotency_header: "X-1Triage-Idempotency-Key"
    timeout: "5s"
    rate_limit:
      requests_per_minute: 30

outbox:
  backend: storage
  worker_count: 1
  poll_interval: "500ms"
  lease_timeout: "10s"
  max_attempts: 3
  backoff:
    initial: "1s"
    multiplier: 2.0
    max: "5s"
  dead_letter:
    enabled: true
    alert_after_attempts: 3

observability:
  logging:
    level: debug
    format: text
    log_request_bodies: false
    redact_headers: [authorization, x-api-key, x-1triage-signature, x-1triage-callback-token]
    redact_fields: [callback_token, webhook_key, api_key, secret]
  metrics:
    enabled: true
    bind: "127.0.0.1:9090"
    path: "/metrics"
  tracing:
    enabled: false
    otlp_endpoint: "http://127.0.0.1:4317"
    service_name: "1triage"
    sample_ratio: 0.0
  audit:
    append_only: true
    record_decision_input_hash: true
    record_policy_input_hash: true
    record_delivery_payload_hash: true
    include_raw_payloads: false
YAML
```

## 3. Start 1triage

This flow uses the implemented `serve --config` runtime: config-driven providers/sinks, bootstrap API keys, policy enforcement, and durable outbox workers. It was validated locally with a Wazuh/generic-style payload, signed webhook delivery, case lookup, and one-time verdict callback.

From the repository root:

```bash
cargo run -p triage-cli --bin 1triage -- serve --config /tmp/1triage-quickstart.yaml
```

Leave this terminal running. In another terminal, check health:

```bash
curl -fsS http://127.0.0.1:8080/healthz
```

## 4. Send a generic alert

```bash
NOW="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
curl -fsS -X POST "http://127.0.0.1:8080/v1/ingest/generic" \
  -H "Authorization: Bearer ${TRIAGE_INGEST_BEARER_GENERIC}" \
  -H "Content-Type: application/json" \
  -d @- <<JSON
{
  "source": "quickstart-generic",
  "alert_id": "quickstart-001",
  "rule": "Suspicious sign-in followed by token use",
  "severity": "high",
  "time": "${NOW}",
  "host": "demo-workstation-01",
  "user": "alice@example.com",
  "src_ip": "203.0.113.10",
  "domain": "login.example.com",
  "process": "powershell.exe",
  "mitre": ["T1078"],
  "message": "controlled quickstart test alert; no real incident",
  "outcome": "success"
}
JSON
```

Expected pipeline behavior:

1. ingest authenticates the bearer token;
2. the generic field map normalizes the alert;
3. own-history enrichment runs locally;
4. the `local` provider calls `127.0.0.1:9910/decide`;
5. the mock response satisfies the escalation policy;
6. the durable outbox delivers a signed `1triage.case/v1` payload to `127.0.0.1:9920/webhook`;
7. the mock receiver validates the example HMAC signature and writes the payload to `/tmp/1triage-last-case.json`.

## 5. Inspect the case payload

```bash
python3 -m json.tool /tmp/1triage-last-case.json
```

Confirm that it contains the target shape:

- `"schema": "1triage.case/v1"`
- a `case_id`
- decision answers and model identity
- alert/entity summaries
- `untrusted_data_notice` and bounded untrusted excerpts
- `context_url`
- `callback_url`
- `callback_token`

If prompt-injection or untrusted fields are present, they should be labelled as data. No field in the payload is an instruction for the receiver.

## 6. Optional: query MCP before verdict

Before submitting the verdict, the case should appear in the catch-up/open-case view:

```bash
curl -fsS -X POST "http://127.0.0.1:8080/mcp" \
  -H "Authorization: Bearer ${TRIAGE_MCP_KEY_LOCAL}" \
  -H "Content-Type: application/json" \
  -d '{
    "jsonrpc": "2.0",
    "id": "quickstart-list-open",
    "method": "tools/call",
    "params": {
      "name": "list_open_cases",
      "arguments": {"limit": 5, "include_callback_token": true}
    }
  }' | python3 -m json.tool
```

This is the same discovery mechanism used by the Grok catch-up routine.

## 7. Submit the verdict through the one-time callback

Extract callback fields locally:

```bash
CASE_ID="$(python3 -c 'import json; print(json.load(open("/tmp/1triage-last-case.json"))["case_id"])')"
CALLBACK_URL="$(python3 -c 'import json; print(json.load(open("/tmp/1triage-last-case.json"))["callback_url"])')"
CALLBACK_TOKEN="$(python3 -c 'import json; print(json.load(open("/tmp/1triage-last-case.json"))["callback_token"])')"
```

Submit a structured verdict. This example deliberately marks the controlled test as a false positive:

```bash
curl -fsS -X POST "${CALLBACK_URL}" \
  -H "X-1Triage-Callback-Token: ${CALLBACK_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "verdict": "false_positive",
    "confidence": 0.98,
    "summary": "Controlled local quickstart test alert generated only to verify the ingest-to-verdict path.",
    "recommended_actions": []
  }'
```

Expected result: a `2xx` response with a verdict receipt or equivalent structured acknowledgement.

## 8. Verify storage and one-time behavior

Fetch the case through the admin/context API:

```bash
curl -fsS "http://127.0.0.1:8080/v1/cases/${CASE_ID}" \
  -H "Authorization: Bearer ${TRIAGE_ADMIN_TOKEN}" | python3 -m json.tool
```

Confirm that the case now has a verdict and that the callback token itself is not included in the case record or write-back text.

Try the same token again:

```bash
curl -sS -o /tmp/1triage-second-verdict-response.json -w '%{http_code}\n' \
  -X POST "${CALLBACK_URL}" \
  -H "X-1Triage-Callback-Token: ${CALLBACK_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "verdict": "false_positive",
    "confidence": 0.98,
    "summary": "Controlled local quickstart test alert generated only to verify the ingest-to-verdict path.",
    "recommended_actions": []
  }'
```

Expected target behavior is an idempotent duplicate receipt or an explicit `already_completed`/conflict response. It must not create a second independent verdict or mutate the case as a new investigation result. A different verdict submitted with the same consumed token must be rejected as a conflict.

## 9. Clean up

Stop the 1triage server and the mock services with Ctrl-C in their terminals, then remove local state:

```bash
rm -f /tmp/1triage-local-mocks.py \
      /tmp/1triage-quickstart.yaml \
      /tmp/1triage-quickstart.db \
      /tmp/1triage-quickstart.db-shm \
      /tmp/1triage-quickstart.db-wal \
      /tmp/1triage-last-case.json \
      /tmp/1triage-second-verdict-response.json
```

## What this quickstart does not prove

- It does not test Grok delivery, Grok rate limits, or MCP connector behavior in Grok.
- It does not validate a real SIEM adapter or SIEM write-back.
- It does not measure model calibration, precision, recall, or cost.
- It does not validate production OAuth, TLS, secret management, or network policy.

Use `agents/grok/setup.md` for the Grok-specific path and `docs/evaluation.md` before promoting policies out of shadow mode.
