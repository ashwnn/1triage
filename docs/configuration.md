# Configuration reference

Status: target `v1` configuration schema for the scaffolded implementation. Configuration is one YAML file plus environment/secret-store references. Values shown as `${NAME}` are environment variable references, not literal values. Comments containing `secret-ref` mark values that must come from a secret manager or protected environment variable. No real secret belongs in this file.

The runtime interpolates environment references throughout the YAML, including
disabled sections. An unset `${NAME}` without `:-default` fails startup; an
explicitly empty value remains empty unless a default is supplied.

## Runtime subset versus target schema

The complete example below describes a target schema, not a promise that every
field is implemented. Unknown keys are generally ignored, except under
`redaction`, where unknown settings fail startup.

| Status | Current behavior and examples |
| --- | --- |
| Implemented | `mode`, `server.bind`/`public_base_url`, `storage.sqlite.path`, default tenant and bootstrap bearer keys, provider adapters and fallback routing, inline policies, supported webhook sinks, outbox `worker_count`/`poll_interval`, provider-state `redaction`, `enrichment`, and fail-closed environment interpolation. |
| Implemented (logprob) | `base_url`, `model`, `api_key`, `timeout`, `top_logprobs`, and `extra_body` for an enabled `type: logprob` adapter. |
| Parsed but ignored | Target-only settings outside provider adapters, such as `server.read_timeout`, `ingest.*.field_map`, and `outbox.backoff`. Unknown top-level sections generate a warning. |
| Not implemented | The target `redaction.patterns`/`apply_before`/`tokenisation` schema, configurable enrichment-source ablation, and the target schema's general allowlists/retention controls. Unknown redaction keys are rejected rather than ignored. |

Each provider adapter requires an explicit `type`; unknown adapter settings,
including target-only provider `retries` and `concurrency`, are rejected.
Invalid durations, unknown modes, and empty hosted-provider API keys also
prevent startup. Mock-provider runs are marked as such even when configured
explicitly or selected by fallback routing.

## Implemented provider-state redaction

The current runtime accepts the following `redaction` section for `serve`,
`eval`, and `replay` (the larger example below is a target schema, not supported
runtime syntax). Unknown redaction settings and invalid regexes stop startup.

```yaml
redaction:
  regexes:
    - pattern: '(?i)secret=[^\s]+'
      replacement: '[REDACTED]'
  tokenize_usernames: false
  tokenize_hosts: false
  tokenize_ips: false
```

Regex rule names are optional. Username tokenization covers typed user/email
entities and occurrences of those values; arbitrary unidentified names need
regex rules. Token mappings are scoped to each provider request. Stored alerts
and outbound case payloads can retain original values inside the trust boundary;
this setting redacts provider state, not outbound cases or logs.

## Runtime enrichment

Enrichment has its own `enrichment.mode`, independent of shadow/enforce mode.
Legacy quickstart settings such as `enabled`, `tiers`, and `cache` are
accepted with a warning and continue to use local mode. Replace the old section
with the format below to configure sources.

| Mode | Behavior |
| --- | --- |
| `off` | No enrichment facts or lookups. The deterministic injection guard still evaluates the alert. |
| `local` (default) | Local heuristics and optionally operator-supplied files and SQLite context. No enrichment requests leave the service. |
| `live` | Local mode plus enabled passive providers on ingestion. Setting this mode does not enable any provider by itself. |
| `frozen` | Local heuristics and configured immutable snapshots; no live providers or mutable SQLite context. |

`eval` and `replay` can use configured files and trusted fixtures but never
access live enrichment or the serving database. A `live` configuration
is treated as `local` by those commands, without resolving any enrichment
credentials. Both commands use the configured `tenancy.default_tenant` for
pinned tenant context and record the loaded file hashes in the manifest.
Resume checks those hashes before adding scores. `analyze` consumes saved
scores only. Don't enrich historical benchmark alerts with current reputation.

### Local files and history

- `allowlist`: tenant-scoped CSV or JSON accepted by the built-in allowlist
  adapter. CSV uses `entity_type,value,classification,label`; configure
  `path`, `captured_at` (RFC 3339), and `tenant`.
- `geoip` is MaxMind MMDB, `kev` is the CISA catalog JSON, and `epss` is
  FIRST CSV or JSON. Each takes `path`, `captured_at`, and an optional
  `tenant`. Set capture times to when the data was available, not when a
  historical alert occurred. The engine skips a snapshot captured after the
  alert timestamp.
- `context_snapshot` points to a JSON file with `captured_at` and typed
  `records`. Asset, egress, and maintenance entries require a tenant;
  other records may be shared. For example:

```json
{
  "captured_at": "2026-01-01T00:00:00Z",
  "records": [
    {"kind":"asset","tenant":"default","entity_type":"host","entity":"web01","asset_role":"web","criticality":"high"},
    {"kind":"egress","tenant":"default","entity_type":"ip","entity":"192.0.2.20","corporate_egress":true},
    {"kind":"maintenance","tenant":"default","entity_type":"host","entity":"web01","change_id":"CHG-123","starts_at":"2026-01-02T01:00:00Z","ends_at":"2026-01-02T02:00:00Z"},
    {"kind":"known_good_hash","entity_type":"hash","entity":"0123456789abcdef0123456789abcdef"},
    {"kind":"asn","entity_type":"ip","entity":"192.0.2.20","asn":64500,"asn_type":"enterprise"},
    {"kind":"attack","entity_type":"other","entity":"T1059","name":"Command and Scripting Interpreter","tactics":["execution"]}
  ]
}
```

`store_context: true` additionally reads tenant-scoped active SQLite
signals as of the alert time (typed CMDB asset/criticality, egress and
maintenance fields) and the latest prior disposition per matching case in a
bounded time window. It omits history facts when no matching disposition exists.
Paths are relative to the process working directory or absolute.

### Live passive providers

Use provider names as keys under `enrichment.providers`; each requires
`enabled: true` to run. Set `api_key_env` to a bare environment variable
**name**, not the credential or a `${...}` expression.

| Provider | Credential / notes |
| --- | --- |
| `abuseipdb`, `greynoise`, `virustotal` | API key for AbuseIPDB and VirusTotal; optional key for GreyNoise Community. Check commercial-use terms before enabling public API tiers. |
| `threatfox`, `urlhaus`, `malwarebazaar` | abuse.ch Auth-Key; IOC, URL/host or hash metadata only. |
| `rdap`, `shodan`, `hashlookup` | No key. RDAP uses fixed .com, .net and .org registry endpoints; Shodan uses InternetDB; CIRCL is limited to matched NSRL reference hashes for `known_good`. |
| `ipinfo`, `otx` | IPinfo Lite token or OTX API key. |
| `misp` | API key and an administrator-configured fixed HTTPS attribute-search `endpoint`. |

Provider timeouts, request limits, and positive/negative cache TTLs are
configurable per provider. Defaults: 1 s timeout, 4 requests/minute, 100/day,
2 concurrent calls, 6 h positive TTL, 10 min authoritative no-data TTL, and a
shared 1.5 s enrichment deadline per alert. Cache entries are tenant-scoped.
Timeouts, rate limits, and provider errors are not cached as negative results.
SQLite case decisions store lookup status, a hashed entity reference, evidence
and retrieval times, and whether the cache was used. Diagnostic bodies and
credentials are not persisted. Missing enrichment does not stop triage.

Private/internal addresses and domains, identity fields and URLs with userinfo,
queries or fragments are not sent to external providers. Configure
`internal_domain_suffixes` for your organization. Lookups never fetch alert
URLs, upload files, or submit objects to a scan service. An external provider
still learns each allowed indicator it receives; enable sources according to
your data-sharing policy.

## Complete annotated example

```yaml
version: 1

# Installations start in shadow mode. Decisions and policy outcomes are recorded,
# but alerts are not dropped and agent webhooks are not sent until enforce mode is approved.
mode: shadow                         # shadow | enforce

# The data model is tenant-aware from day one. Most self-hosted installs use one
# default tenant; multi-tenant hosting is a later hardening phase.
tenancy:
  default_tenant: "default"
  multi_tenant_enabled: false

server:
  bind: "0.0.0.0:8080"
  public_base_url: "https://1triage.example.com"
  read_timeout: "10s"
  write_timeout: "10s"
  idle_timeout: "60s"
  max_body_bytes: 1048576
  shutdown_timeout: "20s"

  # Normally TLS terminates at an ingress/reverse proxy. Native TLS is optional.
  tls:
    enabled: false
    cert_file: "/etc/1triage/tls.crt"
    key_file: "${TRIAGE_TLS_KEY_FILE}"      # secret-ref path, not key material

  callbacks:
    one_time_tokens: true
    token_ttl: "24h"
    rotate_on_redelivery: true

  mcp:
    enabled: true
    path: "/mcp"
    max_request_bytes: 262144
    tool_timeout: "20s"
    rate_limit:
      requests_per_minute: 120
      burst: 20

storage:
  type: sqlite                         # sqlite | postgres

  sqlite:
    path: "/var/lib/1triage/1triage.db"
    wal: true
    busy_timeout: "5s"

  postgres:
    # Used only when type: postgres.
    url: "${TRIAGE_POSTGRES_URL}"       # secret-ref: often contains credentials
    max_connections: 10
    connect_timeout: "5s"

  retention:
    raw_alerts: "30d"
    alerts: "180d"
    cases: "180d"
    decisions: "400d"
    verdicts: "400d"
    audit_events: "400d"
    expired_enrichment: "7d"

auth:
  ingest:
    sources:
      # HMAC is preferred when the SIEM/plugin can sign bodies.
      sentinel-prod:
        type: hmac_sha256
        tenant_id: default
        secret: "${TRIAGE_INGEST_HMAC_SENTINEL}"   # secret-ref
        signature_header: "X-1Triage-Signature"
        timestamp_header: "X-1Triage-Timestamp"
        max_clock_skew: "5m"
        require_timestamp: true
        allow_cidrs:
          - "203.0.113.0/24"             # example SIEM egress range; replace

      # Bearer auth is acceptable for simple webhook sources over TLS.
      generic:
        type: bearer
        tenant_id: default
        token: "${TRIAGE_INGEST_BEARER_GENERIC}"   # secret-ref
        allow_cidrs: []

      wazuh-manager:
        type: bearer
        tenant_id: default
        token: "${TRIAGE_INGEST_BEARER_WAZUH}"     # secret-ref
        allow_cidrs:
          - "198.51.100.20/32"           # example manager address; replace

  # Administrative/read API access. Keep separate from ingest and agent keys.
  # This bootstrap credential can create/revoke tenant keys through
  # POST /v1/admin/tenants/{tenant}/keys. Keys created there are shown once;
  # at rest 1triage stores only their SHA-256 hashes, scopes, labels, and
  # revocation metadata.
  admin:
    type: bearer
    token: "${TRIAGE_ADMIN_TOKEN}"        # secret-ref

  mcp:
    # Preferred for production. 1triage validates issuer, audience, expiry,
    # signature, and scopes. Use one or both of oauth/api_keys.
    oauth:
      enabled: true
      issuer: "https://login.microsoftonline.com/<tenant-id>/v2.0"
      audience: "api://1triage"
      jwks_url: "https://login.microsoftonline.com/<tenant-id>/discovery/v2.0/keys"
      scope_claim: "scp"

    # Development/simple connector fallback. Use long random values in production.
    # These are bootstrap key records: first-start import stores hashes, not
    # plaintext values. Ongoing rotation should use the admin key endpoint.
    api_keys:
      - name: grok-soc-bot
        tenant_id: default
        value: "${TRIAGE_MCP_KEY_GROK}"   # secret-ref
        scopes:
          - case:read
          - raw:read
          - enrichment:read
          - enrichment:request
          - verdict:write

  # Optional additional transport restrictions for all inbound HTTP endpoints.
  mtls:
    enabled: false
    client_ca_file: "/etc/1triage/client-ca.pem"
    require_for:
      - ingest
      - mcp

ingest:
  generic:
    enabled: true
    path: "/v1/ingest/generic"
    auth_source: generic

    # Values are dot-path expressions evaluated against the incoming JSON;
    # implementations may support full JMESPath for advanced mappings. The raw
    # key can retain the original document, subject to redaction and size caps.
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

  syslog:
    enabled: false
    bind: "0.0.0.0:5514"
    format: cef                         # cef | rfc5424
    auth_source: generic

  # Pull adapters are optional and SIEM-specific. Example shape:
  pull_sources:
    - name: sentinel-incidents
      type: sentinel
      enabled: false
      workspace: "<workspace-or-tenant-reference>"
      api_endpoint: "https://management.azure.com"
      auth:
        type: entra_managed_identity
        client_id: "${AZURE_CLIENT_ID}"  # env-ref, usually not secret
      cursor_store: storage
      poll_interval: "60s"

packs:
  directory: "/etc/1triage/packs"
  default: "soc-triage/v1"
  validate_at_startup: true
  selection:
    - name: sentinel-default
      match:
        source: sentinel-prod
      pack: "soc-triage/v1"
    - name: identity-pack-example
      match:
        rule_regex: ".*(mfa|signin|login).*"
      pack: "identity-triage/v1"

providers:
  # System One decision-model adapters. The core is model-agnostic; these are wire-format adapters.
  adapters:
    openrouter-main:
      type: openrouter
      enabled: true
      base_url: "https://openrouter.ai"   # adapter posts to /api/alpha/decisions
      api_key: "${OPENROUTER_API_KEY}"    # secret-ref
      model: "<openrouter-decision-model-id>"
      timeout: "4s"
      retries: 2
      retry_backoff: "250ms"
      concurrency: 8
      max_input_tokens: 24000

    foundry-main:
      type: foundry
      enabled: false
      endpoint: "https://<azure-ai-resource>.services.ai.azure.com"
      model: "Microsoft-Decision-1"
      auth:
        type: entra_managed_identity
        client_id: "${AZURE_CLIENT_ID}"   # env-ref, usually not secret
      timeout: "4s"
      retries: 2
      concurrency: 8

    local-dev:
      type: local
      enabled: true
      endpoint: "http://127.0.0.1:9910/decide"
      model: "security-one-27b-local"
      auth:
        type: bearer
        token: "${TRIAGE_LOCAL_DECISION_TOKEN}"   # secret-ref; loopback mock may ignore it
      timeout: "3s"
      retries: 1
      concurrency: 4
      calibrated: false                   # until measured on local data

    mock-dev:
      type: mock
      enabled: false
      model: "mock-decision-v1"
      calibrated: false                   # deterministic test double, never production-calibrated

    logprob-fallback:
      type: logprob
      enabled: false
      base_url: "https://<openai-compatible-endpoint>"
      api_key: "${LOGPROB_ENDPOINT_API_KEY}"   # secret-ref
      model: "<openai-compatible-model>"
      timeout: "6s"
      retries: 1
      concurrency: 2
      calibrated: false                   # logprob emulation is uncalibrated

    custom-example:
      type: custom
      enabled: false
      endpoint: "https://decisions.example.internal/decide"
      auth:
        type: bearer
        token: "${CUSTOM_DECISION_API_KEY}"    # secret-ref
      timeout: "4s"
      request_mapping:
        state: "$.state"
        questions: "$.questions"
      response_mapping:
        answers: "$.answers"
        model_version: "$.model_version"
        usage: "$.usage"

  routing:
    default: openrouter-main
    fallback_chain:
      - foundry-main
      - local-dev
    rules:
      - name: restricted-sources-stay-local
        match:
          source: restricted-siem
        use: local-dev

      # Example cascade shape: cheap model first, stronger model only in an
      # uncertainty band. Exact band thresholds are fitted by `1triage eval`.
      - name: default-cascade
        match:
          source: "*"
        cascade:
          first: openrouter-main
          second: foundry-main
          uncertainty_band: [0.45, 0.65]

  decision_cache:
    enabled: true
    ttl: "24h"
    key_fields:
      - fingerprint
      - pack_hash
      - model
      - model_version

enrichment:
  mode: local                        # off | local | live | frozen
  store_context: false               # opt in to SQLite signals and prior dispositions
  # context_snapshot: "/etc/1triage/context.json"
  # allowlist:
  #   path: "/etc/1triage/approved-egress.csv"
  #   captured_at: "2026-01-01T00:00:00Z"
  #   tenant: default
  # geoip, kev, epss have the same path/captured_at shape
  internal_domain_suffixes: [".corp.example"]
  tier1_budget_ms: 1500
  providers:
    greynoise:
      enabled: false
      api_key_env: GREYNOISE_API_KEY  # optional for the Community endpoint
      timeout_ms: 1000
      requests_per_minute: 4
      daily_quota: 100
      max_concurrency: 2
      cache_ttl_secs: 21600
      negative_cache_ttl_secs: 600
    threatfox:
      enabled: false
      api_key_env: ABUSE_CH_AUTH_KEY
    hashlookup:
      enabled: false

policy:
  # Policy semantics mirror packs/soc-triage/v1/policy.yaml: first matching
  # rule wins, expressions are deterministic boolean combinations over typed
  # probabilities/facts, and model output is never evaluated as instructions.
  evaluation: first_match
  fail_open: true                         # model failure escalates unscored; must stay true

  # Fallthrough when no rule claims the alert: record/write back as an
  # annotation, but do not spend an agent run. Must never be drop by default.
  default_action: annotate

  policies:
    # Keep prompt-injection review first so attacker-controlled instructions can
    # never fall through to a drop rule.
    - name: prompt-injection-review
      when: "is_prompt_injection >= 0.50"
      action: escalate
      sink: grok-soc-bot

    # Uncertainty escalates, never drops.
    - name: uncertain
      when: "verdict.confidence < 0.50"
      action: escalate
      sink: grok-soc-bot

    - name: escalate
      when: "is_malicious >= 0.70 or severity.score >= 3.0 or needs_human >= 0.60"
      action: escalate
      sink: grok-soc-bot

    # In shadow mode this drop rule is inert while its would-drop precision is
    # measured. Before enforce-mode promotion, delete it unless local evaluation
    # justifies drop automation. The rules above prevent uncertain or
    # injection-flagged alerts from reaching it.
    - name: drop-obvious-fp
      when: "verdict.false_positive >= 0.95 and severity.score < 1.0"
      action: drop

redaction:
  enabled: true
  fail_closed: true                     # refuse external decision calls if redaction fails
  apply_before:
    - decision_provider
    - outbound_case
    - logs

  # Keep only fields required for triage. Source-specific lists can narrow this further.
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
      - parent_process
      - file_path
      - hash
      - url
      - outcome

  max_field_bytes:
    message: 4096
    command_line: 2048
    url: 1024
    raw_payload: 16384

  # Regexes are applied before provider egress. Keep replacements typed so the
  # model can tell that redaction happened.
  patterns:
    - name: aws-access-key-id
      regex: "\\b(A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}\\b"
      replacement: "[REDACTED:AWS_ACCESS_KEY_ID]"
    - name: bearer-token
      regex: "(?i)bearer\\s+[a-z0-9._~+/=-]{12,}"
      replacement: "Bearer [REDACTED]"
    - name: generic-password-field
      regex: "(?i)(password|passwd|pwd|secret|api[_-]?key)\\s*[:=]\\s*[^\\s,;]+"
      replacement: "$1=[REDACTED]"

  # Optional reversible tokenisation for operators who can detokenise inside the
  # trust boundary. Tokenisation key material must come from a secret manager.
  tokenisation:
    enabled: false
    key: "${TRIAGE_TOKENISATION_KEY}"     # secret-ref
    usernames: preserve                   # preserve | tokenise | hash
    hosts: preserve                       # preserve | tokenise | hash
    internal_ips: preserve                # preserve | tokenise

sinks:
  grok-soc-bot:
    type: grok
    enabled: false
    webhook_url: "${GROK_ROUTINE_WEBHOOK_URL}"   # secret-ref: sensitive URL
    webhook_key: "${GROK_ROUTINE_WEBHOOK_KEY}"   # secret-ref
    max_payload_bytes: 16384
    max_untrusted_excerpt_chars: 2400
    rate_limit:
      runs_per_hour: 150                  # below Grok's per-routine cap
      burst: 1
    grouping:
      enabled: true
      window: "10m"
      max_alerts_per_case: 25
    delivery:
      timeout: "10s"
      max_attempts: 5
      retry_backoff: exponential
      verdict_timeout: "2h"
      fallback_sink: generic-security-webhook
    digest:
      enabled: true
      interval: "1h"
      max_cases: 20

  generic-security-webhook:
    type: generic_webhook
    enabled: false
    url: "https://automation.example.com/1triage/cases"
    hmac_secret: "${GENERIC_WEBHOOK_HMAC_SECRET}"   # secret-ref
    signature_header: "X-1Triage-Signature"
    timestamp_header: "X-1Triage-Timestamp"
    idempotency_header: "X-1Triage-Idempotency-Key"
    max_payload_bytes: 16384
    max_untrusted_excerpt_chars: 2400
    timeout: "10s"
    rate_limit:
      requests_per_minute: 60

  sentinel-writeback:
    type: sentinel_writeback
    enabled: false
    workspace_id: "<log-analytics-workspace-id>"
    auth:
      type: entra_managed_identity
      client_id: "${AZURE_CLIENT_ID}"      # env-ref, usually not secret
    write:
      incident_comment: true
      tags: true
      severity: false
      status: false                         # do not auto-close by default
      custom_table: true

outbox:
  backend: storage
  worker_count: 2
  poll_interval: "1s"
  lease_timeout: "30s"
  max_attempts: 8
  backoff:
    initial: "5s"
    multiplier: 2.0
    max: "15m"
  dead_letter:
    enabled: true
    alert_after_attempts: 8

observability:
  logging:
    level: info                           # trace | debug | info | warn | error
    format: json                          # json | text
    log_request_bodies: false
    redact_headers:
      - authorization
      - x-api-key
      - x-1triage-signature
      - x-1triage-callback-token
    redact_fields:
      - callback_token
      - webhook_key
      - api_key
      - secret

  metrics:
    enabled: true
    bind: "127.0.0.1:9090"
    path: "/metrics"

  tracing:
    enabled: false
    otlp_endpoint: "http://127.0.0.1:4317"
    service_name: "1triage"
    sample_ratio: 0.1

  audit:
    append_only: true
    record_decision_input_hash: true
    record_policy_input_hash: true
    record_delivery_payload_hash: true
    include_raw_payloads: false
```

## Key notes

### Durations and sizes

Durations use a number plus suffix: `ms`, `s`, `m`, `h`, or `d` where retention semantics require days. Sizes are byte integers (`1048576`) rather than unit strings in this schema.

### Environment references

`${NAME}` means “read `NAME` at process startup”. Implementations may additionally support secret-store indirection (for example `${secret:kv/1triage/openrouter}`), but file values must never be actual credentials. Fields marked `secret-ref` must not be logged, included in diagnostics, or written back to SIEM comments.

### Shadow/enforce mode resolution

Top-level `mode` is the operator-controlled runtime enforcement switch in the one-file configuration. Versioned policy files such as `packs/soc-triage/v1/policy.yaml` use engine-readable `shadow_mode` plus operator-facing `metadata.mode` as a mirror; those two must never contradict. When a packaged policy is selected, startup must translate top-level `mode` into the effective `shadow_mode` deliberately: `shadow` means `shadow_mode: true`, while `enforce` means `false`. Promoting a shadow-default packaged policy to enforce must emit a prominent warning/audit event; silent promotion is not acceptable.

### Inline versus packaged policy

The nested `policy` example documents the one-file form. A deployment may instead select a versioned policy artifact from `packs/`; in either case the engine semantics are the same: first match wins, `drop`/`annotate`/`escalate` are the only actions, uncertainty never drops, prompt-injection review precedes drop, and provider failure escalates unscored.

### HMAC webhook signatures

For the outbound `generic_webhook` sink, the canonical signing string is:

```text
unix_timestamp_seconds + "." + raw_body_bytes
```

The signature header value is `sha256=` followed by lowercase hex `HMAC-SHA256(secret, canonical_string)`. Receivers verify the timestamp within their clock-skew window, compare signatures constant-time, and use `X-1Triage-Idempotency-Key` to deduplicate retries.

Inbound source HMAC uses the stronger method/path/timestamp/body-hash canonical form described in `docs/security.md` unless a SIEM-specific plugin cannot construct it. Document any integration-specific deviation rather than silently accepting multiple schemes.

### Provider adapter types

Recognized decision-provider types are:

- `openrouter`
- `foundry`
- `native`
- `local`
- `logprob`
- `custom`
- `mock` (development/test only; deterministic and uncalibrated)

Adapter capability negotiation determines supported question types and context limits. `logprob` adapters must always be treated as uncalibrated unless a separate measured calibration artifact is configured.

### Scopes for MCP credentials

Use least privilege:

| Scope | Allows |
|---|---|
| `case:read` | `get_case`, `list_open_cases`, `search_related` |
| `raw:read` | `get_raw_alert` |
| `enrichment:read` | `get_enrichment` |
| `enrichment:request` | `enrich_entity` tier-2/on-demand lookups |
| `verdict:write` | `post_verdict` and access to case callback tokens through MCP |

A read-only reporting integration should not receive `verdict:write` or `enrichment:request`. Non-MCP API keys should be narrower still: source keys use `ingest`, operational context producers use `signals`, and read-only operators use `read`/`case:read` rather than agent write scopes. The bootstrap `admin` credential is break-glass/operator access and implies all scopes; it must not be configured as a routine agent or ingest credential.

### Safe defaults that should not be weakened casually

- `mode: shadow` until replay/evaluation justifies enforce mode.
- The `uncertain` policy stays present and precedes every drop rule.
- The `prompt-injection-review` policy stays first and precedes every drop rule.
- `policy.fail_open: true` remains unchanged.
- `redaction.fail_closed: true` when using hosted decision providers.
- `enrichment.egress.block_private_ips: true`.
- `virustotal.upload_files: false` (hashes only, never files).
- SIEM write-back `status: false` unless the organization explicitly approves automatic status changes after evaluation.
- `observability.logging.log_request_bodies: false`.

### Validation expectations

At startup the server should:

1. parse the YAML and reject unknown duplicate keys;
2. resolve all environment references used by enabled components;
3. validate question packs against selected provider capabilities;
4. reject policy references to undefined sinks;
5. reject external enrichment providers without entity-type allow-lists;
6. warn or fail when `public_base_url` is not HTTPS outside local development;
7. fail when enforce mode has no durable outbox backend configured.
