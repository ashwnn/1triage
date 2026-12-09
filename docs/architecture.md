# 1triage architecture

Status: implementation architecture for the current scaffold. It follows `PLAN.md`; external SIEM and Grok behavior still has to be validated in integration environments as those adapters are built.

## System context

1triage is a narrow triage gate between SIEMs and always-on investigation agents. It receives alerts, enriches them, obtains typed decision probabilities, applies deterministic policy, and delivers only escalations. It does not generate prose, act as a SIEM, or perform containment.

```text
SIEM ─► Ingest ─► Normalise ─► Pre-filter ─► Enrich ─► Decision engine ─► Policy ─► Outbox ─► Sinks
(push/pull)       (OCSF-like)  (dedupe,      (intel,    (question pack,    (thresholds, (durable,  (Grok Bot webhook,
                               suppress,     context,   model routing)     routing)     retried)   generic webhook,
                               sample)       signals)                                              SIEM write-back)
                                                ▲              ▲                                        │
                                                │              └──────── Verdict API / MCP ◄────────────┘
                                        cache + budgets               (agent feedback, labels)
```

## Runtime crates

| Crate | Responsibility |
|---|---|
| `triage-core` | Internal `Alert`/`Case` model, entity model, question-pack parsing and validation, canonical decision contract, deterministic policy engine |
| `triage-providers` | `DecisionProvider` implementations: `openrouter`, `foundry`, `native`, `local`, `logprob`, `custom`, plus a development-only uncalibrated `mock`; capability negotiation, timeouts, retries |
| `triage-enrich` | `Enricher` implementations, entity normalization, fact normalization, cache, budgets, tier execution, provenance |
| `triage-ingest` | SIEM-specific push/pull adapters, source authentication hooks, source-to-`Alert` normalization, generic ingest and syslog/CEF input |
| `triage-sinks` | Delivery adapters for Grok webhooks, generic signed webhooks, and SIEM write-back; sink-specific rate limits and receipt handling |
| `triage-server` | HTTP API, `/mcp` tool endpoint, verdict callback, signals API, outbox worker, correlation/case assembly, persistence wiring |
| `triage-cli` | `1triage` command line: `serve`, `score`, `replay`, and `eval` workflows |

`crates/core` must remain provider- and SIEM-independent. Adapters translate wire formats at the edges.

## Alert lifecycle

1. **Ingest.** A SIEM pushes to an endpoint such as `POST /v1/ingest/generic`, or a pull adapter polls the SIEM with a cursor. The source is authenticated before parsing or enrichment.
2. **Normalize.** The ingest adapter maps the payload into the internal OCSF-aligned `Alert`: stable source ID, source type, rule, severity, event time, entities, MITRE labels, and a retained raw payload.
3. **Pre-filter.** A deterministic fingerprint deduplicates repeats, collapses identical alerts in a time window, applies allow/suppress lists, and samples raw-log mode if enabled. No model call is made when a cheap rule already settles the outcome.
4. **Correlate.** Alerts sharing strong entities or rule/entity patterns inside a configurable window are attached to one case. The case can contain an ordered sequence such as failed sign-in → successful sign-in → new MFA device.
5. **Enrich tier 0/1.** Entity facts are collected under latency, rate, quota, and cost budgets. Tier 0 is local/free; tier 1 is fast external lookup. Facts are normalized to `{source, entity, key, value, confidence, observed_at}` rather than passed through as raw provider responses.
6. **Build state.** The state builder emits compact JSON for the decision model. It applies field allow-lists, deterministic truncation, and redaction/tokenisation before any external provider call.
7. **Decide.** The router selects a provider and question pack. The canonical request is `state` plus typed questions (`noul`, `choice`, `score`); the response is typed answers plus provider, model, model version, and usage. Results may be cached by `(fingerprint, pack hash, model version)`.
8. **Optional tier 2.** If `needs_more_context` is high or the first decision is uncertain, slow/metered enrichment can run and the case is re-decided. Tier-2 use is bounded and audited.
9. **Apply policy.** The policy engine evaluates deterministic expressions over typed answers and enrichment facts. Actions are `drop`, `annotate`, or `escalate`. Model output is data, never instructions. Uncertainty escalates rather than drops. High prompt-injection probability marks the case and forces human/agent attention.
10. **Persist and queue.** Every alert, decision, policy match, and case transition is persisted before delivery. Escalations enter the durable outbox.
11. **Deliver.** A sink sends a compact `1triage.case/v1` payload. Grok delivery uses bearer-key webhook authentication, per-sink token-bucket rate limiting, grouping, retries, and overflow digesting. A webhook `2xx` is only a receipt, not proof of investigation.
12. **Investigate.** The agent uses `/mcp` tools to fetch the case, enrichment, related history, and optionally raw alerts or tier-2 enrichment.
13. **Verdict.** The agent submits a structured verdict to `POST /v1/cases/{case_id}/verdict` directly or through the `post_verdict` MCP tool. A one-time, case-scoped callback token prevents unrelated writes. The verdict becomes a label and is written back to the SIEM according to configured sinks.

## Canonical contracts

### Decision provider

```text
capabilities() -> supported question types, context size, modalities, calibration metadata
decide(state, questions) -> typed answers + provider/model/version + usage
```

Provider adapters do not encode triage policy. Routing supports a single provider, cascades, ensembles, and fallback chains. Thresholds are versioned per `(model, pack)` because calibration is not portable across providers.

### Question pack

The default pack is `soc-triage/v1`:

- `is_malicious` (`noul`)
- `verdict` (`choice`): `malicious`, `suspicious`, `benign_authorized`, `false_positive`, `cannot_tell`
- `severity` (`score`): Informational, Low, Medium, High, Critical
- `needs_human` (`noul`)
- `attack_tactic` (`choice`)
- `is_prompt_injection` (`noul`)
- `needs_more_context` (`noul`)

Packs are versioned YAML. Every `choice` has an abstain option, and each question asks exactly one thing.

### Outbound case

Escalations use schema `1triage.case/v1` and carry:

- `case_id`, source/SIEM metadata, and grouped alert summaries;
- decision answers, policy name, model identity, and pack hash/version;
- typed enrichment facts with provenance;
- bounded untrusted excerpts, clearly labelled as data, plus an explicit `untrusted_data_notice`;
- `context_url`, `callback_url`, and one-time `callback_token`.

The payload is intentionally small. The reference builder uses a 16 KiB serialized-payload cap and a 2400-character combined untrusted-excerpt cap; if the cap is exceeded, the excerpt is replaced by an omission marker rather than dropping alert IDs. For compactness, per-alert entities may be encoded as a map keyed by entity kind, whereas canonical API/MCP views preserve typed `{kind, value}` entries. Full context is available through authenticated API/MCP access.

## HTTP surfaces

| Surface | Purpose |
|---|---|
| `POST /v1/ingest/generic` | Generic JSON alert ingest with per-source field mapping |
| `POST /v1/ingest/{source}` | Source-named ingest endpoint used by thin SIEM-side integrations |
| `POST /v1/signals` | Operational context pushed by other systems (deployments, maintenance, pentest windows, travel) |
| `POST /v1/admin/tenants/{tenant}/keys` | Admin-only creation of tenant-scoped API keys; plaintext key is returned once and only its hash is stored |
| `GET /v1/cases` | Authenticated case listing for operators/read models |
| `GET /v1/cases/{case_id}` | Case context referenced by `context_url`; authenticated |
| `POST /v1/cases/{case_id}/verdict` | One-time structured verdict callback |
| `POST /mcp` | JSON-RPC-ish MCP-style tool endpoint used by investigation agents |
| `GET /healthz` | Liveness for deployment checks |
| `GET /readyz` | Readiness, including store/pipeline wiring |
| `GET /metrics` | Prometheus metrics, normally bound privately or protected |

SIEM-specific ingest endpoints can be added without changing the core pipeline. All rows in the store carry `tenant_id`; single-tenant deployments use a default tenant, while later multi-tenant hosting can isolate keys, packs, sinks, and cases without changing the data model.

The signals API accepts compact operational facts rather than arbitrary automation commands: `entity_type`, `entity`, `key`, `value`, optional `source`, and optional validity window (`starts_at`/`ends_at`). Examples include maintenance windows, deployment events, pentest windows, travel, and crown-jewel asset context.

SIEM-side integrations should use the canonical `1triage.ingest/v1` alert envelope described by `integrations/common/ingest-envelope.schema.json`: stable `external_id`, `occurred_at`, `title`, severity/rule/entity fields, and the original alert under `raw`. Older thin-plugin diagnostic wrappers that place the alert under `payload.alert` are not interchangeable with that canonical envelope and require explicit source-specific normalization. In all cases, authentication and the path (`/v1/ingest/{source}`), not unauthenticated envelope fields, determine the authoritative tenant/source identity.

## Policy and delivery semantics

- **Shadow mode is the default installation posture.** Decisions and hypothetical actions are recorded, but nothing is dropped or delivered until policy is promoted.
- **First-match policy.** Rules are evaluated in order; prompt-injection and uncertainty rules precede any drop rule. The fallthrough `default_action` is normally `annotate`.
- **Fail open.** If all applicable decision providers exhaust their retry budgets, the alert is escalated unscored. Model unavailability must not silently discard or close alerts.
- **At-least-once delivery.** The outbox persists sink attempts with backoff and dead-letter state. Receivers and verdict handling must tolerate duplicates.
- **Delivery completion is verdict-based for agents.** For Grok, a webhook receipt means only acceptance. `1triage` re-notifies, digests, or falls back when no verdict arrives within the sink's timeout.
- **No action authority.** Verdict callbacks and policy outcomes can annotate, tag, or recommend; they do not execute containment. Response actions belong to separate human-approved systems.

## Storage

SQLite is the default embedded store; Postgres is the optional multi-instance store. The logical tables are:

- `tenants` — tenant identity for single-tenant and hosted multi-tenant operation;
- `api_keys` — SHA-256 hashes, scopes, labels, creation/revocation metadata for bearer keys;
- `alerts` — normalized alert metadata and immutable source references;
- `raw_alerts` — bounded raw payloads with retention/redaction metadata;
- `entities` — normalized users, hosts, IPs, domains, hashes, processes, URLs;
- `cases` and `case_alerts` — grouped escalations and lifecycle state;
- `enrichment_facts` — typed facts, provenance, timestamps, cache expiry;
- `decisions` — request/answer metadata, provider/model/version, pack hash, usage, latency;
- `policy_results` — matched rules and resulting actions, including shadow decisions;
- `deliveries` — outbox state, attempts, receipts, rate-limit events, dead letters;
- `verdicts` — agent/analyst conclusions used as labels;
- `signals` — externally supplied operational context;
- `enrichment_cache` — provider-independent normalized fact cache with provenance and expiry;
- `audit_events` — append-only security and lifecycle events.

Raw payloads are retained separately from normalized metadata so retention and redaction can be stricter for high-risk content.

## Enrichment architecture

Each enrichment adapter implements:

```text
supports(entity_type) -> bool
enrich(entity) -> normalized facts
```

The engine executes tier 0 always, tier 1 concurrently within a total latency budget, and tier 2 only on uncertainty or explicit agent request. It enforces per-provider entity allow-lists, private-indicator egress blocking, negative caching, TTLs, circuit breakers, quotas, and cost caps. Missing enrichment is represented as an explicit fact/marker so the model and policy can distinguish “no evidence” from “lookup not performed”.

## Observability and evaluation hooks

OpenTelemetry traces connect ingest → enrichment → decision → policy → delivery → verdict. Prometheus metrics cover ingest rates, provider latency/cost, cache hit rates, quotas, action mix, outbox depth, sink cap hits, callback latency, and verdict agreement. The same stored records support `1triage replay`, `1triage eval`, drift canaries, and per-enrichment ablation measurements.

## Trust boundaries

The main trust boundaries are:

1. SIEM/source → ingest authentication;
2. internal alert data → redaction/state builder → external decision provider;
3. internal indicators → enrichment egress controller → third-party intelligence provider;
4. 1triage → Grok/generic webhook;
5. agent → authenticated `/mcp` endpoint;
6. agent → one-time verdict callback;
7. 1triage → SIEM write-back.

Controls at these boundaries are specified in `docs/security.md`.
