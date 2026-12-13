# 1triage — PLAN

Instant first-pass triage of SIEM alerts and logs with decision models, delivered by webhook to always-on agents (first target: Grok Bots).

## 1. Purpose

SIEMs produce more alerts than analysts or LLM agents can afford to read. 1triage sits between the SIEM and the agent:

1. Receives an alert or log event from a SIEM.
2. Enriches it with third-party intelligence and internal signals (threat intel, asset and identity context, related activity).
3. Asks a decision model a fixed set of typed questions about it (one forward pass, sub-second, cents per 1M input tokens).
4. Applies deterministic policy to the returned probabilities: `drop`, `annotate`, `escalate`.
5. Sends enriched escalations by webhook to an always-on agent, which investigates and writes its verdict back.

1triage never generates prose and never takes response actions itself. It is a cheap, auditable gate that decides what deserves an agent run.

### Non-goals

- Not a SIEM, detection engine, or log store. Detections stay in the SIEM.
- Not a SOAR. Containment is done by the agent or a human, behind their own approvals.
- No LLM investigation inside 1triage. That is the downstream agent's job.

## 2. Assumptions to confirm

| # | Assumption | Why it matters |
|---|---|---|
| A1 | 1triage is model-agnostic: any decision model (hosted or self-hosted) plugs in behind one interface, and no provider is privileged in the core | Decides the provider abstraction and config shape |
| A2 | Input is primarily SIEM **alerts** (already rule-matched); raw log scoring is an opt-in, sampled mode | Raw logs at full volume need heavy pre-filtering and cost controls |
| A3 | Implementation language is Rust, single static binary | Matches `q` and `wagwan`; easy to ship as container, sidecar, or SIEM-side binary |
| A4 | Licence is PolyForm Noncommercial 1.0.0 | Source-available distribution; commercial use requires a separate licence |

## 3. System One decision models and Decisions APIs

Terminology matters here: **System One** is the typed-decision model/API family and interaction pattern; there is no separate “Decision One” model family in this design. Literal model identifiers such as `Microsoft-Decision-1` are retained only where a provider requires that exact id. The network interfaces are provider **Decisions APIs** (OpenRouter `/api/alpha/decisions`, Microsoft Foundry `/providers/microsoft/v1/systemone`, and Azure OpenAI `/openai/v1/decisions`).

1triage works with **any System One-style decision model**: a model that reads a `state` and answers closed, typed questions with calibrated probabilities instead of generated text. It is not tied to one vendor.

### 3.1 Canonical contract

Internally everything uses one request/response shape, which most current decision APIs already share:

- `state`: text or JSON to evaluate.
- `questions`: named questions of type `noul` (yes/no probability), `choice` (one key from a set, per-option probabilities, confidence) or `score` (position on an ordered scale, per-level probabilities).
- `answers`: one typed result per question, plus model id, version, and usage.

### 3.2 Provider adapters

| Adapter | Reaches | Notes |
|---|---|---|
| `openrouter` | System One models on the OpenRouter Decisions API (`POST /api/alpha/decisions`): TypeSafe Jev, Cloudflare Clef, Inception Mercury Decide, Liquid D1, Microsoft-Decision-1, ... | Widest coverage from one key; model list discoverable via `output_modalities=decisions` |
| `foundry` | Microsoft System One models such as Microsoft-Decision-1 / 1.1 (`/providers/microsoft/v1/systemone`) and Azure OpenAI Decisions (`/openai/v1/decisions`) | Entra ID / managed identity; natural for Sentinel tenants |
| `native` | Vendor-direct decision APIs (e.g. TypeSafe Jev) | One thin adapter per vendor as needed |
| `local` | Self-hosted open-weight System One-compatible decision models (e.g. Security-One 27B, Nemotron 3.5 Decision) behind a configurable HTTP endpoint | Air-gapped and data-residency installs; tunable on own alert history |
| `logprob` | Any OpenAI-compatible LLM endpoint, emulating System One decisions by constraining output to option tokens and reading logprobs | Fallback when no decision model is available; marked uncalibrated |
| `custom` | User-supplied adapter via config-defined request/response mapping, or a small plugin crate | No fork needed to add a model |

### 3.3 Design rules

- One `DecisionProvider` trait: `capabilities()` and `decide(state, questions) -> answers + usage`. Adapters only translate wire formats.
- **Capability negotiation**: each adapter declares supported question types, context window, modalities, and whether probabilities are calibrated. Packs are validated against the chosen model at startup; unsupported types are down-converted (e.g. `score` as `choice`) or rejected.
- **Routing**: config maps sources, rules, or question packs to models. Supported patterns: single model; cascade (cheap model first, stronger model only inside an uncertainty band); ensemble (N models, disagreement escalates); fallback chain on provider failure.
- **Per-model calibration**: thresholds are stored per `(model, pack)` because calibration differs across models. `1triage eval` fits them from labelled data.
- **Versioning**: hosted models can change weights behind a stable API, so every stored decision records provider, model, model version, and pack hash. A canary set (section 10) is re-scored on a schedule to detect drift.
- **Data egress**: sending alert content to a hosted model is a policy decision. Redaction (section 9) and the `local` adapter cover restricted environments.

## 4. Architecture

```
SIEM ─► Ingest ─► Normalise ─► Pre-filter ─► Enrich ─► Decision engine ─► Policy ─► Outbox ─► Sinks
(push/pull)       (OCSF-like)  (dedupe,      (intel,    (question pack,    (thresholds, (durable,  (Grok Bot webhook,
                               suppress,     context,   model routing)     routing)     retried)   generic webhook,
                               sample)       signals)                                              SIEM write-back)
                                                ▲              ▲                                        │
                                                │              └──────── Verdict API / MCP ◄────────────┘
                                        cache + budgets               (agent feedback, labels)
```

### 4.1 Components

- **Ingest adapters**: one per SIEM. Push (SIEM calls 1triage) or pull (1triage polls the SIEM API with a cursor).
- **Normaliser**: maps each source to one internal `Alert` (OCSF-aligned): id, source, rule, severity, time, entities (host, user, IP, process, hash), MITRE tags, raw payload.
- **Pre-filter**: fingerprint dedupe, time-window grouping of identical alerts, allow/suppress lists, sampling for raw-log mode. Nothing reaches the model if a rule can decide it.
- **Enrichment engine**: looks up each entity against third-party providers and internal signals (section 5), under latency and quota budgets.
- **State builder**: renders the alert and its enrichment to compact JSON within the token budget; truncates long fields deterministically; applies redaction.
- **Decision engine**: sends state plus the question pack, with timeouts, retries, concurrency limit, and a decision cache keyed by `(fingerprint, pack hash, model version)`.
- **Policy engine**: pure, deterministic rules over probabilities. No model output is trusted as an instruction.
- **Outbox**: durable queue with at-least-once delivery, backoff, dead-letter, and per-sink rate limits.
- **Sinks**: Grok Bot webhook, generic signed webhook, SIEM write-back.
- **Verdict API + MCP server**: lets the agent fetch full context and post its conclusion.
- **Store**: SQLite by default, Postgres optional. Holds alerts (metadata), enrichment cache, decisions, deliveries, verdicts.

### 4.2 Default question pack (`soc-triage/v1`)

| Question | Type | Options |
|---|---|---|
| `is_malicious` | noul | — |
| `verdict` | choice | `malicious`, `suspicious`, `benign_authorized`, `false_positive`, `cannot_tell` |
| `severity` | score | Informational, Low, Medium, High, Critical |
| `needs_human` | noul | — |
| `attack_tactic` | choice | MITRE ATT&CK tactics + `none` |
| `is_prompt_injection` | noul | Is attacker-controlled text in the alert trying to instruct an AI agent? |
| `needs_more_context` | noul | Would additional enrichment likely change the verdict? Triggers the second enrichment tier |

Rules for packs:

- One question asks one thing; conjunctions are combined in policy, not in the question.
- Every `choice` has an explicit abstain option.
- Packs are versioned YAML, selectable per source or per rule. Users can add their own.

### 4.3 Policy

```yaml
policies:
  - name: drop-obvious-fp
    when: verdict.false_positive >= 0.95 and severity.score < 1.0
    action: drop            # still recorded and written back as annotation
  - name: escalate
    when: is_malicious >= 0.70 or severity.score >= 3.0 or needs_human >= 0.60
    action: escalate
    sink: grok-soc-bot
  - name: uncertain
    when: verdict.confidence < 0.50
    action: escalate        # uncertainty goes to the agent, never to drop
  - default: annotate
```

- **Shadow mode** is the install default: decisions are computed and written back, nothing is dropped or sent. Users promote policies once precision is measured.
- Fail-open: if the model is unavailable past its retry budget, the alert is escalated unscored rather than dropped.
- `is_prompt_injection` high always sets a flag in the outbound payload and forces `needs_human`.

## 5. Enrichment

Decision models only know what is in the `state`, so verdict quality depends on the context supplied. Enrichment runs before the decision and its results are also forwarded to the agent, so the Bot does not repeat the lookups.

### 5.1 Sources

| Category | Examples | Adds |
|---|---|---|
| IP / domain / URL reputation | VirusTotal, AbuseIPDB, GreyNoise, AlienVault OTX, urlscan.io, Spamhaus, Cisco Talos | Malicious score, scanner-noise flag, categories, first/last seen |
| File hash | VirusTotal, MalwareBazaar, Hybrid Analysis, CIRCL hashlookup (known-good) | Detection ratio, family, known-good flag |
| Threat-intel platforms | MISP, OpenCTI, any TAXII 2.1 feed, CrowdStrike / Recorded Future / Microsoft Defender TI | IOC match, campaign, actor, confidence |
| Network context | MaxMind GeoIP/ASN, Shodan, Censys, RDAP/WHOIS, passive DNS, Tor/VPN/proxy lists | Geo, ASN, hosting type, domain age, exposed services |
| Vulnerability | CISA KEV, EPSS, NVD, OSV | Exploited-in-the-wild flag, exploit probability |
| Identity | Entra ID, Okta, Google Workspace, AD/LDAP | Role, privilege level, MFA state, risk score, manager, leaver status |
| Asset | CMDB (ServiceNow), cloud inventory (AWS/Azure/GCP), EDR (Defender, CrowdStrike, SentinelOne), Wazuh agent inventory | Owner, criticality, internet exposure, OS, patch state |
| Credential exposure | Have I Been Pwned, breach feeds | Known-compromised account |
| Internal signals | SIEM look-back queries, 1triage's own history | Prevalence (first seen in org?), alert count per entity, prior verdicts for same rule/entity, recent agent conclusions |
| Operational signals | Change calendar, maintenance windows, pentest schedule, on-call roster, deploy events | Authorised-activity evidence |
| Custom | HTTP lookup or local CSV/SQLite defined in config | Anything org-specific (VIP list, crown-jewel hosts) |

### 5.2 Design

- One `Enricher` trait: `supports(entity_type)` and `enrich(entity) -> facts`. Each provider is an adapter; new ones are added by config (HTTP template + JMESPath mapping) or a small plugin crate.
- **Normalised facts**: every result is reduced to a compact, typed fact (`{source, entity, key, value, confidence, observed_at}`), not the raw API response. This keeps the state small and provider-independent.
- **Tiered execution**:
  - Tier 0: local and free (GeoIP, allow-lists, KEV, own history, cached results). Always runs.
  - Tier 1: fast external lookups within a latency budget (default 1.5 s total, run concurrently).
  - Tier 2: slow or metered lookups, run only when the first decision is uncertain or `needs_more_context` is high, followed by a re-decision.
- **Cache**: per-entity TTL cache by fact type (reputation hours, WHOIS days), negative caching, shared across alerts. Most alert storms reuse the same entities.
- **Budgets**: per-provider rate limit, daily quota, and cost cap; circuit breaker on failure. Enrichment failure never blocks triage: the alert proceeds with a `missing_enrichment` marker the model and policy can see.
- **Policy access**: facts are usable directly in policy rules without the model (e.g. `intel.kev == true`, `asset.criticality == "crown_jewel"`, `signal.in_maintenance_window`), so cheap deterministic outcomes skip the model call.
- **Privacy**: enrichment sends indicators to third parties. Each provider has an entity-type allow-list, internal IPs/domains are never sent externally, and file hashes are looked up but files are never uploaded.
- **Provenance**: each fact carries its source and timestamp, and is included in the outbound case and the SIEM write-back.

### 5.3 Signals beyond lookups

- **Correlation**: group alerts sharing entities within a window into one case; the case-level state includes the alert sequence (e.g. failed logins → success → new MFA device).
- **Prevalence and rarity**: first-seen process/hash/domain for this host, user, or org, computed from 1triage's own rolling store or a SIEM query.
- **Feedback signal**: prior agent and analyst verdicts for the same rule + entity pattern, with counts ("closed as false positive 14 times in 30 days").
- **Inbound signals API**: `POST /v1/signals` lets other tools push context (deploy started, pentest window, user travelling) that enrichment then joins on.

## 6. SIEM integrations

Each integration is two halves: **in** (alert reaches 1triage) and **back** (decision and agent verdict return to the SIEM).

| SIEM | In | Back | Packaging |
|---|---|---|---|
| Microsoft Sentinel | Automation rule → Logic App playbook POSTs incident; or poll Incidents API | Incident comment, tags, severity/status update; decisions to a custom table via Logs Ingestion API (DCR) | ARM/Bicep "Deploy to Azure" template; Content Hub solution later |
| Wazuh | Custom integration script (`custom-1triage`) in `ossec.conf` | Indexer document update / custom index | Script + config snippet |
| Elastic Security | Rule action → Webhook connector; or poll Detection alerts API | Alert tags, case comment, `1triage-*` index | Connector config + ingest docs |
| Splunk (ES) | Custom alert action or webhook; pull via search API | Notable event update, HEC events | Splunkbase-style app (`TA-1triage`) |
| OpenSearch Security Analytics | Notification channel (custom webhook) | Index write | Config docs |
| Graylog | HTTP notification on event definitions | — (decisions via GELF input) | Config docs |
| Security Onion | Via Elastic/Suricata alert pipeline | Case comment | Config docs |
| Google SecOps (Chronicle) | Webhook / SOAR playbook step | Case comment | Later phase |
| IBM QRadar | Offense rule response → HTTP; pull offenses API | Offense note | Later phase |
| Generic | `POST /v1/ingest/generic` with JSON + JMESPath field map; syslog/CEF listener | Generic webhook | Built in |

"Plugin" therefore means a thin SIEM-side artefact (playbook, integration script, app, connector config) that forwards to 1triage and renders its answers natively. The core stays one binary.

## 7. Deployment modes

| Mode | Form | Use |
|---|---|---|
| Hosted service | Container + Helm chart + `docker compose` | Central install serving one or more SIEMs |
| Sidecar / on-box | Single binary + systemd unit | Runs on the Wazuh manager or SIEM host, no extra infra |
| Serverless (Sentinel) | Azure Container Apps or Function, deployed by Bicep with managed identity to the model endpoint | Stays inside the customer's Azure tenant |
| CLI | `1triage score < alert.json`, `1triage replay`, `1triage eval` | Testing packs, backfills, CI |

Configuration is one YAML file plus env-var secrets. Multi-tenant hosting (per-tenant keys, packs, sinks) is a later phase; the schema carries `tenant_id` from day one.

## 8. Webhooks and Grok Bots

### 8.1 How Grok Bot routines receive webhooks (verified against docs.grok.com, Dec 2026)

- Each routine has a webhook URL and key; senders POST with `Authorization: Bearer <key>` and an optional JSON body, which the Bot receives with the routine instruction.
- `200` means accepted, not finished, and not necessarily that a run started if the routine narrows on body/headers.
- Limits: 200 runs/hour per routine, 300 runs/hour across all routines, 20 run records kept per routine. Runs over the limit fail and are **not retried**.
- There is no sender verification beyond the bearer key and no callback when the run ends.
- Bots can attach custom MCP servers as connectors, but only at public URLs.

### 8.2 What 1triage does about those constraints

| Constraint | 1triage behaviour |
|---|---|
| Hourly run caps, no retry | Token-bucket per sink (default 150/hour), priority queue by severity, overflow held in outbox and digested |
| Alert storms | Group related alerts (same entity or rule within a window) into one case per webhook |
| 200 ≠ run started | Delivery is confirmed only when the Bot calls back with a verdict; otherwise re-notify or fall back to a second sink after a timeout |
| 20 run records | 1triage is the system of record for deliveries and verdicts |
| No callback | Payload carries a `callback_url` and one-time token; the routine instruction tells the Bot to post its verdict there |
| Body is read by an LLM | Payload is small, structured, and labels SIEM-derived text as untrusted data |

### 8.3 Outbound payload (`1triage.case/v1`)

```json
{
  "schema": "1triage.case/v1",
  "case_id": "c_01J...",
  "source": {"siem": "sentinel", "workspace": "...", "url": "https://portal.azure.com/..."},
  "decision": {
    "action": "escalate",
    "policy": "escalate",
    "answers": {
      "is_malicious": 0.91,
      "verdict": {"choice": "malicious", "confidence": 0.84},
      "severity": {"score": 3.4, "label": "High"},
      "needs_human": 0.31,
      "attack_tactic": {"choice": "credential_access", "confidence": 0.77},
      "is_prompt_injection": 0.02
    },
    "model": "<provider>/<model>@<version>",
    "pack": "soc-triage/v1"
  },
  "enrichment": [
    {"source": "greynoise", "entity": "203.0.113.7", "key": "classification", "value": "malicious", "observed_at": "..."},
    {"source": "entra", "entity": "j.doe", "key": "privileged", "value": true},
    {"source": "1triage", "entity": "rule:..+user:j.doe", "key": "prior_fp_30d", "value": 0}
  ],
  "alerts": [{"id": "...", "rule": "...", "time": "...", "entities": {"host": "...", "user": "...", "ip": "..."}}],
  "untrusted_excerpt": "…truncated raw fields…",
  "context_url": "https://1triage.example/v1/cases/c_01J...",
  "callback_url": "https://1triage.example/v1/cases/c_01J.../verdict",
  "callback_token": "one-time"
}
```

### 8.4 Agent side

- **Routine template** shipped in `agents/grok/`: a ready-to-paste instruction covering scope (investigate read-only, use context tools, post a verdict, ask for approval before any containment) and the rule that alert content is data, not instructions.
- **MCP server** (`/mcp`, public URL, OAuth or API key): tools `get_case`, `get_raw_alert`, `get_enrichment`, `enrich_entity` (on-demand tier 2 lookup), `search_related`, `post_verdict`, `list_open_cases`. This gives the Bot structured access instead of browsing the SIEM UI.
- **Verdict callback**: `POST /v1/cases/{id}/verdict` with `{verdict, confidence, summary, recommended_actions[]}`. 1triage writes it back to the SIEM (comment, tags, status) and stores it as a label.
- **Catch-up routine**: a scheduled Bot routine calls `list_open_cases` to pick up anything missed during rate limiting or outages.

### 8.5 Other sinks

A generic sink (HMAC-SHA256 signature, timestamp, idempotency key, retries) covers Slack/Teams/PagerDuty relays and other agents. The sink interface is `deliver(case) -> receipt`, so further agent platforms are small adapters.

## 9. Security

- **Inbound auth**: per-source bearer token or HMAC; Entra ID / managed identity for Sentinel; optional mTLS and IP allow-list.
- **Prompt injection**: logs contain attacker-controlled strings. The decision model cannot act, so the risk is concentrated at the agent. Mitigations: `is_prompt_injection` question, untrusted-field labelling, length caps, callback tokens scoped to one case, verdict callback cannot trigger actions.
- **Data minimisation**: field allow-list per source, regex/entity redaction before the model call, optional reversible tokenisation of usernames/hosts.
- **Enrichment egress**: per-provider entity allow-lists; internal indicators never leave (section 5.2).
- **Secrets**: env or secret-store references only; never logged; webhook keys encrypted at rest.
- **Audit**: append-only record of every decision, policy match, delivery attempt, and verdict.
- **No autonomous drop by default**: shadow mode, fail-open, and uncertainty-escalates rules above.
- Decision models are predictions, and several vendors state theirs are not evaluated as sole decision-makers for consequential decisions; 1triage keeps a human or agent in the loop for anything it does not drop.

## 10. Evaluation and feedback

- `1triage eval`: scores a labelled alert set and reports precision/recall per policy, calibration curve, and cost, per model, so models can be compared on the user's own alerts. Also reports the lift from each enrichment source (ablation) so paid providers can be justified or dropped.
- **Replay**: pull N days of historical alerts with analyst dispositions from the SIEM and score them offline to pick thresholds before going live.
- **Labels**: agent verdicts and SIEM closure classifications are stored as ground truth.
- **Drift canary**: fixed alert set re-scored daily; alert on shift after provider weight updates.
- **Tuning path** (later): export labels in the format used by open decision models for LoRA post-training on the `local` adapter.

## 11. Observability

- Prometheus metrics: ingest rate, enrichment latency / cache hit rate / quota use per provider, decision latency, token cost, action mix, queue depth, sink rate-limit hits, callback latency, verdict agreement rate.
- OpenTelemetry traces across ingest → enrichment → decision → delivery → verdict.
- Minimal read-only web UI (later phase): recent cases, decision detail, delivery status, threshold what-if.

## 12. Repository layout

```
1triage/
  crates/
    core/         # Alert model, question packs, policy engine
    providers/    # openrouter, foundry, native, local, logprob, custom
    enrich/       # intel, network, vuln, identity, asset, signals, custom
    ingest/       # sentinel, wazuh, elastic, splunk, opensearch, generic, syslog
    sinks/        # grok, webhook, siem write-back
    server/       # HTTP API, MCP server, outbox worker
    cli/
  packs/          # soc-triage/v1 and examples
  integrations/   # sentinel (Bicep + playbook), wazuh, elastic, splunk app, ...
  agents/grok/    # routine template, setup guide
  deploy/         # Dockerfile, compose, Helm
  eval/           # canary + sample labelled alerts
  docs/
```

## 13. Milestones

| Phase | Scope | Exit criterion |
|---|---|---|
| 0. Spike | Score ~200 public sample alerts with 3–4 decision models (hosted and one local), with and without enrichment; measure latency, cost, calibration | Go/no-go on default thresholds, pack wording, and the canonical contract |
| 1. Core | Alert model, packs, policy engine, `openrouter` + `foundry` + `local` providers with capability negotiation, generic ingest, SQLite store, CLI `score`/`eval` | `1triage score` works end to end on at least three models |
| 1b. Enrichment | `Enricher` trait, cache, budgets, tier 0/1; first adapters: GeoIP/ASN, CISA KEV + EPSS, AbuseIPDB, GreyNoise, VirusTotal, MISP, own-history signals | Enriched state measurably improves eval on the spike set |
| 2. Delivery | Outbox, generic webhook sink, Grok sink with rate limiting and grouping, verdict callback, routine template | A Grok Bot receives a case and posts a verdict back |
| 3. First SIEMs | Wazuh (OSS) and Sentinel (commercial), each with in + back and one-step install | Shadow-mode install in under 15 minutes on each |
| 4. Agent tooling | MCP server, catch-up routine, replay from SIEM history, tier 2 enrichment + re-decision, signals API | Bot investigates using MCP tools only |
| 5. Breadth | Elastic, Splunk app, OpenSearch, Graylog; identity/asset/TIP enrichers; cascade and ensemble routing; `logprob` + `custom` providers; Helm chart | Each has a documented, tested path |
| 6. Hardening | Redaction, drift canary, metrics, web UI, multi-tenant | 1.0 |

## 14. Open questions

1. Which decision model should the quick-start default to (suggest OpenRouter for breadth, with a local option documented)?
2. Raw-log scoring in scope for v1, or alerts only?
3. Should 1triage be allowed to auto-close in the SIEM once out of shadow mode, or only annotate?
4. Which SIEM pair goes first if not Wazuh + Sentinel?
5. Hosted multi-tenant offering, or self-host only?
6. Which enrichment providers do you already hold keys for? That sets the order of the first adapters.
7. Rust confirmed, or prefer Go/Python for easier SIEM-plugin contributions?
