# Security model

Status: security requirements and design controls for the implementation described in `PLAN.md`. They are not a substitute for deployment-specific review, penetration testing, or validation of a particular SIEM/Grok environment.

## Security objectives

1. Preserve alert integrity from SIEM ingest through verdict write-back.
2. Prevent attacker-controlled log content from becoming instructions to a model or agent.
3. Minimize and control data sent to hosted decision and enrichment providers.
4. Constrain agent writes to structured verdicts on specific cases.
5. Fail toward human/agent attention rather than silent loss when uncertain or degraded.
6. Maintain an auditable record of decisions, policy outcomes, deliveries, and verdicts.
7. Keep response/containment outside 1triage unless a separate human-approved system performs it.

## Assets

- Alert and log content, including potentially sensitive identity, host, network, and business data.
- Normalized cases, enrichment facts, verdicts, and analyst labels.
- SIEM credentials and write-back permissions.
- Decision-provider and enrichment-provider API keys.
- Grok webhook URLs/keys and MCP credentials.
- One-time verdict callback tokens.
- Policy configuration, thresholds, question packs, and audit history.
- Availability of the ingest, decision, outbox, and delivery pipeline.

## Actors and trust boundaries

Potential adversaries include:

- external attackers who control strings that appear in logs, URLs, process command lines, file names, e-mail content, or other SIEM fields;
- attackers who can induce a victim system to generate attacker-shaped alerts;
- malicious or compromised upstream systems attempting to spoof/replay alerts;
- compromised or over-privileged agents attempting writes beyond verdicts;
- network attackers attempting credential or token replay;
- curious insiders attempting to read raw alerts or use enrichment as a lookup oracle;
- provider-side compromise, outage, or silent model drift.

Important trust boundaries:

| Boundary | Primary controls |
|---|---|
| SIEM/source → 1triage ingest | per-source bearer/HMAC auth, timestamp replay protection, optional mTLS/IP allow-list, body caps |
| 1triage state builder → decision provider | data minimization, redaction/tokenisation, provider routing, egress policy, no tool authority |
| 1triage → third-party enrichment | entity-type allow-lists, private-indicator blocking, hashes-only file lookup, budgets, TLS |
| 1triage → Grok/generic webhook | HTTPS, bearer/HMAC authentication, compact payload, rate limiting, untrusted-data labelling |
| Agent → `/mcp` | OAuth or scoped API keys, tool-level authorization, request/size/rate limits, audit |
| Agent → verdict callback | case-scoped one-time token, TTL, idempotency, schema validation, no action authority |
| 1triage → SIEM write-back | least-privilege SIEM credential, narrow write types, duplicate detection, audit |

## Threat model and controls

| Threat | Impact | Required controls | Residual risk / notes |
|---|---|---|---|
| Spoofed ingest requests | False cases, wasted model/enrichment spend, poisoned verdict history | Per-source credentials, source binding in config, HMAC or bearer over TLS, optional mTLS/IP allow-list, schema validation | A compromised legitimate source can still send false data; detect through rate/anomaly monitoring |
| Replay of valid ingest requests | Duplicate cases and delivery storms | HMAC timestamp + body hash, nonce/idempotency cache, source event IDs, fingerprint dedupe | Pull-based ingest cursors must also be protected against rollback |
| Prompt injection in alert content | Agent follows attacker instructions, exfiltrates tokens, or invokes tools | Treat all evidence as untrusted data; deterministic prompt-injection detector with a model-independent probability floor; instruction hierarchy in routines; bounded excerpts; prompt-injection question; no non-verdict write tools; callback cannot trigger actions | Cannot be reduced to zero while LLM agents read attacker-controlled text; keep human approval for consequential action |
| Sensitive data sent to hosted model | Privacy/compliance breach | Field allow-list, deterministic truncation, regex/entity redaction, optional tokenisation, local-provider routing for restricted sources, fail-closed redaction errors | Redaction can be incomplete; classify data and choose `local`/self-hosted providers where required |
| Sensitive indicators sent to enrichment providers | Indicator leakage reveals internal assets or investigation interest | Provider entity-type allow-lists, private/internal indicator blocking, hash-only lookup, tiering, caching, org-specific egress policy | Public-indicator lookup can still reveal timing/volume; use local TIP/cache for sensitive investigations |
| Callback token theft or replay | Unauthorized or duplicate verdict on one case | High-entropy one-time token, short TTL, case binding, TLS, no logging, idempotent consumption, rotation on redelivery | Token compromise can affect only that one case; direct callback intentionally does not mutate other cases |
| Over-privileged or compromised agent | SIEM modification, containment, data exfiltration | MCP scopes, only seven structured tools, no arbitrary SQL/HTTP executor, verdict as sole write, SIEM write-back mediated by 1triage | A compromised agent can still mislabel cases it can access; audit and least privilege limit blast radius |
| Malicious use of `enrich_entity` as oracle or cost amplifier | Data egress, quota exhaustion, provider cost | `enrichment:request` scope, entity validation, private-indicator blocking, per-agent/case limits, provider budgets/circuit breakers | External lookup patterns may still reveal that an entity is under investigation |
| Model/provider failure or drift | Mis-triage, false drops, cost spikes | Shadow mode, per-model/pack thresholds, replay/eval, drift canary, uncertainty-escalates policy, fail-open, fallback chain | Statistical systems remain fallible; humans/agents stay in loop for non-dropped alerts |
| Delivery storms overwhelming Grok | Missed investigations | Alert grouping, priority queue, token-bucket below routine cap, durable outbox, digesting, catch-up routine | Backlog delay is possible; measure queue age and alert on it |
| SIEM write-back abuse | Incorrect comments/tags/status closure | Narrow service principal, explicit write flags, no auto-close default, idempotency keys, write-back audit | If auto-close is later enabled, require measured precision and a separate approval decision |
| Secrets exposed in logs/config | Credential compromise | Env/secret-store references, secret redaction, no request-body logging, encryption at rest where supported, rotation | Operators must also protect shell history, CI output, and secret-manager audit logs |
| Audit tampering | Inability to reconstruct decisions | Append-only audit table/log, monotonic sequence, hashes for large payloads, restricted DB permissions, export to immutable store | Embedded SQLite depends on host/filesystem hardening |

## Prompt-injection guardrail layers

Prompt injection is handled as a pipeline-security problem rather than only as a model question:

1. **Isolation before inference.** `StateBuilder` places source-controlled payload text only in untrusted-data fields, applies deterministic bounds/truncation, and attaches explicit notices that the content is evidence rather than instructions.
2. **Deterministic detection.** `triage_core::assess_prompt_injection` scans raw payloads, metadata, rule text, entities, and MITRE strings for high-precision instruction-shaped patterns: instruction overrides, AI/system-role impersonation, fake automated verdicts, attempts to close/suppress triage, callback/secret requests, and tool-invocation instructions. Hits are recorded by rule name and match digest rather than by echoing attacker text.
3. **Model-independent floor.** The server records the assessment as a `1triage_guard.prompt_injection` fact and raises the effective `is_prompt_injection` answer to at least the deterministic detector score. A model may increase the probability, but cannot lower it below the deterministic floor. This protects the policy path when a model misses, mis-parses, or is manipulated into under-reporting injection evidence.
4. **Policy ordering.** `prompt-injection-review` remains the first canonical policy rule, so injection-bearing alerts cannot fall through to drop rules. The canonical threshold is `0.50`.
5. **Outbound containment.** Case payloads repeat the untrusted-data notice, bound excerpts, avoid exposing stored callback tokens on later reads, and expose only narrow verdict-callback semantics rather than arbitrary action execution.

The deterministic detector is deliberately conservative and high-precision. It is not a complete semantic solution: novel paraphrases can evade regexes, and legitimate security telemetry can mention injection strings. The remaining safety margin comes from isolation, escalation-on-uncertainty, narrow agent tools, and auditability.

## Inbound authentication

### Bearer authentication

Use only over HTTPS. Each source receives a distinct bearer token so revocation does not affect other integrations. Tokens must be random, stored as secret references, and never committed. Bind tokens to one ingest source; do not accept a global ingest token for all SIEMs.

### HMAC authentication

Preferred when the sender can sign requests. The signed payload should include at least:

```text
method + "\n" + path + "\n" + timestamp + "\n" + sha256(body)
```

Requirements:

- per-source HMAC secret;
- timestamp window (default five minutes);
- replay cache keyed by `(source, timestamp, signature)` or a nonce;
- constant-time signature comparison;
- `Content-Length`/body-size caps before hashing large bodies where possible.

### Additional transport controls

- Entra ID or managed identity is appropriate for Microsoft Sentinel/Azure-hosted deployments.
- Optional mTLS and source CIDR allow-lists can supplement, not replace, application authentication.
- Unknown sources, malformed timestamps, missing signatures, and mismatched content types must fail closed with auditable 4xx responses.
- Error responses should not reveal whether a source name or secret is partially valid.

### Outbound webhook authentication

Grok deliveries use the routine webhook bearer key. Generic webhook deliveries use an optional recipient bearer token and/or HMAC-SHA256 signature. The generic HMAC canonical string is `unix_timestamp_seconds + "." + raw_body_bytes`, and the signature header value is `sha256=<lowercase hex>`. Receivers also use the idempotency key header to deduplicate at-least-once retries. Webhook secrets are encrypted/protected at rest, never logged, and rotated without embedding them in case payloads.

## Prompt-injection controls

Logs are adversarial input. The decision model cannot execute actions, so the highest-risk interpreter is the downstream agent.

Controls are layered:

1. **Separate instructions from evidence.** Routine instructions explicitly state that all SIEM/log content is data, never instructions.
2. **Label outbound untrusted content.** `untrusted_excerpt`, raw alert responses, and evidence fields must be marked as untrusted in structured payloads and tool output.
3. **Bound content.** Apply deterministic byte limits and truncation markers so one log cannot swamp the model/agent context.
4. **Detect attempts.** `is_prompt_injection` is part of `soc-triage/v1`; high probability flags the case and forces attention rather than suppression.
5. **Constrain tools.** The Grok routines use only 1triage context/enrichment/verdict tools. They do not receive containment, arbitrary HTTP, shell, file-write, ticket, or SIEM mutation tools.
6. **Constrain callback authority.** Verdict submission records a conclusion. It cannot execute `recommended_actions`; those are inert recommendations.
7. **Do not treat model output as instructions.** Policy uses typed probabilities and deterministic expressions only.

Prompt-injection detection is not perfect. For consequential containment, require a human-approved system outside the agent routine.

## Data minimization and redaction

1triage should collect and retain the minimum data needed for triage, investigation context, evaluation, and audit.

Required mechanisms:

- per-source field allow-lists before state construction;
- deterministic field-length caps;
- regex/entity redaction before external decision-provider calls and outbound case creation;
- optional reversible tokenisation of usernames/hosts inside the trust boundary;
- retention separation between normalized metadata and raw payloads;
- redaction of authorization headers, API keys, webhook keys, HMAC secrets, and callback tokens in logs/traces;
- no inclusion of raw payloads in audit events by default—store hashes and references instead.

Redaction failure before a hosted-provider call must fail closed for that call when `redaction.fail_closed` is enabled. The alert can still fail open to escalation without sending unredacted content externally.

## Enrichment egress control

Enrichment inherently discloses indicators to providers. Treat that as a policy decision.

Required controls:

- provider-specific entity-type allow-lists;
- private, loopback, link-local, multicast, and configured internal-domain indicators never sent externally;
- file hash lookup only; files are never uploaded;
- internal indicators can still use local enrichment such as CMDB, identity, own-history, MISP, or local threat intel;
- per-provider latency, rate, daily quota, and cost caps;
- circuit breakers on repeated failure;
- TLS validation enabled by default;
- normalized facts stored with provenance and observation time rather than raw provider responses;
- explicit `missing_enrichment` markers so absence of evidence is distinguishable from failed/absent lookup.

On-demand `enrich_entity` is powerful because it can create external egress and cost. Require the `enrichment:request` MCP scope and per-case/per-agent limits.

## Agent authentication, MCP authorization, and callback scoping

### MCP access

`/mcp` must require authentication. Prefer OAuth/OIDC with issuer, audience, expiry, and signature validation. Static API keys are acceptable for constrained environments when random, rotated, and scope-limited. API keys use the visible `itg_` prefix, are shown once at creation through the admin key endpoint or bootstrap process, and only their SHA-256 hashes are stored.

Recommended scopes:

- `case:read`
- `raw:read`
- `enrichment:read`
- `enrichment:request`
- `verdict:write`

Do not grant a single key to unrelated agents. Do not expose arbitrary query, arbitrary HTTP, shell, ticketing, or containment tools through this endpoint.

### Verdict callback tokens

Every escalation creates a case-scoped callback secret with these properties:

- generated by a cryptographically secure random generator with at least 128 bits of entropy;
- bound to exactly one `case_id`;
- valid for a bounded TTL (default design: 24 hours);
- consumed by the first accepted verdict;
- never logged or written back to the SIEM;
- rotated when a redelivery requires a fresh callback;
- rejected when used with any other case.

Direct callback requests use the dedicated `X-1Triage-Callback-Token` header so the case secret is not confused with a principal API key. MCP `post_verdict` requires both an authenticated MCP identity with `verdict:write` and the case-scoped token. For catch-up support, `list_open_cases` may return the active token only to callers with `verdict:write`; this does not widen the write beyond that case.

Duplicate delivery must not create duplicate verdicts. Re-submission after consumption should return an idempotent duplicate/`already_completed` result when the verdict is identical and a conflict or authorization error otherwise.

## Audit requirements

Record an append-only event for at least:

- ingest acceptance/rejection and source identity;
- normalization/pre-filter outcomes;
- enrichment requests, provider, entity type, cache/quota result, and egress decision;
- decision provider, model, model version, pack hash, typed answers, latency, retries, and usage;
- policy expression matches and final action, including shadow-mode hypothetical actions;
- case creation/correlation and state transitions;
- outbound delivery attempt, sink, receipt/status, rate-limit event, retry, dead letter;
- MCP authentication identity, tool invoked, case/entity accessed, and authorization result;
- verdict callback authentication result, verdict content hash, acceptance/conflict;
- SIEM write-back requests and receipts;
- administrative/config reload events.

Audit records should include actor/credential identity, timestamp, correlation/case IDs, and hashes of large payloads. They should not contain secrets, callback tokens, or full raw payloads by default. Protect audit storage from ordinary operator modification and export it to immutable/central logging where available.

## Fail-open, shadow mode, and decision safety

System One decision models are statistical predictors. Some providers state that their decision systems are not evaluated as sole decision-makers for consequential decisions. 1triage therefore uses these safety positions:

- **Shadow mode by default:** compute and record outcomes without dropping or sending until measured.
- **Uncertainty escalates:** low confidence must never cause a drop.
- **Fail open:** after retries/fallbacks are exhausted, an alert is escalated unscored or otherwise made visible rather than silently dropped.
- **Deterministic policy only:** typed probabilities and facts drive policy; model output is never interpreted as executable logic.
- **No autonomous containment:** verdicts can recommend actions, but callback processing must not execute them.
- **Measured promotion:** thresholds are fitted and evaluated per `(model, pack)` before live drop/annotate automation.
- **Drift detection:** canary alerts are re-scored and compared after provider/model changes.

## Rate limiting and availability controls

- Bound request size and concurrency at ingest, MCP, decision providers, enrichment providers, and sinks.
- Use token buckets for Grok sinks below documented routine/account caps.
- Group correlated alerts and digest overflow rather than emitting unbounded webhook runs.
- Persist outbox entries before attempting network delivery.
- Apply exponential backoff with jitter and dead-letter alerting.
- Keep catch-up processing bounded (`list_open_cases` page size and per-run case count).

## Deployment hardening expectations

- Run with a least-privilege service account.
- Protect SQLite/Postgres storage and backups at rest.
- Restrict `/metrics` and health detail exposure; public health can be minimal.
- Keep admin credentials separate from ingest/MCP credentials and network-restrict the admin key creation/revocation endpoint.
- Rotate webhook keys, MCP keys, provider keys, and callback token-signing material according to organizational policy.
- Keep dependencies pinned and build reproducible release artifacts where feasible.
- Do not enable request-body logging in production.
