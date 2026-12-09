# 1triage

First-pass triage for SIEM alerts using System One decision models and Decisions APIs, with durable signed delivery to always-on investigation agents.

```text
SIEM native plugin/app/connector
  → hosted 1triage ingestion API
  → normalization → enrichment → typed decision → deterministic policy
  → durable signed webhooks / Grok Bot routines
  → one-time verdict callback → SIEM writeback where supported
```

1triage is designed to reduce alert volume without hiding uncertainty. It ships in shadow-first mode, treats all alert text as untrusted data, records auditable decisions, and escalates rather than silently dropping when the decision path is uncertain or unavailable.

## Status

This repository is an early open-source implementation. The Rust workspace, local end-to-end pipeline, plugin artifacts, and test suite are implemented and validated locally. Vendor marketplace publication and live SIEM certification remain environment-specific work.

## Features

- Multi-tenant authenticated ingestion API with per-tenant scoped API keys
- Native normalizers for Wazuh, Microsoft Sentinel, Elastic, Splunk, OpenSearch, Graylog, and generic JSON
- Canonical `1triage.ingest/v1` envelopes
- Deterministic alert fingerprints, deduplication, and case correlation
- System One typed-decision contract: `noul`, `choice`, and `score` questions
- Provider adapters for:
  - OpenRouter Decisions API
  - Microsoft Foundry System One endpoint
  - Azure OpenAI Decisions API
  - self-hosted/local decision endpoints
  - deterministic offline mock provider
  - logprob fallback and custom mapped endpoints
- Deterministic policy engine with shadow/enforce modes
- Privacy-aware tiered enrichment framework
- Prompt-injection guardrails:
  - untrusted-data isolation and bounded state construction
  - deterministic detector for instruction-shaped content
  - model-independent `is_prompt_injection` probability floor
  - first-match escalation policy before any drop rule
- SQLite-backed system of record with audit events and verdicts
- Durable outbox with retries, backoff, dead letters, idempotency keys, and priority ordering
- HMAC-signed generic webhooks and Grok webhook sink
- One-time case-scoped verdict callback tokens
- MCP interface for investigation agents
- CLI for serving, scoring, evaluation, replay, and canaries

## Repository layout

```text
crates/
  core/       domain, policy, state, redaction, prompt-injection guardrails
  ingest/     SIEM normalizers, envelopes, prefiltering
  providers/  System One / Decisions API provider adapters and routing
  enrich/     enrichment engine and adapters
  sinks/      webhook/Grok delivery, grouping, rate limits, payload construction
  server/     HTTP API, SQLite store, pipeline, durable outbox workers
  cli/        1triage binary

plugins/      first-class native SIEM plugin/app/connector artifacts
integrations/ reference ingestion and writeback examples
packs/        versioned question packs and policies
eval/         labelled fixtures, spike plan, canary assets
deploy/       Dockerfile, Compose, systemd, Helm skeleton, mock services
docs/         architecture, configuration, security, MCP, quickstart
agents/       Grok Bot routine instructions
```

## Quick verification

Requires a stable Rust toolchain.

```bash
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release -p triage-cli
```

Useful CLI smoke tests:

```bash
cargo run -p triage-cli -- score \
  --source generic \
  integrations/generic/examples/canonical-alert.json

cargo run -p triage-cli -- eval --directory eval/alerts
```

`eval` emits verdict, severity, attack-tactic, prompt-injection, needs-human, and policy-simulation metrics against the labelled synthetic corpus. See [docs/benchmarks.md](docs/benchmarks.md) before making quality claims.

For a complete local server flow with mock decision/webhook services, follow [docs/quickstart.md](docs/quickstart.md).

## Configuration

Production-style serving uses YAML configuration:

```bash
1triage serve --config /path/to/1triage.yaml
```

The implemented runtime configuration covers:

- bind address, public base URL, and SQLite path
- bootstrap tenant/API-key material
- mock/local/OpenRouter/Azure OpenAI/Foundry provider selection
- provider fallback chains
- inline policy and shadow/enforce mode
- Grok and generic signed webhook sinks
- durable outbox worker counts and polling intervals

See [docs/configuration.md](docs/configuration.md) and [deploy/config.compose.yaml](deploy/config.compose.yaml).

## SIEM plugins

The `plugins/` tree uses each SIEM's native mechanism rather than pretending there is one universal plugin format:

| SIEM | Artifact |
| --- | --- |
| Wazuh | custom integration script, installer, config example, tests |
| Microsoft Sentinel | ARM/createUI solution skeleton and playbook export |
| Elastic Security | Kibana connector installer plus rule/writeback examples |
| Splunk / ES | installable `TA-1triage` app with custom alert action |
| OpenSearch | notification channel and detector action examples |
| Graylog | HTTP notification and event-definition examples |

See [plugins/README.md](plugins/README.md).

## Security model

Important design invariants:

- SIEM and alert text is untrusted data, never instructions.
- Model output is typed evidence, never executable policy logic.
- Prompt-injection review is ordered before drop automation.
- Uncertainty escalates; it must not silently drop.
- Shadow mode is the safe default until local precision is measured.
- Callback tokens are one-time, case-scoped, stored only as hashes, and redacted from later case reads.
- SIEM ingestion uses per-tenant scoped bearer keys.
- Generic outbound webhooks are HMAC-signed.
- Verdict callbacks do not execute recommended actions.

See [docs/security.md](docs/security.md) before deploying.

## License

Apache-2.0. See [LICENSE](LICENSE).
