# 1triage

**A shadow-first SIEM triage gate, and a reproducible harness for testing
whether small decision models reduce SOC investigation workload beyond
deterministic filtering without losing detection coverage.**

1triage sits between a SIEM and the analysts or investigation agents that work
its alerts. For each alert it normalises the event, applies deterministic
guardrails, optionally enriches it, asks a decision model a fixed set of typed
questions (probabilities only, no free text), and applies a deterministic
policy: `escalate`, `annotate` or `drop`. It installs in **shadow mode**:
decisions are recorded and nothing is dropped or delivered until you have
measured, on your own alerts, that promoting a policy is safe.

The question this project is built to answer — on public benchmarks and on
*your* historical alerts — is:

> At the recall you require, how many investigations does a decision model
> remove compared with the deterministic filtering you could already do, and
> what does it miss?

## What we found so far

<!-- RESULTS-SUMMARY:BEGIN -->
Small open-weight models (Qwen3 4B/8B, Phi-4-mini, Llama-3.2-3B, run locally
as emulated decision models) on five datasets plus a Wazuh lab, at a 0.99
recall target with thresholds fitted on a separate calibration split:

| dataset | best deterministic baseline | 1triage pipeline (best model) | verdict |
| --- | --- | --- | --- |
| mfaks, cross-network | 28.7–29.7% fewer investigations, recall ≈99% | 23.4% (Qwen3-8B), ΔWR −6.3 pp [−40.6, 2.1] | no gain |
| SecAlertBench (real SOC alerts) | 31.5%, recall 100% (rule history, AUROC 0.97) | 1.0%; model at chance (AUROC 0.51) | rules win |
| mfaks prompt-injection set | 12.9%, recall 100% | 2.5%; hybrid 14.7% (+1.8 pp [0.5, 3.4], 4 misses) | rules beat the pipeline; hybrid slightly ahead |
| ORACLE (no rule identity) | 0% (nothing to filter on) | 33.3% (Qwen3-8B), recall 96.4% | model helps, below target recall |
| synthetic context-contrast corpus | 21.6%, recall 96.8% | 15.7% (Qwen3-4B), recall 87.1% | no gain |

- **Deterministic filtering is a strong competitor.** Per-rule historical
  suppression captured most achievable reduction whenever a rule identity
  existed; the models helped only where deterministic filtering had no signal.
  Stacking the model with rule history (`hybrid`) roughly matched the rules,
  occasionally a few points better (mfaks, Qwen3-8B: +3.2 pp [0.0, 5.5]).
- **Context helps ranking, not workload.** With enrichment, Qwen3-4B ranked the
  review-required twin of an otherwise identical alert higher in 92% of pairs
  (38% without; fact rules 73%), but this did not lower fixed-recall workload.
- **Thresholds are the real risk.** Calibration-selected thresholds missed
  the recall target on new data in most configurations, and the shipped
  default policy (scored by Qwen3-4B) would have cut mfaks workload by 85%
  while missing 65% of review-required windows. Fit and verify thresholds on your own history.
- **Guardrails need work.** The deterministic prompt-injection guardrail caught
  6.7% of planted payloads; four injected variants of review-required windows
  were de-escalated by planted "this is routine" text.
- **Not yet tested:** purpose-built hosted decision models. The budget-capped
  runner is ready (`eval/experiments/run-hosted.sh`).
<!-- RESULTS-SUMMARY:END -->

Every number above is copied from a committed `analysis.json`
(`eval/results/local/`); the full methodology, deviations and limitations are
in the [research report](docs/research/report.md) and the
[pre-registered protocol](docs/research/protocol.md).

## Historical replay: will 1triage help *your* SOC?

Give 1triage your historical SIEM alerts, your analysts' dispositions and a
provider configuration. It scores every alert, compares the complete pipeline
against deterministic baselines at fixed recall on a later (temporal) test
window, and writes a self-contained HTML report plus machine-readable results.
Everything runs locally.

```bash
1triage replay \
  --source wazuh \
  --input alerts.jsonl \
  --labels dispositions.jsonl \
  --config config.yaml \
  --compare-baselines \
  --out replay-out \
  --report replay-out/report.html \
  --max-cost-usd 5
```

- `alerts.jsonl`: one SIEM alert per line in the source's native shape
  (`wazuh`, `sentinel`, `elastic`, `splunk`, `opensearch`, `graylog`, `generic`).
- `dispositions.jsonl`: `{"alert_id": "...", "disposition": "true_positive|false_positive|benign_positive|needs_review|…", "review_required": true|false}`.
  Unmappable or contradictory rows are rejected and counted, never guessed.
- Outputs: `scored.jsonl` (frozen model outputs, resumable), `manifest.json`
  (hashes, versions, spend), `analysis.json`, `report.html`, `charts/*.svg`.
- `1triage analyze` re-runs the analysis from `scored.jsonl` with zero
  provider calls; `1triage export` turns decisions recorded by a running
  service into the same format for prospective shadow evaluation.

The report leads with the comparison that matters: pipeline workload
reduction versus the best deterministic arm (chosen on the calibration
window), with a cluster-bootstrap confidence interval, test recall, and the
list of missed review-required alerts. Try it on the bundled Wazuh lab sample
(real Wazuh 4.14 rule-engine alerts from scripted events; mock provider):

```bash
cargo run --release -p triage-cli --bin 1triage -- replay --source wazuh \
  --input eval/operational/wazuh-lab/alerts.jsonl \
  --labels eval/operational/wazuh-lab/dispositions.jsonl \
  --compare-baselines --evidence-class integration --out target/replay
```

Then follow the [30-day shadow evaluation](docs/shadow-evaluation.md) before
trusting any policy on live traffic.

## Quickstart (offline, no API keys)

Requires Rust (stable; MSRV 1.85).

```bash
cargo build --release -p triage-cli
# Score one alert through the full local pipeline (mock provider)
target/release/1triage score --source generic integrations/generic/examples/canonical-alert.json
# Comparative evaluation on the 100-alert synthetic corpus (pipeline regression only)
target/release/1triage eval --directory eval/alerts --out target/eval-smoke
# Open target/eval-smoke/report.html
```

The built-in mock provider is deterministic and uncalibrated: it exercises
the pipeline, guardrails and reporting, and its numbers are **never** model
quality. To measure a real model, pass `--config` with a provider:

- **Local, free:** small open-weight models via llama.cpp `llama-server` and the
  `logprob` adapter — see [eval/local/README.md](eval/local/README.md).
- **Hosted decision models:** OpenRouter Decisions API, Microsoft Foundry,
  Azure OpenAI — see [docs/benchmarks.md](docs/benchmarks.md) and
  [docs/configuration.md](docs/configuration.md). Every run takes a spend limit
  (`--max-cost-usd`) checked before each request.

A full local server flow (ingest → decision → signed webhook → one-time
verdict callback) is in [docs/quickstart.md](docs/quickstart.md); the Wazuh
reference deployment is in [docs/wazuh.md](docs/wazuh.md).

## How it works

```text
SIEM alert ──► normalise ──► guardrails ──► enrich ──► decision model ──► policy ──► outbox ──► agent / SIEM
               (per-SIEM)    (dedupe,       (facts,     (typed questions,  (shadow by   (durable,
                             prompt-        tiered,     probabilities)     default)     signed,
                             injection)     cached)                                     retried)
```

- **Decision models.** 1triage asks a fixed question pack
  (`packs/soc-triage/v1`) of types `noul` (yes/no probability), `choice` (one
  option with per-option probabilities) and `score` (ordered scale). Hosted
  "decision models" answer these natively (the *System One* style of Decisions
  API). Any OpenAI-compatible chat model can emulate the contract through the
  `logprob` adapter, which reads first-token log-probabilities — uncalibrated
  emulation, clearly marked as such.
- **Deterministic policy.** Model output is evidence, never instructions; YAML
  rules over probabilities and enrichment facts choose the action.
  Prompt-injection review is ordered before any drop rule, uncertainty
  escalates, and provider failures fail open (escalate unscored).
- **Untrusted content.** Alert text is attacker-controlled. It is isolated in
  the model state, length-capped, scanned by a deterministic guardrail that
  floors `is_prompt_injection`, and optionally redacted before any hosted call.
- **System of record.** SQLite store of alerts, cases, decisions, deliveries
  and verdicts; one-time, case-scoped verdict callback tokens; MCP tools for
  investigation agents.

Details: [docs/architecture.md](docs/architecture.md),
[docs/security.md](docs/security.md), [docs/mcp.md](docs/mcp.md).

## What is implemented, and what is not

| area | status |
| --- | --- |
| Comparative evaluation (`eval`, `analyze`, `replay`, `export`), HTML/JSON reports, budget-limited resumable scoring | implemented, tested |
| Normalisers: Wazuh, Sentinel, Elastic, Splunk, OpenSearch, Graylog, generic | implemented, fixture-tested |
| Wazuh integration (`plugins/wazuh`) | validated end to end against a real Wazuh 4.14.11 manager with scripted events ([evidence](eval/operational/wazuh-lab/RUN.md)) |
| Other SIEM plugins (Sentinel, Elastic, Splunk, OpenSearch, Graylog) | artifacts and examples; not validated against live products |
| Providers: OpenRouter, Foundry, Azure OpenAI, local, logprob, mock with fallback routing in runtime config; custom-mapping adapter and cascade/ensemble routing as library code | implemented; hosted adapters contract-tested, not benchmarked in this release (see report) |
| Enrichment | the runtime uses local tier-0 facts and trusted fixture snapshots; external enrichment adapters (VirusTotal, AbuseIPDB, GreyNoise, MISP, GeoIP, …) exist as a library but are not yet wired into runtime configuration |
| Provider-state redaction | implemented (`redaction:` config) |
| Helm chart, Sentinel solution | skeletons |
| Drift canary mode, enrichment leave-one-out ablation, Postgres | not implemented |

## Repository layout

```text
crates/      core (domain, policy, guardrails), ingest, providers, enrich,
             sinks, server (API, store, pipeline), eval (analysis + report), cli
eval/        synthetic corpus, external dataset converters, local-model harness,
             experiment runners, results, Wazuh lab evidence
docs/        research protocol & report, evaluation, shadow methodology,
             Wazuh guide, configuration, security, architecture
plugins/     SIEM-side artifacts (Wazuh reference integration and others)
deploy/      Dockerfile, Compose, systemd, Helm skeleton, Wazuh lab
packs/       versioned question packs and policies
agents/      Grok Bot routine instructions
```

## Development

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

See [AGENTS.md](AGENTS.md) for experiment commands and research-hygiene rules.

## Security model in one paragraph

SIEM and alert text is untrusted data, never instructions; model output is
typed evidence, never policy logic; prompt-injection review precedes any drop
automation; uncertainty and provider failure escalate; shadow mode is the
default until local precision is measured; callback tokens are one-time,
case-scoped and stored only as hashes; ingestion uses per-tenant scoped keys;
outbound webhooks are HMAC-signed; unset secret references fail startup. Read
[docs/security.md](docs/security.md) before deploying.

## License

1triage is source-available under the
[PolyForm Noncommercial License 1.0.0](LICENSE); see also [NOTICE](NOTICE).
It is free for noncommercial use, including personal, research, academic,
nonprofit and noncommercial evaluation uses, as defined by the licence.
Commercial use requires a separate licence from the author; contact the author
through [GitHub issues](https://github.com/ashwnn/1triage/issues).

Third-party dependencies and external datasets keep their own licences.
External benchmark datasets are never redistributed by this repository
([eval/external/README.md](eval/external/README.md)).
