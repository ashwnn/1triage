# Changelog

All notable changes to this project are documented here. The project follows
[Semantic Versioning](https://semver.org/); before 1.0, minor versions may
break interfaces.

## 0.1.0 — unreleased

First release prepared for public evaluation. Focus: an honest answer to
whether small decision models reduce SOC investigation workload beyond
deterministic filtering, and tooling that lets a security engineer answer the
same question on their own alerts.

### Added

- **Comparative evaluation engine** (`crates/eval`): escalate-all, SIEM
  severity, rule-history, fact-rule, model, enriched-model, complete pipeline,
  hybrid and shipped-default-policy arms; calibration-split threshold
  selection; held-out workload reduction at fixed recall; cluster-bootstrap
  and paired comparator intervals; calibration, abstention, prompt-injection
  robustness, contrast-pair, per-category, runtime and cost metrics;
  repeated-split threshold-transfer analysis; clearly labelled exploratory
  arms; quality gates.
- **CLI**: `1triage eval`, `analyze`, `replay`, `export` with resumable,
  provenance-checked scoring (`scored.jsonl` + `manifest.json`), an
  estimated pre-request spend limit, self-contained HTML reports with inline
  SVG charts, and machine-readable `analysis.json`.
- **Historical replay** of SIEM alerts with analyst dispositions
  (`1triage.disposition/v1`), temporal splits, and `export` of a running
  service's shadow decisions for prospective evaluation.
- **Research**: pre-registered protocol (`docs/research/protocol.md`),
  research report (`docs/research/report.md`), 100-fixture synthetic corpus
  with context-contrast pairs and prompt-injection carriers, external
  benchmark converters with split provenance and leakage self-checks
  (ORACLE, mfaks, mfaks-injection, SecAlertBench), local open-weight model
  harness (llama.cpp + `logprob` adapter), budget-capped hosted runner, and
  committed result artifacts covering four local open-weight chat models and
  four hosted decision models (US$1.81 total API spend).
- **Wazuh reference integration** validated against a real Wazuh 4.14.11
  manager (`deploy/wazuh-lab`, `eval/operational/wazuh-lab`), deployment
  guide (`docs/wazuh.md`) and 30-day shadow methodology
  (`docs/shadow-evaluation.md`).
- Provider-state **redaction** configuration; `logprob` adapter support for
  multi-token choices via letter labels; served-model provenance.
- CI: evaluation/replay smoke tests with offline reanalysis diff, MSRV 1.85,
  Python plugin tests.

### Changed

- Relicensed from Apache-2.0 to PolyForm Noncommercial License 1.0.0.

### Fixed

- Provider failures now fail open (escalate unscored) instead of aborting
  ingestion; shadowed decisions are never routed to escalation sinks;
  re-delivered alerts are idempotent.
- Model-visible state no longer contains wall-clock timestamps, so local
  model scores reproduce.
- Alert JSON inside `logprob` prompts is escaped so attacker text cannot
  close the data region.
- Configuration fails closed on unset secrets, missing adapter `type`,
  unknown adapter keys and invalid values instead of silently falling back
  to the mock provider.
- Wazuh: integration installable under integratord on Windows checkouts,
  `<options>` honoured, `predecoder.hostname` used as a host entity.
- Container image builds (packs included).

### Known limitations

See "What is implemented, and what is not" in the README and §8 of the
research report. Enrichment adapters are not yet wired into runtime
configuration, so live deployments enrich only with local tier-0 facts.
