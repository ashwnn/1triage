# Comparative evaluation and benchmarks

The comparative harness scores alerts in separate unenriched and enriched
arms, then fits each operating threshold on a calibration split and measures it
on held-out alerts. The 100-alert project corpus is synthetic and includes
deliberate contrast and injection twins; it is not a representative SOC sample.
For arm definitions, splitting, metrics, and pre-registration see the
[research protocol](research/protocol.md).

## Evidence classes

Reports distinguish **synthetic** (authored fixtures), **benchmark** (external
datasets), **replay** (historical alerts and dispositions), and **operational**
(prospective operational data). The report also supports an **integration**
badge for plumbing evidence. A mock-provider run is regression evidence only:
it does not measure model quality, regardless of evidence class.

## Run the corpus

From the repository root, with the built-in mock provider:

```bash
cargo run -p triage-cli --bin 1triage -- eval --directory eval/alerts --out target/benchmarks-corpus
```

Use a new output directory, or pass `--resume` to continue an interrupted run.
The directory contains `scored.jsonl` (one record per alert and scoring arm),
`manifest.json`, `analysis.json` (`1triage.analysis/v1`), `report.html`, and
`charts/` with standalone SVGs. Stdout is a compact `1triage.eval-result/v3`
JSON summary; progress and warnings go to stderr. The report is self-contained.

Key flags include `--config` for the provider, `--labels`,
`--arms unenriched,enriched`, `--split stratified|temporal|predefined`, `--sample` and
`--seed`, `--limit`, `--concurrency`, `--request-delay-ms`, repeatable
`--target-recall`, `--bootstrap`, `--dedupe-window`, and `--evidence-class`.
`--dedupe on|off` controls case merging (default on); `--split-repeats N`
reports sensitivity to repeated stratified splits.
`--split predefined` uses label `split` values and excludes missing or invalid
assignments. `--help` lists defaults and all options.

`--resume` requires `--out`, tolerates an incomplete final line, skips
already-scored alert/arm pairs, and retries budget-skipped records. It does not
rescore completed records if configuration, corpus, or hashing changes: use a
fresh output directory for a different experiment. Resume refuses mismatched
configuration, corpus, pack, policy, arms, or source provenance;
`--resume-force` overrides this check and records old and new provenance.
Sample and limit may change. `--max-cost-usd` is an estimated per-invocation
spend limit. Scheduling reserves estimated state and output token cost;
successful requests settle to reported cost or token estimates, and errors
retain their reservation. Actual in-flight costs can exceed estimates: set a
provider-side credit limit for a hard guarantee. Review actual provider billing.

## Offline reanalysis and replay

Reanalysis makes no provider calls. `--manifest` restores the original analysis
settings by default; explicit analysis flags override them:

```bash
cargo run -p triage-cli --bin 1triage -- analyze --scored target/benchmarks-corpus/scored.jsonl --labels eval/labels.jsonl --manifest target/benchmarks-corpus/manifest.json --out target/benchmarks-reanalysis
```

Replay reads exported JSONL rather than fetching from a SIEM. With labels it
writes the same comparative analysis; without labels stdout is
`1triage.replay-result/v1` and no labelled analysis is produced:

```bash
cargo run -p triage-cli --bin 1triage -- replay --source wazuh --input eval/operational/wazuh-lab/alerts.jsonl --labels eval/operational/wazuh-lab/dispositions.jsonl --compare-baselines --evidence-class integration --out target/benchmarks-replay
```

Replay defaults to a temporal split. `--compare-baselines` displays baselines
in the report; they remain in `analysis.json` either way.

## Quality gates

Gates are optional; a failed or unmeasurable configured gate exits 2.
`--min-coverage` sets the minimum fraction of alerts scored in every arm.
Any budget exhaustion or skipped record automatically requires full coverage.
Replay without labels rejects explicit gate flags as unmeasurable.
`--min-recall`, `--max-missed`, and `--min-delta-lower` apply to the pipeline
at the primary target (the last uses the paired ΔWR lower confidence bound).
`--max-error-rate` covers provider errors across scoring arms.
`--min-verdict-accuracy` and `--min-injection-recall` use enriched
classification when available, otherwise unenriched. Exploratory arms do not
affect gates. Set thresholds before inspecting results; do not treat a passing
small synthetic corpus as production approval.

## Other datasets and experiment runners

See [external benchmarks](../eval/external/README.md) for dataset conversion,
licensing, and label caveats, and [local models](../eval/local/README.md) for
uncalibrated logprob-based emulation. `eval/experiments/run-local.sh` runs the
local-model experiments; `eval/experiments/run-hosted.sh` runs a hosted model
with per-run caps and a cumulative `target/hosted-spend.json` ledger. Read each
script's prerequisites before use and reconcile the ledger with actual provider
billing. These runners use their configured real provider, not the mock.

## Historical OpenRouter baseline (legacy 28-fixture metric set)

This 2026-12-09 result predates the v3 comparative harness and is **not**
directly comparable to its calibration/test workload metrics. Both models
completed the then-current 28 fixtures with zero provider errors:

| model | verdict accuracy | severity exact / within-one | tactic exact | needs-human recall / precision | p50 latency | reported cost |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `perplexity/pplx-decider-flash-v1.3:free` | 0.607 | 0.429 / 0.857 | 0.464 | 1.000 / 0.704 | 299 ms | $0.000 |
| `typesafe/jev-1.14` | 0.571 | 0.607 / 0.964 | 0.536 | 1.000 / 0.731 | 302 ms | $0.0035 total |

The legacy summary is `eval/baselines/openrouter-2026-12-09.json`. Neither
model exactly labelled any of the five `cannot_tell` fixtures; they usually
chose `suspicious`.
