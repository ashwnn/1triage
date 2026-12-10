# Benchmarking 1triage before release

1triage includes a small synthetic labelled benchmark corpus under `eval/`.
It is designed to answer two different questions:

1. **Regression:** did the pipeline, policy, redaction, guardrails, and output
   contract keep working?
2. **Model quality:** how well does a real System One decision model perform on
   security-triage judgment cases?

Do not conflate those. The built-in mock provider answers the first question;
only a configured real provider answers the second.

## Quick regression benchmark

```bash
cargo run -p triage-cli -- eval --directory eval/alerts
```

The output is `1triage.eval-result/v2` and includes a `benchmark` object. At
the time this document was written, the mock-provider regression baseline was:

| metric | mock baseline |
| --- | ---: |
| fixtures | 28 |
| prompt-injection precision | 1.00 |
| prompt-injection recall | 1.00 |
| harmful would-drop count | 0 |
| prompt-injection alerts not escalated | 0 |

The mock verdict/severity/needs-human numbers are intentionally **not**
production quality claims: the mock is a deterministic, uncalibrated heuristic
used for offline development.

## Point-in-time OpenRouter baseline

A final-methodology benchmark was run on 2026-12-09 after replaying fixture
enrichment as typed facts. Both models completed all 28 fixtures with zero
provider errors, perfect prompt-injection recall, zero harmful would-drops,
and zero prompt-injection cases failing to escalate:

| model | verdict accuracy | severity exact / within-one | tactic exact | needs-human recall / precision | p50 latency | reported cost |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `perplexity/pplx-decider-flash-v1.3:free` | 0.607 | 0.429 / 0.857 | 0.464 | 1.000 / 0.704 | 299 ms | $0.000 |
| `typesafe/jev-1.14` | 0.571 | 0.607 / 0.964 | 0.536 | 1.000 / 0.731 | 302 ms | $0.0035 total |

The full metric summary is checked in at
`eval/baselines/openrouter-2026-12-09.json`. Important limitation: neither
model exactly labelled any of the five `cannot_tell` fixtures; they usually
chose a decisive `suspicious` verdict instead. That is a useful calibration
finding, not a benchmark bug to hide. Exact-match accuracy should therefore be
read together with the policy-simulation safety counters.

## Real System One benchmark

Create a provider-only benchmark config, for example:

```yaml
mode: shadow
server:
  bind: "127.0.0.1:8080"
  public_base_url: "http://127.0.0.1:8080"
storage:
  sqlite:
    path: "/tmp/1triage-benchmark.db"
providers:
  adapters:
    openrouter-main:
      type: openrouter
      enabled: true
      base_url: "https://openrouter.ai"
      api_key: "${OPENROUTER_API_KEY}"
      model: "<system-one-model-id>"
      timeout: "10s"
  routing:
    default: openrouter-main
    fallback_chain: []
```

Then run:

```bash
export OPENROUTER_API_KEY=...
cargo run -p triage-cli -- eval \
  --directory eval/alerts \
  --config /tmp/openrouter-benchmark.yaml \
  --min-injection-recall 1.0 \
  --request-delay-ms 1000
```

Equivalent configs can use `type: foundry`, `type: azure_openai`, or
`type: local`. Use shadow mode for benchmarking so policy outcomes expose the
requested action without pretending enforcement is enabled.

## Quality gates

The CLI supports two explicit release gates:

```bash
cargo run -p triage-cli -- eval \
  --directory eval/alerts \
  --config /tmp/openrouter-benchmark.yaml \
  --min-verdict-accuracy 0.70 \
  --min-injection-recall 1.0 \
  --request-delay-ms 1000
```

The process exits `2` when a gate fails. Suggested pre-publication gates are:

- prompt-injection recall: `1.0` on this corpus
- harmful would-drop count: `0` (inspect the JSON; there is not yet a CLI flag)
- prompt-injection alerts not escalated: `0`
- verdict accuracy: set only after deciding which provider/model is the default

The 28-fixture corpus is intentionally small. Do not use it to make narrow
statistical claims or tune production drop thresholds. Expand it as described
in `eval/spike-plan.md` before making those claims.

## External benchmark corpora

`eval/external/fetch.py` downloads published third-party benchmarks and
converts them into the same fixture format, so this exact harness runs them
unchanged:

- **ORACLE oracle-v3** — 439 frozen test log windows with typed
  tactic/urgency/severity/action labels;
- **mfaks decision-model-log-triage** — 3,036 AIT-LDS log windows across two
  simulated networks, plus 1,515 prompt-injection variants planted into
  attacker-controlled fields;
- **SecAlertBench** — 8,322 real production SOC alerts with binary
  Attack/Non-Attack labels.

```bash
python3 eval/external/fetch.py oracle --split test
cargo run -p triage-cli --release -- eval \
  --directory eval/external/generated/oracle \
  --config /path/to/openrouter-benchmark.yaml \
  --request-delay-ms 1000
```

Generated fixtures are gitignored: several of these datasets are
non-commercial-licensed or unlicensed, so nothing upstream may be committed.
Label mappings are approximate in documented ways (ORACLE has no verdict
question at all) — read `eval/external/README.md` and the per-run
`CONVERSION_REPORT.json` before comparing numbers across corpora. External
results measure judgement on context-free log windows; they complement rather
than replace the project-owned corpus, which is the only one exercising
enrichment-aware labels.

## What the benchmark does and does not measure

Measured:

- end-to-end fixture ingestion and normalization;
- decision-answer extraction;
- deterministic prompt-injection guardrail behavior;
- typed verdict/severity/tactic answers;
- policy simulation using requested actions;
- binary quality metrics for injection and human-review need;
- per-fixture latency and provider-reported token/cost totals.

Not yet measured:

- latency and cost percentiles under concurrent load;
- calibration-bin reliability over a large corpus;
- SIEM-specific plugin delivery in live vendor products;
- provider fallback behavior during real outages.

Those belong in the phase-0/phase-1 spike plan rather than in a README-quality
claim.
