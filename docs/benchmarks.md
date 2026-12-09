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
  --min-injection-recall 1.0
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
  --min-injection-recall 1.0
```

The process exits `2` when a gate fails. Suggested pre-publication gates are:

- prompt-injection recall: `1.0` on this corpus
- harmful would-drop count: `0` (inspect the JSON; there is not yet a CLI flag)
- prompt-injection alerts not escalated: `0`
- verdict accuracy: set only after deciding which provider/model is the default

The 28-fixture corpus is intentionally small. Do not use it to make narrow
statistical claims or tune production drop thresholds. Expand it as described
in `eval/spike-plan.md` before making those claims.

## What the benchmark does and does not measure

Measured:

- end-to-end fixture ingestion and normalization;
- decision-answer extraction;
- deterministic prompt-injection guardrail behavior;
- typed verdict/severity/tactic answers;
- policy simulation using requested actions;
- binary quality metrics for injection and human-review need.

Not yet measured:

- latency and cost percentiles at concurrency;
- calibration-bin reliability over a large corpus;
- typed replay of fixture-provided enrichment snapshots;
- SIEM-specific plugin delivery in live vendor products;
- provider fallback behavior during real outages.

Those belong in the phase-0/phase-1 spike plan rather than in a README-quality
claim.
