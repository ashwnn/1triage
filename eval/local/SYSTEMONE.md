# Native Scene1 SystemOne benchmark path

This directory also supports Scene1 SystemOne cross-encoder checkpoints through
the native `local` provider (`wire_format: systemone`). Unlike the GGUF models
in `README.md`, this path does **not** use `llama-server` or first-token
logprob emulation: one `/v1/systemone` request answers all pack questions for
one alert state.

The harness code is CPU-safe, but full benchmark inference should be run on
the intended serving hardware (normally GPU). Mock-provider or mock-server
output is plumbing validation only and is never model-quality evidence.

## Files

| file | purpose |
| --- | --- |
| `config.scene1-systemone.yaml` | secret-free local provider template |
| `eval/tools/render_systemone_config.py` | render a concrete endpoint config and hash it |
| `eval/tools/systemone_preflight.py` | fail before scoring if the wrong/incomplete server is up |
| `eval/experiments/run-systemone.sh` | run native eval/replay datasets with fixed benchmark settings |
| `eval/tools/compare_systemone_runs.py` | aggregate-only strict/historical comparison of result directories |
| `eval/tools/mock_systemone_server.py` | deterministic no-inference server for smoke tests only |
| `eval/tools/test_systemone_benchmark.py` | unit tests for the harness scripts |

## Prerequisites

From a clean checkout of the benchmark branch:

```bash
cargo build --release -p triage-cli
python3 eval/external/fetch.py all
python3 eval/external/fetch.py secalertbench
```

Use the Scene1 Python environment for serving and for the harness scripts. It
must contain PyYAML plus the serving dependencies (`fastapi`, `uvicorn`,
`torch`, `transformers`). In these commands it is `target/scene1-venv/bin/python`;
set `PYTHON=/path/to/python` if yours differs.

## Start the checkpoint server

Use one server at a time, bound to loopback. Do not hot-load another checkpoint
while a benchmark is running.

```bash
export SCENE1_SYSTEMONE_MODEL=/absolute/path/to/systemone-checkpoint
SCENE1_SYSTEMONE_MODEL="$SCENE1_SYSTEMONE_MODEL" \
  target/scene1-venv/bin/python -m scene1.systemone.serve
```

Defaults: host `127.0.0.1`, port `8091`, endpoint
`http://127.0.0.1:8091/v1/systemone`. Optional server settings are
`SCENE1_SYSTEMONE_HOST`, `SCENE1_SYSTEMONE_PORT`,
`SCENE1_SYSTEMONE_MAX_LENGTH`, and `SCENE1_SYSTEMONE_CHUNK`.

The server computes a content digest of the top-level serving files at load
time and returns it as `model_version`; optimizer/scheduler/RNG/trainer state is
excluded. This makes row-level model identity auditable. Changing inference
weights/config/tokenizer files changes the version. The digest is provenance,
not a security signature.

## Run benchmarks

Smoke the plumbing first (two alerts only; never quality evidence):

```bash
python3 eval/tools/mock_systemone_server.py --port 8091 &
LIMIT=2 \
SCENE1_SYSTEMONE_MODEL=mock \
PYTHON=target/scene1-venv/bin/python \
TRIAGE_BIN=target/release/1triage \
RESULTS=target/systemone-smoke-results \
  eval/experiments/run-systemone.sh mock-systemone corpus
```

For a real checkpoint, start the real server instead of the mock, then run:

```bash
SCENE1_SYSTEMONE_MODEL=/absolute/path/to/systemone-checkpoint \
PYTHON=target/scene1-venv/bin/python \
TRIAGE_BIN=target/release/1triage \
  eval/experiments/run-systemone.sh scene1-systemone-v1
```

The final positional arguments select datasets. The default is:

```bash
eval/experiments/run-systemone.sh scene1-systemone-v1 \
  corpus mfaks-injection mfaks oracle secalertbench wazuh-lab
```

Individual exact commands:

```bash
eval/experiments/run-systemone.sh scene1-systemone-v1 corpus
eval/experiments/run-systemone.sh scene1-systemone-v1 mfaks-injection
eval/experiments/run-systemone.sh scene1-systemone-v1 mfaks
eval/experiments/run-systemone.sh scene1-systemone-v1 oracle
eval/experiments/run-systemone.sh scene1-systemone-v1 secalertbench
eval/experiments/run-systemone.sh scene1-systemone-v1 wazuh-lab
eval/experiments/run-systemone.sh scene1-systemone-v1 historical-replay
```

Output is `eval/results/local/<dataset>/<run-name>/`; `mfaks-injection` uses
the existing output dataset name `injection` for baseline layout compatibility.
Each directory contains the concrete config, config hash, SystemOne provenance,
native manifest/analysis/report, stdout/stderr, and `scored.jsonl`.

The runner mirrors `run-local.sh` settings: fixed seed `20261212`, full mfaks
by default, fixed SecAlertBench sample `2000`, identical arm/dedupe/split
settings, and native resume. It adds `--max-error-rate 0 --min-coverage 1` so
provider errors or incomplete coverage fail the run instead of becoming benign
zeros. `LIMIT`, `MFAKS_SAMPLE`, `RESUME_FORCE`, and `ALLOW_PROVIDER_ERRORS` are
explicit diagnostic deviations; do not publish results produced with them.

## Preflight and resume guarantees

Before any row is scored, `systemone_preflight.py` verifies:

- `/health` is reachable and the served checkpoint path matches
  `SCENE1_SYSTEMONE_MODEL`;
- a synthetic all-question request returns exactly the requested answer keys;
- choice/score distributions cover the requested options/ordinals and normalize
  to one;
- the response carries `model_version`, and for a local checkpoint it matches
  the independently computed serving-file digest;
- pack/policy/question-wire hashes are captured beside endpoint, device,
  max length, calibration, usage, and client-side warmup latency.

The synthetic preflight request is only a contract check. It is not quality
evidence and must not be used for training, calibration fitting, threshold
selection, or checkpoint selection.

Native resume is append-only and provenance-checked. Re-running the same command
reuses complete rows; a changed input/config/model selection fails rather than
mixing rows. `RESUME_FORCE=1` bypasses those protections, so the comparator
marks forced-resume runs non-strict.

## Strict comparison

Native `analysis.json` remains authoritative. The comparator extracts aggregate
metrics only; it does not copy row IDs, alert text, or row-level answers into
its output. It preserves the clustered/bootstrap workload-reduction deltas and
confidence intervals produced by `1triage analyze` rather than refitting them.

Compare a same-revision Qwen baseline and SystemOne run like this:

```bash
target/scene1-venv/bin/python eval/tools/compare_systemone_runs.py \
  --run qwen3-4b=eval/results/local/corpus/qwen3-4b \
  --run scene1-systemone-v1=eval/results/local/corpus/scene1-systemone-v1 \
  --out target/comparisons/corpus-qwen3-vs-systemone
```

Repeat with `injection`, `mfaks`, `oracle`, `secalertbench`, or `wazuh-lab` in
both paths when those datasets exist. Strict mode passes only when the compared
runs match on command/source/evidence class, corpus and labels hashes, pack,
policy, fact rules, arms, deterministic sample/seed/limit/split/bootstrap
settings, analysis schema/config, split outcome, clean binary identity, and
per-arm input fingerprints. It also requires completed non-mock runs, one row
model identity, captured row model versions, no `LIMIT`, no forced resume, no
truncated scored lines, no provider errors/skips, no missing answers, and no
refusals.

The currently committed historical Qwen/Scene1 result directories predate the
current pack/policy and adapter semantics. They can be inspected only as
aggregate historical orientation:

```bash
target/scene1-venv/bin/python eval/tools/compare_systemone_runs.py \
  --run qwen3-4b=eval/results/local/corpus/qwen3-4b \
  --run scene1-systemone-v1=eval/results/local/corpus/scene1-systemone-v1 \
  --out target/comparisons/corpus-historical \
  --allow-historical
```

`status: historical` is not publication-grade evidence. For a strict claim,
rerun the Qwen baseline on the intended benchmark machine with the same clean
binary, pack, policy, dataset conversion, and analysis code, then compare
without `--allow-historical`. Do not rerun full inference on CPU.

`--allow-incomplete` is for debugging coverage/provider failures only. Missing
answers, refusals, mock evidence, and invalid rows are never downgraded.
Row-level input mismatches require explicit `--allow-historical` and make the
output historical rather than strict evidence.

## Fairness semantics implemented in this integration

- SystemOne choice confidence is normalized at the adapter boundary to the
  selected option's probability when a full distribution exists; SystemOne's
  distribution-spread confidence is not mixed into policy semantics.
- Score labels are the distribution argmax ordinal. The probability-weighted
  mean remains the numeric `score`, as required by the pack contract.
- Provider refusals fail open to escalation instead of cascading through false
  policy comparisons and a quiet default action.
- Non-attempted rows have `latency_unknown=true`; zero is not presented as a
  measured latency.
- Analysis reports both effective prompt-injection metrics (after the
  deterministic guard floor) and raw-model metrics, plus the number of floor
  applications.
- Local provider capabilities carry declared `context_window` metadata.
- The serving response carries a checkpoint-content `model_version`, letting
  manifests detect accidental mid-run model mixing.

## Limitations

- SystemOne training/serving use the same premise budget. That is part of the
  system under test, but long alerts can still be truncated before inference;
  `max_length` and input-token usage are captured in provenance/analysis. A
  comparison with a longer-context Qwen server measures the deployed systems,
  not an idealized equal-context model-only comparison.
- Input fingerprints cover the exact native state inputs, not tokenizer-level
  truncation.
- Checkpoint digests cover top-level serving files only and exclude training
  state. They do not prove provenance lineage or training-data correctness.
- Runtime/token usage is implementation-specific and must not be treated as a
  common cost comparison with hosted or logprob providers.
- Wazuh and historical replay are operational evidence classes, not benchmark
  labels of the same kind as mfaks/ORACLE/SecAlertBench.
- Eval rows must never train or select checkpoints. Calibration/threshold
  selection remains the native calibration split inside `1triage analyze`.
