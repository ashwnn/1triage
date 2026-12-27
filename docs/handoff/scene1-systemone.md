# Scene1 SystemOne handoff

Status as of 2026-12-27. This document is the starting point for anyone
continuing the Scene1 SystemOne work. It records what exists in the repository,
what exists only as local or session artifacts, what is unfinished, and the
recommended next steps.

## Goal

Replace the generative Scene1 chat model (Qwen SFT served through llama.cpp
first-token logprob emulation) with a decision-native SystemOne model that
answers 1triage's fixed typed question pack directly, and show that it beats
standard Qwen models and the prior Scene1 release on the pre-registered
protocol (`docs/research/protocol.md`, primary metric: workload reduction at
fixed recall).

Prior Scene1 artifacts: `w3xx/Scene1-4B`, `w3xx/Scene1-Embed`,
`w3xx/Scene1-4B-GGUF` on Hugging Face. They were **not** updated: no SystemOne
checkpoint has been trained or validated yet.

## Current state

| Area | State |
| --- | --- |
| Data pipeline and corpus v5.2 | Done; corpus rows are local/session artifacts only |
| Cross-encoder trainer and server (`scene1/systemone/`) | Done; smoke-tested only |
| Native benchmark harness (`eval/`, `crates/`) | Done; mock-server smoke only |
| New source converters (GUIDE, OpenSec/Open-Jev, WitFoo) | Prototypes merged; not yet in the training mixture |
| Prompt-injection examples v6 | Generator merged; not yet in the training mixture |
| Trained SystemOne checkpoint | **Not started** (best run: 161/7,752 steps on superseded v4 data) |
| Benchmark vs Qwen / prior Scene1 | **Not run** |
| Hugging Face update | **Not done** (nothing valid to publish) |

## Architecture

1triage already defines SystemOne questions (`noul`, `choice`, `score`) and the
production pack: `is_malicious`, `verdict`, `severity`, `needs_human`,
`attack_tactic`, `is_prompt_injection`, `needs_more_context`. A SystemOne
endpoint returns an `answers` object with a normalized distribution for every
requested question (`choice` criteria are `{option: option}`, `score` criteria
the scale list).

Two model families were evaluated for this contract:

- **Kev (recommended first).** Causal-LM SystemOne from `jaredpalmer/kev`:
  shared state prefix, isolated question branches, pointer readout over option
  boundaries, no text generation. Delta fine-tune from `jaredpalmer/kev-0.8b`
  (Qwen3.5-0.8B base), trained with `--shared_prefix 1` so each state is
  encoded once per record.
- **Pairwise cross-encoders (SecureBERT, Kenning).** `scene1/systemone/train.py`
  scores `(state, candidate)` pairs and normalizes per question. Simpler, but
  the state is re-read for every candidate: one 7-question production request
  was about 19.6k input tokens, and a full v5.2 epoch is about 359k candidate
  pairs / 281M tokens (15-17 h on a T4 before overhead). Use
  `--train-fraction` for bounded pilots.

Native SystemOne serving cost differs from the llama.cpp emulation path;
report latency, memory, input tokens and failures separately (see the dated
amendment at the end of `docs/research/protocol.md`).

## Code map

| Path | Purpose |
| --- | --- |
| `scene1/systemone_data.py` | Corpus CLI: `convert-scene1`, `build-domain`, `build-general`, `build-guide`, `combine`, `cap`, `validate`, `audit`, `audit-overlap`, `audit-injection`, `export-kev` |
| `scene1/systemone_contrast.py` | Prompt-injection twin generator (v6: polarity, operational actions, hard negatives, transformations, field realism, payload-survival gate) |
| `scene1/systemone_general.py` | General multitask replay rows (HF datasets, authenticated with retries) |
| `scene1/guide_data.py` | Microsoft GUIDE incident converter (org-grouped splits, `--collision-policy`) |
| `scene1/opensec_openjev_data.py` | OpenSec Triage (CC-BY-4.0) and Open-Jev CC0 lane converters |
| `scene1/witfoo_systemone.py` | WitFoo Precinct6 weak-label telemetry converter (capped pilot) |
| `scene1/systemone/train.py`, `common.py`, `serve.py` | Cross-encoder trainer and `/v1/systemone` server |
| `scene1/SYSTEMONE.md` | Data provenance, licences, attribution |
| `eval/local/SYSTEMONE.md` | Native benchmark runbook (serve, preflight, run, compare) |
| `eval/experiments/run-systemone.sh`, `eval/tools/*systemone*` | Benchmark runner, config renderer, preflight, comparison, mock server |
| `crates/providers/src/wire.rs`, `negotiate.rs` | `wire_format: systemone` provider support |

## Corpus v5.2 (current training corpus)

Built from: Scene1 v2.2 conversion, enriched security-domain rows (`soc`,
`siem`, `soc-alert-attack`, `wazuh-analyst-v2`, `ait-ads`), injection twins
(`contrast2`, `injection`, `deepset-prompt-injection`), and general replay
(`amazon`, `civil`, `clinc`, `helpsteer`, `jailbreak`, `nli`, `ropes`).

- 20,107 rows (17,498 train / 2,609 validation), 16,669 groups, 0 mixed-split
  groups, 0 strict validation errors, benchmark overlap clean.
- v5.2 fix: sparse legacy SOC rows (title/product/criticality only) with
  contradictory hard labels are coerced to uncertainty (`cannot_tell`,
  `needs_human=1.0`, `needs_more_context=0.8`).
- Kev export: 17,498 train rows / 73,117 questions; calibration 1,347 rows /
  876 groups; evaluation 1,262 rows / 877 groups; no ID, group or text overlap.

| File | gzip sha256 |
| --- | --- |
| `combined-v5.2.jsonl.gz` | `5ca4844f33340dddbbc9f4eee481d5d27be5e97bc938950d3dee70a7fba1684d` |
| `kev-v5.2.train.jsonl.gz` | `4754d2481b9f370fc13d741186796d00c9e7ab6bdf29c573571e4807b6823052` |
| `kev-v5.2.calibration.jsonl.gz` | `421601d459ff09d7c94d36cde06fbebca1092fb79ce8041fa862e630e80f9d76` |
| `kev-v5.2.evaluation.jsonl.gz` | `06cbe718e9888482305688a49b7416f9b12a44e75494b8d74e8c5ed515180d89` |

These files are not in git (row-level upstream data). They were built under
`target/systemone-data/` and shared as Devin session attachments. To rebuild,
run the corpus CLI from `scene1/` with `target/scene1-venv`:

```bash
cd scene1
PY=../target/scene1-venv/bin/python
$PY systemone_data.py convert-scene1 --train ... --validation ... --out ../target/systemone-data/scene1.jsonl
$PY systemone_data.py build-domain --out ../target/systemone-data/domain.jsonl
$PY systemone_data.py build-general --out ../target/systemone-data/general.jsonl --manifest ../target/systemone-data/general-manifest.json
$PY systemone_data.py combine --out ../target/systemone-data/combined.jsonl <inputs...>
$PY systemone_data.py validate ../target/systemone-data/combined.jsonl --strict --out ../target/systemone-data/validation.json
$PY systemone_data.py audit-overlap ../target/systemone-data/combined.jsonl --strict --out ../target/systemone-data/overlap.json
$PY systemone_data.py export-kev ../target/systemone-data/combined.jsonl --out-prefix ../target/systemone-data/kev --split-validation
```

`build-domain` renders states with the Rust binary
`target/scene1-native/release/scene1-state` (built from `scene1/state.rs`).
`HF_TOKEN` avoids Hugging Face 429s in `build-general`.

## New sources (merged, not yet in the mixture)

| Source | Licence | Pilot result | Caveats |
| --- | --- | --- | --- |
| Microsoft GUIDE | CDLA-Permissive-2.0 | 17,326-row pilot; 786 collision rows moved to train; 0 exact-state cross-split groups | Weak/heuristic labels; 108 org groups now straddle splits through documented collision moves (strict org-clean validation is only 134 rows) |
| OpenSec Triage | CC-BY-4.0 | 1,440 rows, 240 groups | Synthetic counterfactual curriculum; beware template shortcuts; low weight |
| Open-Jev (CC0 lane) | CC0-1.0 | 392 rows / 1,267 targets, exact soft targets | Synthetic control tasks; 4,206 `customer-control-v1` rows excluded as unclear licence |
| WitFoo Precinct6 | Apache-2.0 | 5,000-row capped pilot | Weak automated incident-correlation labels; full 114M-row capture untouched |
| Injection v6 | Project-generated | 25 tests pass, 0/2,688 rows over 2,048 pair tokens, overlap clean | `needs_human` semantics for injections still an open pack decision; multilingual/boundary hard negatives need human review |

None of these is independent analyst adjudication. Decide mixture weights with
ablations on calibration/development data only.

## Hard rules

- Benchmark and eval rows never enter training, calibration, checkpoint
  selection or mixture ablations. Run `audit-overlap --strict` on every corpus.
- Calibration (temperatures, thresholds, bias) uses calibration/development
  splits only.
- Never commit row-level upstream data, generated corpora, benchmark rows,
  weights or secrets; keep them under gitignored `target/`.
- `docs/research/protocol.md` is pre-registered: append dated amendments only.
- Mock-provider or mock-server numbers are never model-quality evidence.
- One `llama-server` on port 8081 at a time; do not rebuild `target/release`
  while an experiment uses it.

## Known issues and lessons

- The corpus was corrected three times (v4 to v5 to v5.1 to v5.2) after GPU
  pilots had started, so no pilot finished. Freeze the corpus before
  attaching a GPU.
- Kev's custom `--data` benchmark defaults to a 384-token context and rejects
  Scene1 rows; benchmark through a local suite with the 8K serving context.
- Kev v5.2 zero-shot stopped at 422/1,262 evaluation records when worker
  quota ran out; there is no complete baseline yet.

## Next steps

1. Freeze the mixture: v5.2 plus chosen weights for GUIDE, OpenSec/Open-Jev,
   WitFoo and injection v6. Re-run `combine`, `validate --strict`,
   `audit-overlap --strict`, `audit-injection --strict`, `export-kev`.
2. Attach one GPU. Run Kev-0.8B zero-shot on the frozen evaluation split, then
   a short shared-prefix smoke (`--max_steps`), then the full pilot (about
   2,200 optimizer steps on v5.2). Starting point, to be tuned against the
   calibration split (see `../kev/AGENTS.md` and `python -m kev.train --help`):

   ```bash
   cd ../kev
   uv run python -m kev.train \
     --base Qwen/Qwen3.5-0.8B-Base --base_revision dc7cdfe2ee4154fa7e30f5b51ca41bfa40174e68 \
     --init_from jaredpalmer/kev-0.8b --data <kev-v5.2.train.jsonl> --out runs/scene1-kev \
     --epochs 1 --dtype bf16 --checkpointing 1 --shared_prefix 1 --length_sort 1 \
     --p_none_pair 0.15 --none_pair_max_state 1024 --seed 13 --device cuda
   ```

3. Calibrate on the calibration split; evaluate once on the evaluation split.
4. Optional: bounded cross-encoder arm (`train.py --train-fraction`) for comparison.
5. Serve the checkpoint behind `/v1/systemone` and run the native benchmark
   (`eval/local/SYSTEMONE.md`) against standard Qwen and prior Scene1 with
   identical seeds, samples and policy; report cost and latency alongside
   quality.
6. Publish to Hugging Face only after the benchmark passes, with a model card
   that includes data provenance (`scene1/SYSTEMONE.md`) and limitations.

## Validation commands

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --workspace
(cd scene1 && ../target/scene1-venv/bin/python -m unittest test_scene1.py test_guide_data.py test_witfoo_systemone.py)
(cd scene1/systemone && ../../target/scene1-venv/bin/python -m unittest test_scene1_systemone.py test_opensec_openjev_ingestion.py)
(cd eval/tools && ../../target/scene1-venv/bin/python -m unittest test_systemone_benchmark.py)
```

## Branch history

Merged into `main` from `devin/1797922828-scene1-systemone` (parent) plus
`devin/systemone-native-benchmark`, `devin/injection-corpus-v6-prototype`,
`devin/guide-ingestion-prototype`, `devin/opensec-openjev-ingestion-prototype`
and `devin/witfoo-ingestion-prototype`. The only commit on
`devin/kenning-v4-pilot-fixes` (optional validation autocast) is already in
the parent as an equivalent change.

Not merged (superseded early prototypes). Their branches were deleted; the
commits are kept as tags: `archive/devin/systemone-trainer-prototype`
(replaced by `scene1/systemone/train.py`),
`archive/devin/systemone-serving-prototype` (replaced by
`scene1/systemone/serve.py`) and `archive/devin/systemone-eval-prototype`
(replaced by the native benchmark harness).
