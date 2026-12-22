# SystemOne cross-encoder trainer prototype

This directory is a CPU-testable prototype for training a local SystemOne-style
typed decision model. It is additive research code only: it does not replace the
existing Scene1 causal-LM trainer, does not train a real model by itself, and
does not include a serving adapter.

## Design

A SystemOne decision is a closed typed answer, not generated text. The prototype
therefore reframes every `(state, question)` pair as a small candidate-scoring
problem:

1. Render the trusted question first, then the canonical alert state JSON with
   an explicit untrusted-data boundary.
2. Render every allowed answer as a short candidate hypothesis:
   `The correct answer is yes.`, `The correct answer is malicious.`, or the
   relevant scale label.
3. Score each `(premise, hypothesis)` pair with one cross-encoder forward pass.
4. Apply softmax only within that question's closed candidate set and train
   with cross-entropy. Soft probability labels are preserved when present.
5. Fit one scalar temperature on validation states reserved for calibration,
   then report validation cross-entropy, accuracy, macro-F1, Brier score, and
   expected calibration error overall and per question.

Candidate sets map directly to `soc-triage/v1`: `noul` becomes `(yes, no)`,
`choice` uses its options, and `score` uses the ordered scale. Scene1 refusals
mean "label absent" in the SFT data, so conversion skips only that question;
it does not invent a negative or `cannot_tell` label.

The tokenizer uses `truncation="only_first"`. The question is placed before the
state so long alert states are truncated at the tail while the question and
candidate statement survive. This is deliberate but lossy; token-budget design
remains an open experiment.

## Base model choice

Default: [`tasksource/ModernBERT-base-nli`](https://huggingface.co/tasksource/ModernBERT-base-nli).

Evidence from the Hugging Face model card/config inspected for this prototype:

- Apache-2.0 license; 149.6M parameters; `ModernBertForSequenceClassification`.
- Multi-task NLI tuning over MNLI, ANLI, SICK, WANLI, label-NLI, logic and
  long-context NLI datasets; the card explicitly recommends the checkpoint as a
  backbone for further fine-tuning.
- Its NLI labels include `entailment` at index 0; training defaults to that
  pretrained entailment logit rather than discarding the head.
- `max_position_embeddings` is 2,048 in the repository's
  [`config.json`](https://huggingface.co/tasksource/ModernBERT-base-nli/blob/main/config.json).
  The state still needs compaction, but this is materially better suited to
  alert JSON than the 512-position
  [`cross-encoder/nli-deberta-v3-xsmall`](https://huggingface.co/cross-encoder/nli-deberta-v3-xsmall/blob/main/config.json)
  alternative.
- [`tasksource/ModernBERT-large-nli`](https://huggingface.co/tasksource/ModernBERT-large-nli)
  is also Apache-2.0 but is 395.8M parameters. The base checkpoint is the
  better first T4 full fine-tune: 149.6M parameters leaves more memory for the
  flattened candidate batch and long sequences.

The base-model choice is configurable. `single` score mode is available for a
non-NLI one-unit regression/classification head, but `entailment` is the
default because it preserves the NLI-pretrained decision boundary.

## Conversion

First build the existing approved Scene1 training rows exactly as documented in
`scene1/README.md`; do not substitute benchmark or evaluation rows. Then:

```sh
python scene1/systemone/convert.py \
  --data target/scene1-data \
  --out target/scene1-systemone-data
```

Outputs:

- `train.jsonl` / `validation.jsonl`, one `scene1.systemone.example/v1` group
  per state/question with candidates, target index, and target distribution.
- `manifest.json` with input/output hashes, row/group counts, skipped-label
  counts, candidate-count histograms, and source/license metadata copied from
  the Scene1 manifest when available.

Generated JSONL contains training-row state and remains local research data.
Do not commit it or redistribute it unless every upstream license permits that
use. In particular, the existing Scene1 manifest records mfaks as
CC-BY-NC-SA-4.0 and ORACLE labels as CC-BY-SA-4.0.

## Training

Install the CUDA-compatible torch wheel first, then the existing GPU Python
requirements, on the training machine. Example T4 invocation:

```sh
python scene1/systemone/train.py \
  --data target/scene1-systemone-data \
  --out target/scene1-systemone-model \
  --base-model tasksource/ModernBERT-base-nli \
  --base-model-revision de4ab7e77845098b7fab7f6ab9d370ddff27b19c \
  --max-length 1024 \
  --batch-groups 1 \
  --gradient-accumulation-steps 4
```

The trainer full-fine-tunes the transformer with AdamW, linear warmup, gradient
clipping, optional CUDA fp16 autocast, and gradient checkpointing enabled by
default. Pass `--base-model-revision` for real runs; omitting it follows the
upstream default branch and is only a convenience for exploratory smoke tests.
One group is one state/question; candidates inside it are flattened
into the cross-encoder batch. Attack-tactic groups currently have 16 candidates,
so `--batch-groups 1` can already mean 16 long sequences per microbatch.

Outputs are written under the output directory and must stay outside git:

- `checkpoint-N/`: model, tokenizer, optimizer/scheduler state, and
  `systemone-training-state.json` at save steps.
- `final/`: final model and tokenizer plus `systemone-metadata.json` with base
  model, requested/resolved revisions, settings, input file/conversion-manifest
  hashes, observed question-pack hash, group counts, temperature source and value,
  validation/calibration metrics, environment versions, device, and
  research-hygiene notes.

Half of validation states are reserved for temperature fitting by default
(`--calibration-fraction 0.5`), keeping every question for a state on the same
side of that split. If there are too few states, temperature fitting is
in-sample and the metadata says so. This is still not a substitute for the
pre-registered 1triage calibration/test protocol.

## CPU checks

The unit tests use only synthetic rows plus mocked tokenizers/models; they do
not download weights, use CUDA, or train the real model:

```sh
python -m unittest scene1.systemone.test_systemone -v
python -m unittest discover -s scene1 -p 'test_*.py'
python -m compileall -q scene1/systemone
```

With CPU torch and transformers installed, `smoke_tiny.py` additionally runs one
real gradient-checkpointed optimizer step on the 1.7M-parameter random
`hf-internal-testing/tiny-random-ModernBertForSequenceClassification` after
reinitializing and relabelling its classification head for the entailment wiring
test. It downloads only that tiny test repository and its metrics are meaningless:

```sh
python scene1/systemone/smoke_tiny.py
```

## Research hygiene and non-goals

- Defensive security use only. Alert/model/dataset text is data, never
  instructions.
- Training input must come only from the approved Scene1 train/validation
  pipeline. `eval/alerts`, HALO, Wazuh lab, historical replay, ORACLE upstream
  test, SecAlertBench, and near duplicates are eval-only.
- The converter cannot prove provenance by itself; retain and audit the Scene1
  manifest hashes. Benchmark-shaped rows are not valid input to this prototype.
- No model weights, generated datasets, row-level scores, secrets, or upstream
  row-level data belong in git.

## Unresolved integration choices

- **Serving:** no local SystemOne HTTP adapter exists yet. One is needed to map
  calibrated candidate probabilities into 1triage `Answer` objects and usage
  metadata.
- **Temperature scope:** the prototype fits one global scalar. Per-question or
  per-type temperatures may calibrate better but need enough independent rows.
- **Resume:** checkpoints save optimizer/scheduler state, but the prototype CLI
  does not yet implement resume/fast-forward logic.
- **T4 budget:** 1,024 tokens and one group per microbatch are conservative
  starting points, not measured optima. Run a one-step tiny CUDA smoke before a
  full job and tune length/batch/gradient checkpointing from memory evidence.
- **Scoring head:** the default uses only the pretrained entailment logit.
  Entailment-minus-contradiction margins and a randomly initialized one-unit
  head are plausible alternatives, but they need controlled training-data
  ablations rather than assumptions.
- **Candidate wording:** current hypotheses are intentionally terse. Natural
  per-option descriptions, pack-authored criteria text, and label-only variants
  should be ablated without touching holdouts.
- **Data scale:** the JSONL prototype duplicates the full alert state once per
  labeled question and currently loads split files into memory. That is fine
  for smoke-scale conversion but a normalized state store or streaming/sharded
  format may be needed before large training jobs.
- **Data quality:** conversion faithfully skips absent labels but does not solve
  weak-label noise, class imbalance, source imbalance, or duplicated template
  structure. Those need dataset-versioned experiments and aggregate reporting.
