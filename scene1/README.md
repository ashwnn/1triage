# Scene1: SIEM decision and scene-similarity experiments

Scene1 is a shadow-mode research prototype. Splunk and Sentinel use the
existing 1triage normalizers; the decision endpoint sees only
`1triage.state/v1` and the default SOC question pack. The retrieval encoder
is a separate artifact; it does not merge alerts, close cases, or alter
policy.

SystemOne model status, corpus provenance and next steps are in
`docs/handoff/scene1-systemone.md`.

## Build the datasets

From the repository root, with Python 3.11+ and Rust:

```sh
python -m venv target/scene1-venv
. target/scene1-venv/bin/activate
python -m pip install -r scene1/requirements.txt
CARGO_TARGET_DIR="$PWD/target/scene1-native" cargo build --release --manifest-path scene1/Cargo.toml
python eval/external/fetch.py oracle --split all --group-by window
python eval/external/fetch.py mfaks
python scene1/build_data.py --out target/scene1-data
python -m unittest discover -s scene1 -p 'test_*.py'
```

The output directory must be new or empty. `manifest.json` records source
terms, downloaded data hashes, split counts, and embargoed rows. SFT files are
chat JSONL (system: pack instructions; user: native state; assistant: typed
`answers`), while similarity files contain labeled cross-provider pairs with
entity identifiers removed. Model and usage metadata come from the server,
not the model. Training rows use hand-authored synthetic contrasts or weak
public labels, not analyst dispositions; missing answer fields are supervised
as refusals rather than invented. Non-FP SOC rows do not prove maliciousness.
The synthetic encoder validation has only one held-out rule family and is
not a real retrieval benchmark.

No files from `eval/alerts`, HALO, Wazuh lab, historical replay, or ORACLE's
upstream test split enter training. For timestamped sources, validation rule
families must be different and retained validation timestamps must be newer;
rows on the wrong side of the time boundary are embargoed. Untimed SIEM log
rows use format families and have no temporal guarantee. Keep the dataset
local and preserve source terms: mfaks is noncommercial/share-alike, ORACLE
labels are CC BY-SA, and the Sentinel/Sigma examples use template titles as
provenance, not query bodies. Review source terms before redistributing any
derivative artifact.

Microsoft GUIDE conversion is a separate SystemOne prototype. After placing
the anonymously downloaded Kaggle zip under `target/guide/`, generate a bounded
pilot with:

```sh
python scene1/systemone_data.py build-guide \
  --zip target/guide/microsoft-security-incident-prediction.zip \
  --out target/guide/systemone-guide-pilot.jsonl \
  --report target/guide/systemone-guide-pilot-report.json \
  --collision-report target/guide/systemone-guide-pilot-collisions.json \
  --sample-modulus 147 --max-incidents 5000
```

This consumes only upstream train evidence, uses organization-grouped
validation, strips outcome/action/queue labels, normalizes anonymized sentinel
placeholders, and writes all generated rows to gitignored `target/`. The
default `--collision-policy train` keeps repeated exact states for training
but moves collision-affected validation rows to train; use
`--collision-policy allow` only as an explicit ablation. See
`scene1/SYSTEMONE.md` for licence, attribution, and leakage semantics.

## Untuned baseline

```sh
cargo build --release -p triage-cli
CUDA_VISIBLE_DEVICES=0 llama-server --host 127.0.0.1 --port 8081 --alias qwen3-4b --parallel 1 \
  --n-gpu-layers 99 --ctx-size 8192 --batch-size 512 --ubatch-size 256 \
  --cache-type-k f16 --cache-type-v f16 --flash-attn off --jinja \
  --model /path/to/Qwen3-4B-Instruct-2507-Q4_K_M.gguf
# In a separate shell (set --n-gpu-layers 0 on the server for CPU):
python scene1/baseline.py --out target/scene1-baseline
```

This runs both fact arms on the 100-fixture corpus, Wazuh lab, and frozen
day-1 historical replay. The config uses the native first-token logprob
provider, one request per question. Select individual runs with `--suite`;
`--limit` is for wiring smoke only. Existing native scores can be summarized
with `--summarize-only`. The wrapper writes `scene1-metrics.json` alongside
native analysis and run logs. Recall and benign workload reduction are
measured on the test window at an operating threshold fit on calibration;
compare achieved test recall before treating workload differences as matched.
Verdict macro-F1 and malicious verdict FN are pooled scored-row diagnostics
(null for suites without verdict labels); ECE and Brier use held-out
binary targets. Contrast pair ordering is a pooled capability check.

## Train, export, and evaluate on CUDA

Use a 16 GB NVIDIA T4 (compute capability 7.5). Use a CUDA llama.cpp build
that includes SM 75 (for a source build, `-DGGML_CUDA=ON -DCMAKE_CUDA_ARCHITECTURES=75`).
Stop llama-server before training so it releases VRAM. Install a CUDA-enabled
PyTorch wheel compatible with the driver, then install the training
requirements on that machine. For example, with a driver supporting CUDA 12.6:

```sh
python -m pip install torch==2.8.0 --index-url https://download.pytorch.org/whl/cu126
python -m pip install -r scene1/requirements-gpu.txt
python scene1/train_decision.py --data target/scene1-data --out target/scene1-adapter-smoke --max-steps 1
python scene1/train_similarity.py --data target/scene1-data --out target/scene1-encoder-smoke --max-steps 1
python scene1/train_decision.py --data target/scene1-data --out target/scene1-adapter
python scene1/train_similarity.py --data target/scene1-data --out target/scene1-encoder
```

The T4 decision defaults are 2,048 tokens, microbatch 1, gradient accumulation
8, gradient checkpointing, NF4 with fp16 compute, and paged AdamW 8-bit.
The script selects bf16 only if the device supports it natively. The encoder
uses fp16 mixed precision. Full Qwen chat sequences before truncation have
p95 **4,124 tokens** (train **4,161**; validation **3,234**). SFT compacts the
alert's raw state before omitting raw/metadata as a fallback; it never cuts
the instructions, facts, or supervised response, and skips rows that still
do not fit.

Both trainers save full checkpoints every 25 optimizer steps by default.
Keep the output and dataset on persistent storage. After a restart, rerun the
same command and append `--resume-from-checkpoint` to select the latest
complete checkpoint under `--out`, or pass an explicit checkpoint path.
Use the same data, max length, and training schedule when resuming.

Export merges the adapter into the
unquantized model, then converts and quantizes it. With a b8500 llama.cpp
checkout and its binaries, install its modern converter dependencies into the
same venv (the checkout's local `gguf-py` package is used by the converter):

```sh
python -m pip install 'numpy>=1.26' 'sentencepiece>=0.2' 'protobuf>=4' 'mistral-common>=1.6'
python scene1/export_decision.py --adapter target/scene1-adapter --out target/scene1-export \
  --llama-cpp /path/to/llama.cpp --quantize /path/to/llama-quantize
CUDA_VISIBLE_DEVICES=0 llama-server --host 127.0.0.1 --port 8081 --alias Scene1 --n-gpu-layers 99 \
  --ctx-size 8192 --parallel 1 --batch-size 512 --ubatch-size 256 \
  --cache-type-k f16 --cache-type-v f16 --flash-attn off --jinja \
  --model target/scene1-export/Scene1-4B-Q4_K_M.gguf
# Separate shell:
python scene1/serve.py --model-version "$(sha256sum target/scene1-export/Scene1-4B-Q4_K_M.gguf | cut -d' ' -f1)"
# Separate shell:
python scene1/baseline.py --config scene1/provider.yaml --out target/scene1-tuned
```

Compare the trained encoder with the base encoder on unique texts from the
same held-out similarity pairs (self-matches excluded):

```sh
python scene1/eval_similarity.py --pairs target/scene1-data/similarity-validation.jsonl \
  --encoder target/scene1-encoder --out target/scene1-encoder-comparison.json
```

The bridge validates the typed answers and rejects invalid generations as
provider errors (the native triage policy fails open); it never treats model
text as instructions. Confidence is not calibrated. For an apples-to-apples
adapter comparison, also run the **untuned** base behind the same bridge and
alias using a different output directory. Untuned logprob and tuned JSON
results measure different serving strategies. Do not enable automatic drop
based on synthetic results: require held-out analyst-labeled, point-in-time
Splunk and Sentinel shadow data and compare at matched recall.

## Common 1triage benchmark

`benchmark_data.py --data target/scene1-data-final --out target/scene1-benchmark`
prepares eval-only fixtures. `python scene1/benchmark.py --help` shows how to
run those fixtures and the three built-in suites with the native 1triage
harness. Supply the same Q4_K_M quantization for each model. Use only one
llama-server on port 8081. Keep all scored rows, datasets and model files in
`target/`; publish aggregate results only.

| Suite | Labels and model input |
| --- | --- |
| HALO draw B | The initial structured sign-in alert only, with no tool interactions, grading prompt, telemetry, or rationale. Incident → malicious and review; benign → benign authorized; conflict/unresolved → cannot tell and review. Related note pairs stay in the same split. Results are not comparable to HALO's original tool-using leaderboard. |
| ORACLE v3 upstream test | Reuses the native converter. Attack tactic → malicious; benign → false positive; an attack or urgent window requires review. Keeps the upstream test split and omits operating-point metrics without independent calibration. |
| SecAlertBench | Local evaluation only; no explicit upstream redistribution license. Attack → malicious and review; Non-Attack → false positive. Removes upstream attack type and kill-chain annotations from model-visible raw fields; detection rules remain visible. Upstream labels are noisy; Non-Attack includes failed attacks. When sampled, use the same deterministic seed and sample size for all models. |

The external suites are filtered against both SFT splits: exact raw JSON
matches and overlapping log templates are excluded. The near-match filter
requires at least eight distinct five-word shingles and 85% containment
after normalizing timestamps, addresses, and volatile numbers. This
conservative check can exclude independently generated windows from the same
template and is not proof against all semantic overlap. Keep the holdouts
out of all training, tuning, and checkpoint selection.
