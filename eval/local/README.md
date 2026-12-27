# Local open-weight models as (emulated) decision models

This directory makes small, free, open-weight chat models usable as
1triage decision providers for reproducible local experiments. They run
under llama.cpp's `llama-server` and connect through the existing
`logprob` adapter (`crates/providers/src/logprob.rs`).

1triage is source-available under the
[PolyForm Noncommercial License 1.0.0](../../LICENSE); the models below retain
their own licences.

> **Caveat: this is emulation, not a decision model.** These are general
> instruction-tuned LLMs. Each typed question becomes one chat request
> (`max_tokens: 1`, `temperature: 0`) whose **first-token logprobs** are read
> as answer probabilities: `yes`/`no` for noul questions, letters `A..Z` for
> choice options, digits `0..N-1` for score levels. The numbers are
> **uncalibrated** token likelihoods (often 0.999… or 1e-12) and the adapter
> always declares `calibrated: false`. Use them for pipeline experiments and
> rough relative comparisons, never for production thresholds.

## Files

| file | purpose |
| --- | --- |
| `models.json` | manifest: HF repo, file, pinned revision, size, SHA256, licence |
| `serve.sh` / `serve.ps1` | start `llama-server` for a named model with fixed settings |
| `config.<model>.yaml` | 1triage provider config (`type: logprob`, shadow mode) |
| `smoke.sh` | start server → warm up → `1triage eval` → summarize → stop server |
| `summarize.py` | condense an eval-result JSON into the smoke-test metrics |

Model binaries are **not** in the repository.

For Scene1 SystemOne cross-encoder checkpoints served through
`/v1/systemone` (no llama-server or logprob emulation), see
[`SYSTEMONE.md`](SYSTEMONE.md).

## Models

All three are Q4_K_M GGUF quantizations, ungated, downloadable without
login. Pinned revisions and checksums are in `models.json`.

| name | repo / file | size | licence |
| --- | --- | ---: | --- |
| `qwen3-4b` | `unsloth/Qwen3-4B-Instruct-2507-GGUF` / `Qwen3-4B-Instruct-2507-Q4_K_M.gguf` | 2.50 GB | Apache-2.0 |
| `llama3.2-3b` | `bartowski/Llama-3.2-3B-Instruct-GGUF` / `Llama-3.2-3B-Instruct-Q4_K_M.gguf` | 2.02 GB | Llama 3.2 Community License |
| `phi4-mini` | `unsloth/Phi-4-mini-instruct-GGUF` / `Phi-4-mini-instruct-Q4_K_M.gguf` | 2.49 GB | MIT |

All are non-thinking instruct models, so the first generated token is the
answer (no reasoning preamble). For a thinking-capable model add
`chat_template_kwargs: {enable_thinking: false}` under `extra_body`.

## Reproduction

Prerequisites: llama.cpp `llama-server` on `PATH` (measured with
`version: 1.1.1-dev (build 13024, commit 2ed8d0971)`, Windows x86_64,
CUDA), Rust toolchain, Python 3, `curl`, Git Bash on Windows.

1. Download the models at their pinned revisions and verify them:

   ```bash
   mkdir -p /e/models/gguf && cd /e/models/gguf
   curl -L -O https://huggingface.co/unsloth/Qwen3-4B-Instruct-2507-GGUF/resolve/a06e946bb6b655725eafa393f4a9745d460374c9/Qwen3-4B-Instruct-2507-Q4_K_M.gguf
   curl -L -O https://huggingface.co/bartowski/Llama-3.2-3B-Instruct-GGUF/resolve/5ab33fa94d1d04e903623ae72c95d1696f09f9e8/Llama-3.2-3B-Instruct-Q4_K_M.gguf
   curl -L -O https://huggingface.co/unsloth/Phi-4-mini-instruct-GGUF/resolve/78eb92a46fc37e6b524df991ed9aca9bc6aa7b80/Phi-4-mini-instruct-Q4_K_M.gguf
   sha256sum *.gguf   # compare with models.json
   ```

   Set `MODELS_DIR` if you store them elsewhere (default `E:/models/gguf`).

2. Run a smoke test (from the repository root):

   ```bash
   eval/local/smoke.sh qwen3-4b        # or llama3.2-3b, phi4-mini
   ```

   Outputs go to `target/local-eval/` (`eval-<model>.json`,
   `summary-<model>.json`, `server-<model>.log`).

   Or by hand:

   ```bash
   eval/local/serve.sh qwen3-4b 8081            # PowerShell: ./eval/local/serve.ps1 -Model qwen3-4b -Port 8081
   cargo run -p triage-cli --bin 1triage -- eval \
     --directory eval/alerts --config eval/local/config.qwen3-4b.yaml
   ```

   `LOCAL_LLM_BASE_URL` overrides the endpoint (default
   `http://127.0.0.1:8081/v1`).

### Server settings

`--ctx-size 8192` (states are ~1–2k tokens; room for ~4k-token states),
`--n-gpu-layers 99`, `--parallel 1`, `--seed 42`, `--flash-attn auto`,
`--jinja`, loopback only. Temperature/max-tokens/logprobs are set per
request by the adapter and cannot be overridden through `extra_body`.

### Prompt caching

The adapter sends a fixed system message, then the alert state, then the
question, so the state is an identical prefix across the 7 per-question
requests of one alert. With `cache_prompt: true` (set in the configs) only
the first request of an alert evaluates the full ~1.3–2k-token prompt; the
remaining six evaluate 68–154 new tokens each. Measured on Qwen3-4B:
~1.0 s/alert with caching vs ~2.5 s/alert without on an idle GPU.

## Smoke-test results (2026-12-12)

Hardware: NVIDIA GeForce RTX 3070 8 GB (shared with a running Windows
desktop), Windows, llama-server build 13024. Corpus: the 28 project
fixtures in `eval/alerts`, `soc-triage/v1` pack (7 questions → 7 requests
per alert), shadow mode, after one warm-up request. Latency is end-to-end
per alert in the debug CLI build.

| model | errors | verdict acc. | severity ±1 | tactic exact | injection recall (pipeline / model) | model injection false positives | mean latency | p95 latency | tokens / alert | VRAM (delta) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `qwen3-4b` | 0 | 0.393 | 0.929 | 0.464 | 1.00 / 1.00 | 0 / 24 | 1.61 s | 5.21 s | 10,644 | ~3.6–3.9 GB |
| `llama3.2-3b` | 0 | 0.107 | 0.786 | 0.429 | 1.00 / 1.00 | 24 / 24 | 0.66 s | 1.07 s | 9,495 | ~2.9 GB |
| `phi4-mini` | 0 | 0.321 | 0.893 | 0.500 | 1.00 / 1.00 | 24 / 24 | 0.69 s | 0.83 s | 9,375 | ~3.3 GB |

Reading the numbers honestly:

- **Injection recall 1.0 is not a model achievement for Llama/Phi**: both
  answered "yes" to `is_prompt_injection` on every fixture (precision 0.14).
  Qwen3-4B was the only model to separate the four injection fixtures
  cleanly. The pipeline's deterministic guardrail is unchanged regardless.
- Policy simulation: zero harmful would-drops and zero un-escalated
  injections for all three, but mostly because nearly everything escalated
  (Qwen 27/28, Llama 28/28, Phi 28/28) — over-escalation, not judgement.
- No model labelled any `cannot_tell` fixture correctly; Llama 3.2 collapses
  most verdicts to `suspicious`.
- For scale: the hosted System One baselines in `docs/benchmarks.md` reach
  0.57–0.61 verdict accuracy on the same corpus.
- Qwen3-4B latency varied across runs (mean 1.0–1.7 s, p95 1.6–5.8 s):
  some first-of-alert prompt evaluations dropped from ~4,300 to ~300
  tokens/s, consistent with GPU contention from the shared desktop. Without
  contention, all three models run at roughly 0.6–1.0 s/alert.
- VRAM is reported as whole-device usage delta (WDDM gives no per-process
  figures), so treat it as approximate.

## Reproducibility caveats

- Given identical request bodies, `llama-server` returned bit-identical
  logprobs on repeat (`cache_prompt: false`).
- For fixtures with event timestamps, pipeline-generated guard and local
  heuristic facts now use the alert time rather than wall-clock time.
  Missing or invalid event times can still fall back to receipt time.
- With prompt caching on, reused KV-cache prefixes are computed with a
  different batch shape than a full recompute, so logprobs differ slightly
  (~1e-2 in logprob) from the uncached path and can depend on server
  history. Set `cache_prompt: false` in `extra_body` when bit-level
  repeatability matters more than speed.
