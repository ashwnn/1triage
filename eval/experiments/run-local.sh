#!/usr/bin/env bash
# Reproduce the local-model comparative experiments (docs/research/report.md).
#
# Usage: eval/experiments/run-local.sh <qwen3-4b|llama3.2-3b|phi4-mini> [dataset ...]
#   datasets: corpus oracle mfaks injection secalertbench (default: all
#   datasets planned for that model, see plan_for below)
#
# Prerequisites:
#   - cargo build --release -p triage-cli
#   - python eval/external/fetch.py oracle --split all --group-by window; ... mfaks;
#     ... mfaks-injection; ... secalertbench   (licences: eval/external/README.md)
#   - model GGUF files per eval/local/models.json in $MODELS_DIR
#
# RESUME_FORCE=1 passes --resume-force (reuse rows after an input-set change).
# Every run is resumable (--resume) and writes to $RESULTS/<dataset>/<model>/.
# Row-sampled external benchmarks run with --dedupe off: their converters
# neutralise rule ids to prevent label leakage, so correlation keys would
# merge unrelated log windows (see docs/research/report.md, deviations).
# Local models report no cost, so the token-price estimate is set to zero;
# --max-cost-usd 0.01 then trips only on provider-REPORTED cost, i.e. if a
# config is ever pointed at a paid endpoint that reports usage cost.
set -euo pipefail

model="${1:?usage: $0 <model> [dataset ...]}"
shift || true
root="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$root"
results="${RESULTS:-eval/results/local}"
port="${PORT:-8081}"
bin="${TRIAGE_BIN:-target/release/1triage}"
export LOCAL_LLM_BASE_URL="http://127.0.0.1:${port}/v1"
ext="eval/external/generated"
seed=20261212

plan_for() {
  case "$1" in
    qwen3-4b) echo "corpus oracle mfaks injection secalertbench" ;;
    *) echo "corpus oracle mfaks" ;;
  esac
}
datasets="${*:-$(plan_for "$model")}"

server_pid=""
cleanup() { [[ -n "$server_pid" ]] && kill "$server_pid" 2>/dev/null || true; }
trap cleanup EXIT

start_server() {
  # Refuse to start if anything already answers on the port: on Windows a
  # second llama-server can bind the same port and silently serve requests
  # meant for another model.
  if curl -sf "http://127.0.0.1:${port}/health" >/dev/null 2>&1; then
    echo "port ${port} already serving; stop it first" >&2; exit 75
  fi
  eval/local/serve.sh "$model" "$port" >"target/llama-server-${model}.log" 2>&1 &
  server_pid=$!
  for _ in $(seq 1 120); do
    if curl -sf "http://127.0.0.1:${port}/health" >/dev/null; then break; fi
    sleep 1
  done
  curl -sf "http://127.0.0.1:${port}/health" >/dev/null || { echo "llama-server did not start" >&2; exit 1; }
  # Warm-up so the first timed alert does not pay model load / graph build.
  curl -s "http://127.0.0.1:${port}/v1/chat/completions" -H 'content-type: application/json' \
    -d '{"model":"'"$model"'","messages":[{"role":"user","content":"warm up"}],"max_tokens":1}' >/dev/null
}

run() { # dataset-name extra-args...
  local name="$1"; shift
  local out="$results/$name/$model"
  mkdir -p "$out"
  echo "== $model / $name -> $out" >&2
  "$bin" eval --config "eval/local/config.${model}.yaml" --out "$out" --resume \
    --max-cost-usd 0.01 --assumed-usd-per-mtok 0 ${RESUME_FORCE:+--resume-force} "$@" >"$out/stdout.json" || {
      status=$?; [[ $status -eq 2 ]] || exit $status; }  # exit 2 = a gate failed; still a result
}

start_server
for dataset in $datasets; do
  case "$dataset" in
    corpus)
      run corpus --directory eval/alerts --arms unenriched,enriched --evidence-class synthetic --split-repeats 50 ;;
    oracle)
      # Upstream calibration+development windows calibrate, test windows test.
      run oracle --evidence-class benchmark --directory "$ext/oracle" --arms unenriched --split predefined --dedupe off ;;
    mfaks)
      python eval/tools/derive_labels.py "$ext/mfaks/labels.jsonl" "target/labels.mfaks.jsonl" \
        --group-field mfaks_log_file --split-field mfaks_scenario --calibration fox >/dev/null
      if [[ "$model" == qwen3-4b ]]; then sample=(); else sample=(--sample 1200 --seed "$seed"); fi
      run mfaks --evidence-class benchmark --directory "$ext/mfaks" --labels target/labels.mfaks.jsonl --split predefined \
        --dedupe off --arms unenriched "${sample[@]}" ;;
    injection)
      run injection --evidence-class benchmark --directory "$ext/mfaks-injection" --arms unenriched --dedupe off --split-repeats 20 ;;
    secalertbench)
      run secalertbench --evidence-class benchmark --directory "$ext/secalertbench" --arms unenriched --sample 2000 --seed "$seed" --dedupe off --split-repeats 20 ;;
    *) echo "unknown dataset $dataset" >&2; exit 64 ;;
  esac
done
