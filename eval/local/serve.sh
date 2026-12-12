#!/usr/bin/env bash
# Start llama.cpp llama-server for one local model with deterministic settings.
#
# Usage: eval/local/serve.sh <qwen3-4b|llama3.2-3b|phi4-mini|qwen3-8b> [port]
#
# Environment:
#   MODELS_DIR     directory holding the GGUF files (default: E:/models/gguf)
#   CTX_SIZE       context window in tokens (default: 8192)
#   LLAMA_SERVER   llama-server binary (default: llama-server on PATH)
#
# Sampling temperature is set per request by the logprob adapter
# (temperature 0, max_tokens 1); the fixed seed only matters if a client
# ever samples. One slot (--parallel 1) keeps the alert-state prompt cache
# warm across the per-question requests of one alert.
set -euo pipefail

name="${1:-}"
port="${2:-8081}"
models_dir="${MODELS_DIR:-E:/models/gguf}"
ctx_size="${CTX_SIZE:-8192}"
server="${LLAMA_SERVER:-llama-server}"

case "$name" in
  qwen3-4b) file="Qwen3-4B-Instruct-2507-Q4_K_M.gguf" ;;
  llama3.2-3b) file="Llama-3.2-3B-Instruct-Q4_K_M.gguf" ;;
  phi4-mini) file="Phi-4-mini-instruct-Q4_K_M.gguf" ;;
  qwen3-8b) file="Qwen3-8B-Q4_K_M.gguf" ;;
  *)
    echo "usage: $0 <qwen3-4b|llama3.2-3b|phi4-mini|qwen3-8b> [port]" >&2
    exit 64
    ;;
esac

model_path="$models_dir/$file"
if [[ ! -f "$model_path" ]]; then
  echo "model file not found: $model_path (see eval/local/models.json for the pinned download URL)" >&2
  exit 66
fi

exec "$server" \
  --model "$model_path" \
  --alias "$name" \
  --host 127.0.0.1 \
  --port "$port" \
  --ctx-size "$ctx_size" \
  --n-gpu-layers 99 \
  --parallel 1 \
  --seed 42 \
  --flash-attn auto \
  --jinja \
  --no-webui
