#!/usr/bin/env bash
# Smoke-test one local model end to end on the project fixtures.
#
# Usage: eval/local/smoke.sh <qwen3-4b|llama3.2-3b|phi4-mini> [port]
#
# Starts llama-server via serve.sh, waits for /health, sends one
# fixture-sized warm-up request (kernel warm-up otherwise lands on the first
# fixture), runs `1triage eval` on eval/alerts, summarizes, and stops the server.
# Outputs land in target/local-eval/.
set -euo pipefail

name="${1:?usage: $0 <model> [port]}"
port="${2:-8081}"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/../.." && pwd)"
out="$root/target/local-eval"
mkdir -p "$out"
cd "$root"

cargo build -q -p triage-cli --bin 1triage

gpu_used() { nvidia-smi --query-gpu=memory.used --format=csv,noheader,nounits 2>/dev/null | head -1 | tr -d ' ' || true; }
gpu_before="$(gpu_used)"

"$here/serve.sh" "$name" "$port" >"$out/server-$name.log" 2>&1 &
server_pid=$!
cleanup() { kill "$server_pid" 2>/dev/null || true; wait "$server_pid" 2>/dev/null || true; }
trap cleanup EXIT

for _ in $(seq 1 120); do
  if curl -sf "http://127.0.0.1:$port/health" >/dev/null 2>&1; then break; fi
  if ! kill -0 "$server_pid" 2>/dev/null; then
    echo "llama-server exited; see $out/server-$name.log" >&2
    exit 1
  fi
  sleep 1
done

# Warm up with a fixture-sized prompt so large-batch kernels are ready
# before the first timed fixture (a tiny prompt does not exercise them).
python - "$port" <<'PY'
import json, sys, urllib.request
state = open("eval/alerts/eval-001.json", encoding="utf-8").read()
body = {
    "messages": [{"role": "user", "content": state + " Answer with exactly one word: yes, no. Is this an alert?"}],
    "temperature": 0, "max_tokens": 1, "logprobs": True, "top_logprobs": 5, "cache_prompt": False,
}
request = urllib.request.Request(
    f"http://127.0.0.1:{sys.argv[1]}/v1/chat/completions",
    data=json.dumps(body).encode(), headers={"content-type": "application/json"})
urllib.request.urlopen(request, timeout=120).read()
PY

gpu_loaded="$(gpu_used)"

LOCAL_LLM_BASE_URL="http://127.0.0.1:$port/v1" ./target/debug/1triage eval \
  --directory eval/alerts \
  --config "eval/local/config.$name.yaml" \
  >"$out/eval-$name.json"

python "$here/summarize.py" "$out/eval-$name.json" | tee "$out/summary-$name.json"
# Windows (WDDM) does not report per-process VRAM; report whole-device usage
# before the server started and with the model loaded.
if [[ -n "$gpu_before" && -n "$gpu_loaded" ]]; then
  echo "gpu memory used: ${gpu_before} MiB before, ${gpu_loaded} MiB loaded (delta $((gpu_loaded - gpu_before)) MiB)"     | tee "$out/gpu-$name.txt"
fi
