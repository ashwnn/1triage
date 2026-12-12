#!/usr/bin/env bash
# Historical-replay experiment on the Wazuh integration-test lab alerts
# (eval/operational/wazuh-lab) with a local model served by llama-server.
#
# Usage: eval/experiments/run-replay.sh <qwen3-4b|llama3.2-3b|phi4-mini|qwen3-8b>
# Output: $RESULTS/wazuh-lab/<model>/ (scored.jsonl, analysis.json, report.html)
set -euo pipefail
model="${1:?usage: $0 <model>}"
root="$(cd "$(dirname "$0")/../.." && pwd)"; cd "$root"
results="${RESULTS:-eval/results/local}"
port="${PORT:-8081}"
bin="${TRIAGE_BIN:-target/release/1triage}"
export LOCAL_LLM_BASE_URL="http://127.0.0.1:${port}/v1"
if curl -sf "http://127.0.0.1:${port}/health" >/dev/null 2>&1; then
  echo "port ${port} already serving; stop it first" >&2; exit 75
fi
eval/local/serve.sh "$model" "$port" >"target/llama-server-${model}-replay.log" 2>&1 &
server_pid=$!
trap 'kill $server_pid 2>/dev/null || true' EXIT
for _ in $(seq 1 120); do curl -sf "http://127.0.0.1:${port}/health" >/dev/null && break; sleep 1; done
curl -s "http://127.0.0.1:${port}/v1/chat/completions" -H 'content-type: application/json' \
  -d '{"model":"'"$model"'","messages":[{"role":"user","content":"warm up"}],"max_tokens":1}' >/dev/null
out="$results/wazuh-lab/$model"
mkdir -p "$out"
set +e
"$bin" replay --source wazuh \
  --input eval/operational/wazuh-lab/alerts.jsonl \
  --labels eval/operational/wazuh-lab/dispositions.jsonl \
  --config "eval/local/config.${model}.yaml" \
  --compare-baselines --out "$out" --report "$out/report.html" --resume \
  --max-cost-usd 0.01 --assumed-usd-per-mtok 0 --evidence-class integration >"$out/stdout.json"
status=$?
set -e
[[ $status -eq 0 || $status -eq 2 ]] || exit $status
