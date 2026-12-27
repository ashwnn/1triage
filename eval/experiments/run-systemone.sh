#!/usr/bin/env bash
# Run native 1triage benchmarks against an already-running Scene1 SystemOne server.
#
# Usage: eval/experiments/run-systemone.sh <run-name> [dataset ...]
#   datasets: corpus mfaks-injection mfaks oracle secalertbench wazuh-lab
#             historical-replay (default: corpus mfaks-injection mfaks oracle
#             secalertbench wazuh-lab)
#
# Required environment:
#   SCENE1_SYSTEMONE_MODEL=/absolute/or/repo-relative/path/to/checkpoint
# Optional environment:
#   SCENE1_SYSTEMONE_ENDPOINT=http://127.0.0.1:8091/v1/systemone
#   PYTHON=target/scene1-venv/bin/python   (must have PyYAML)
#   RESULTS=eval/results/local             (output root)
#   TRIAGE_BIN=target/release/1triage      (already-built binary)
#   RESUME_FORCE=1                         (pass --resume-force)
#   LIMIT=N                                (smoke only; never quality evidence)
#   MFAKS_SAMPLE=N                         (deviation; breaks comparability with full mfaks baselines)
#   ALLOW_PROVIDER_ERRORS=1                (do not use for publishable evidence)
#
# The script intentionally does not start or stop the Python model server and
# never uses llama-server. Start the server in a separate shell, for example:
#   SCENE1_SYSTEMONE_MODEL=/path/to/checkpoint \
#   target/scene1-venv/bin/python -m scene1.systemone.serve
# The preflight verifies /health, the exact checkpoint path, immutable artifact
# provenance, and a complete synthetic all-question response before scoring.
set -euo pipefail

if [[ $# -lt 1 ]]; then
  echo "usage: $0 <run-name> [dataset ...]" >&2
  exit 64
fi
model="$1"
shift || true
if [[ ! "$model" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]]; then
  echo "run-name must be a safe path component (letters, digits, dot, underscore, dash)" >&2
  exit 64
fi

root="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$root"
results="${RESULTS:-eval/results/local}"
bin="${TRIAGE_BIN:-target/release/1triage}"
endpoint="${SCENE1_SYSTEMONE_ENDPOINT:-http://127.0.0.1:8091/v1/systemone}"
checkpoint="${SCENE1_SYSTEMONE_MODEL:-}"
ext="eval/external/generated"
seed=20261212
workspace="target/systemone-native/$model"

if [[ -z "$checkpoint" ]]; then
  echo "SCENE1_SYSTEMONE_MODEL is required so provenance can verify the served checkpoint" >&2
  exit 64
fi
if [[ ! -x "$bin" ]]; then
  echo "$bin is missing; build first, for example: cargo build --release -p triage-cli" >&2
  exit 65
fi
if [[ -n "${PYTHON:-}" ]]; then
  python_bin="$PYTHON"
elif [[ -x target/scene1-venv/bin/python ]]; then
  python_bin="target/scene1-venv/bin/python"
else
  python_bin="python3"
fi

datasets="${*:-corpus mfaks-injection mfaks oracle secalertbench wazuh-lab}"
mkdir -p "$workspace"
config_template="$workspace/config.systemone.template.yaml"
provenance="$workspace/systemone-provenance.json"

if ! "$python_bin" eval/tools/systemone_preflight.py \
  --endpoint "$endpoint" --model "$checkpoint" --out "$provenance" >"$workspace/preflight.stdout.json"; then
  cat >&2 <<EOF
SystemOne preflight failed; no benchmark rows were scored.
Start the intended server first, for example:
  SCENE1_SYSTEMONE_MODEL='$checkpoint' $python_bin -m scene1.systemone.serve
See $workspace/preflight.stdout.json and the error above.
EOF
  exit 75
fi

context_window="$("$python_bin" - "$provenance" <<'PY'
import json
import sys
with open(sys.argv[1], encoding="utf-8") as handle:
    value = (json.load(handle).get("health") or {}).get("max_length")
print(value if isinstance(value, int) and value > 0 else "")
PY
)"
context_args=()
if [[ -n "$context_window" ]]; then
  context_args=(--context-window "$context_window")
fi
"$python_bin" eval/tools/render_systemone_config.py \
  --template eval/local/config.scene1-systemone.yaml \
  --endpoint "$endpoint" --out "$config_template" "${context_args[@]}" >/dev/null

limit_args=()
if [[ -n "${LIMIT:-}" ]]; then
  limit_args=(--limit "$LIMIT")
  echo "WARNING: LIMIT=$LIMIT is a smoke setting, never model-quality evidence" >&2
fi
reliability_gates=()
if [[ "${ALLOW_PROVIDER_ERRORS:-0}" != 1 ]]; then
  reliability_gates=(--max-error-rate 0 --min-coverage 1)
else
  echo "WARNING: provider-error/coverage gates disabled; output is not publishable evidence" >&2
fi
resume_force=()
if [[ -n "${RESUME_FORCE:-}" ]]; then
  resume_force=(--resume-force)
fi

prepare_out() { # output-dir [overlay-config]
  local out="$1"
  local overlay="${2:-}"
  mkdir -p "$out"
  local overlay_args=()
  if [[ -n "$overlay" ]]; then
    overlay_args=(--overlay "$overlay")
  fi
  "$python_bin" eval/tools/render_systemone_config.py \
    --template eval/local/config.scene1-systemone.yaml \
    --endpoint "$endpoint" --out "$out/config.systemone.yaml" \
    "${overlay_args[@]}" "${context_args[@]}" >"$out/config-render.json"
  cp "$provenance" "$out/systemone-provenance.json"
}

run_command() { # out command-args...
  local out="$1"
  shift
  echo "== $model -> $out" >&2
  set +e
  "$bin" "$@" --config "$out/config.systemone.yaml" --out "$out" --resume \
    --max-cost-usd 0.01 --assumed-usd-per-mtok 0 \
    "${reliability_gates[@]}" "${resume_force[@]}" "${limit_args[@]}" \
    >"$out/stdout.json" 2>"$out/stderr.log"
  local status=$?
  set -e
  if [[ $status -ne 0 ]]; then
    echo "benchmark failed with exit $status; artifacts are incomplete and must not be interpreted as quality evidence: $out" >&2
    echo "see $out/stderr.log" >&2
    exit "$status"
  fi
}

require_file() {
  [[ -f "$1" ]] || { echo "missing required benchmark input $1; run eval/external/fetch.py first" >&2; exit 65; }
}

for requested in $datasets; do
  case "$requested" in
    corpus)
      out="$results/corpus/$model"
      prepare_out "$out"
      run_command "$out" eval --directory eval/alerts --arms unenriched,enriched \
        --evidence-class synthetic --split-repeats 50
      ;;
    mfaks-injection|injection)
      require_file "$ext/mfaks-injection/labels.jsonl"
      out="$results/injection/$model"
      prepare_out "$out"
      run_command "$out" eval --evidence-class benchmark --directory "$ext/mfaks-injection" \
        --arms unenriched --dedupe off --split-repeats 20
      ;;
    mfaks)
      require_file "$ext/mfaks/labels.jsonl"
      "$python_bin" eval/tools/derive_labels.py "$ext/mfaks/labels.jsonl" "target/labels.mfaks.jsonl" \
        --group-field mfaks_log_file --split-field mfaks_scenario --calibration fox >/dev/null
      sample_args=()
      if [[ -n "${MFAKS_SAMPLE:-}" ]]; then
        sample_args=(--sample "$MFAKS_SAMPLE" --seed "$seed")
        echo "WARNING: MFAKS_SAMPLE=$MFAKS_SAMPLE deviates from the full qwen3-4b baseline" >&2
      fi
      out="$results/mfaks/$model"
      prepare_out "$out"
      run_command "$out" eval --evidence-class benchmark --directory "$ext/mfaks" \
        --labels target/labels.mfaks.jsonl --split predefined --dedupe off \
        --arms unenriched "${sample_args[@]}"
      ;;
    oracle)
      require_file "$ext/oracle/labels.jsonl"
      out="$results/oracle/$model"
      prepare_out "$out"
      run_command "$out" eval --evidence-class benchmark --directory "$ext/oracle" \
        --arms unenriched --split predefined --dedupe off
      ;;
    secalertbench)
      require_file "$ext/secalertbench/labels.jsonl"
      out="$results/secalertbench/$model"
      prepare_out "$out"
      run_command "$out" eval --evidence-class benchmark --directory "$ext/secalertbench" \
        --arms unenriched --sample 2000 --seed "$seed" --dedupe off --split-repeats 20
      ;;
    wazuh|wazuh-lab)
      out="$results/wazuh-lab/$model"
      prepare_out "$out"
      run_command "$out" replay --source wazuh \
        --input eval/operational/wazuh-lab/alerts.jsonl \
        --labels eval/operational/wazuh-lab/dispositions.jsonl \
        --compare-baselines --report "$out/report.html" --evidence-class integration
      ;;
    historical-replay)
      out="$results/historical-replay/$model"
      prepare_out "$out" eval/operational/historical-replay/config-pit-day1.yaml
      run_command "$out" replay --source generic \
        --input eval/operational/historical-replay/alerts.jsonl \
        --labels eval/operational/historical-replay/dispositions.jsonl \
        --fact-rules eval/operational/historical-replay/fact-rules.yaml \
        --compare-baselines --report "$out/report.html"
      ;;
    *)
      echo "unknown dataset $requested" >&2
      exit 64
      ;;
  esac
done
