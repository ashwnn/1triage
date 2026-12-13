#!/usr/bin/env bash
# Score one dataset with one hosted OpenRouter decision model under an
# estimated cumulative spend limit.
#
# Usage: eval/experiments/run-hosted.sh <model-id> <dataset> <run-cap-usd>
#   datasets: corpus oracle mfaks injection secalertbench
#
# Spend control (two layers):
#   1. Per run: 1triage --max-cost-usd reserves estimated request costs before
#      scheduling, then settles reported costs (or token estimates).
#   2. Across runs: target/hosted-spend.json records every run's spend; a run
#      is refused if prior spend + its cap would exceed TOTAL_CAP_USD
#      (default 3.00). Real costs can exceed estimates. Set an OpenRouter key
#      credit limit for a hard guarantee; check real spend at openrouter.ai.
#
# Key: OPENROUTER_API_KEY, or OPENROUTER_KEY from ./.env. Never printed.
set -euo pipefail
model="${1:?model id}"; dataset="${2:?dataset}"; run_cap="${3:?run cap usd}"
root="$(cd "$(dirname "$0")/../.." && pwd)"; cd "$root"
total_cap="${TOTAL_CAP_USD:-3.00}"
ledger="target/hosted-spend.json"
bin="${TRIAGE_BIN:-target/release/1triage}"
ext="eval/external/generated"
seed=20261212
if [[ -z "${OPENROUTER_API_KEY:-}" && -f .env ]]; then
  OPENROUTER_API_KEY="$(sed -n 's/^OPENROUTER_KEY=//p' .env | tr -d '\r"'"'"' ')"
fi
export OPENROUTER_API_KEY OPENROUTER_MODEL="$model"
[[ -n "$OPENROUTER_API_KEY" ]] || { echo "no OpenRouter key" >&2; exit 65; }

safe_model="${model//\//_}"; safe_model="${safe_model//:/_}"
out="eval/results/hosted/$dataset/$safe_model"
update_ledger() {
  local run_out="$1" run_model="$2" run_dataset="$3"
  [[ -f "$run_out/manifest.json" && -f "$run_out/scored.jsonl" ]] || return 0
  python - "$ledger" "$run_out/manifest.json" "$run_out/scored.jsonl" "$run_model" "$run_dataset" <<'PY'
import json, sys, os
ledger, manifest, scored, model, dataset = sys.argv[1:]
with open(manifest, encoding="utf-8") as f:
    m = json.load(f)
run_id = m.get("run_id")
rows = json.load(open(ledger, encoding="utf-8")) if os.path.exists(ledger) else []
if not run_id:
    sys.exit(0)
charged = 0.0
with open(scored, encoding="utf-8") as f:
    for line in f:
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            if not line.endswith("\n"):
                break
            raise
        if row.get("run_id") == run_id:
            charged += row.get("charged_usd", 0.0)
existing = next((row for row in rows if row.get("run_id") == run_id), None)
if existing:
    existing["run_cost_usd"] = max(existing["run_cost_usd"], charged)
    existing["budget_exhausted"] = m.get("budget_exhausted")
else:
    rows.append({"model": model, "dataset": dataset, "run_id": run_id, "run_cost_usd": charged,
                 "budget_exhausted": m.get("budget_exhausted")})
with open(ledger + ".tmp", "w", encoding="utf-8") as f:
    json.dump(rows, f, indent=1)
os.replace(ledger + ".tmp", ledger)
print(f"run cost {charged:.4f} USD; cumulative {sum(r['run_cost_usd'] for r in rows):.4f} USD", file=sys.stderr)
PY
}
for previous_manifest in eval/results/hosted/*/*/manifest.json; do
  [[ -f "$previous_manifest" ]] || continue
  previous_out="${previous_manifest%/manifest.json}"
  update_ledger "$previous_out" "$(basename "$previous_out")" "$(basename "$(dirname "$previous_out")")"
done

prior="$(python - "$ledger" <<'PY'
import json, sys, os
p = sys.argv[1]
print(sum(r["run_cost_usd"] for r in json.load(open(p, encoding="utf-8"))) if os.path.exists(p) else 0.0)
PY
)"
python - "$prior" "$run_cap" "$total_cap" <<'PY' || { echo "refusing: would exceed total cap" >&2; exit 66; }
import sys
prior, cap, total = map(float, sys.argv[1:])
print(f"prior spend {prior:.4f} + run cap {cap:.4f} vs total cap {total:.2f}", file=sys.stderr)
sys.exit(0 if prior + cap <= total + 1e-9 else 1)
PY

mkdir -p "$out"
case "$dataset" in
  corpus) args=(--directory eval/alerts --arms unenriched,enriched --split-repeats 50 --evidence-class synthetic) ;;
  oracle) args=(--directory "$ext/oracle" --arms unenriched --split predefined --dedupe off --evidence-class benchmark) ;;
  mfaks)
    python eval/tools/derive_labels.py "$ext/mfaks/labels.jsonl" target/labels.mfaks.jsonl \
      --group-field mfaks_log_file --split-field mfaks_scenario --calibration fox >/dev/null
    args=(--directory "$ext/mfaks" --labels target/labels.mfaks.jsonl --split predefined --dedupe off --arms unenriched --evidence-class benchmark) ;;
  injection) args=(--directory "$ext/mfaks-injection" --arms unenriched --dedupe off --split-repeats 20 --evidence-class benchmark) ;;
  secalertbench) args=(--directory "$ext/secalertbench" --arms unenriched --sample 2000 --seed "$seed" --dedupe off --split-repeats 20 --evidence-class benchmark) ;;
  *) echo "unknown dataset" >&2; exit 64 ;;
esac
set +e
"$bin" eval --config eval/experiments/openrouter.yaml --out "$out" --resume \
  --max-cost-usd "$run_cap" --assumed-usd-per-mtok 0.30 --request-delay-ms "${DELAY_MS:-200}" \
  "${args[@]}" >"$out/stdout.json"
status=$?
set -e
update_ledger "$out" "$model" "$dataset"
[[ $status -eq 0 || $status -eq 2 ]] || exit $status
