#!/usr/bin/env bash
# Re-run the offline analysis for every finished run with ONE binary, so all
# published tables come from the same analysis code. Zero provider calls:
# only scored.jsonl (frozen model outputs) and labels are read; analysis
# settings are restored from each run's manifest.json.
#
# Usage: eval/experiments/reanalyze.sh [results-dir]   (default eval/results/local)
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"; cd "$root"
results="${1:-eval/results/local}"
bin="${TRIAGE_BIN:-target/release/1triage}"
ext="eval/external/generated"
python eval/tools/derive_labels.py "$ext/mfaks/labels.jsonl" target/labels.mfaks.jsonl \
  --group-field mfaks_log_file --split-field mfaks_scenario --calibration fox >/dev/null
labels_for() {
  case "$1" in
    corpus) echo eval/labels.jsonl ;;
    oracle) echo "$ext/oracle/labels.jsonl" ;;
    mfaks) echo target/labels.mfaks.jsonl ;;
    injection) echo "$ext/mfaks-injection/labels.jsonl" ;;
    secalertbench) echo "$ext/secalertbench/labels.jsonl" ;;
    wazuh-lab) echo eval/operational/wazuh-lab/dispositions.jsonl ;;
    *) return 1 ;;
  esac
}
for run in "$results"/*/*/; do
  run="${run%/}"
  [[ -f "$run/scored.jsonl" && -f "$run/manifest.json" ]] || continue
  dataset="$(basename "$(dirname "$run")")"
  labels="$(labels_for "$dataset")" || { echo "skip $run (unknown dataset)" >&2; continue; }
  echo "== analyze $run" >&2
  set +e
  "$bin" analyze --scored "$run/scored.jsonl" --labels "$labels" --manifest "$run/manifest.json" \
    --out "$run" --report "$run/report.html" >"$run/analyze.stdout.json"
  status=$?
  set -e
  [[ $status -eq 0 || $status -eq 2 ]] || { echo "analyze failed for $run ($status)" >&2; exit $status; }
done
python eval/tools/summarize_results.py "$results"
