# SystemOne evaluation bridge prototype

`scene1/systemone_eval` is a CPU-only bridge for evaluating a SystemOne-style
cross-encoder decision model with the same native 1triage harness used by the
Qwen/logprob and prior Scene1 runs. It converts decision captures into
`1triage.scored/v1`; it does not train a model, call a model provider, or make
any benchmark row available for training.

The bridge is intentionally conservative:

- alert, model, and dataset text is untrusted data and is never interpreted as
  instructions;
- malformed or missing model outputs become fail-open provider-error records
  instead of being dropped or partially scored;
- missing outputs are synthesized for every expected label/arm so the label set
  remains the denominator for coverage and workload;
- benchmark rows remain evaluation-only and must not be used for training,
  threshold fitting, prompt iteration, checkpoint selection, or overlap removal
  on the training side;
- no upstream row-level data, row-level scores, weights, secrets, or generated
  benchmark corpora belong in git.

## Layout

| File | Purpose |
| --- | --- |
| `contract.py` | Strict SystemOne envelope to canonical typed-answer conversion. |
| `state.py` | `1triage.state/v1` feature reconstruction, prompt-injection guard compatibility, and content-hash approximation. |
| `policy.py` | Deterministic local evaluator for the packaged 1triage policy language. |
| `convert.py` | Decision-capture conversion into native `scored.jsonl` plus a conversion audit. |
| `manifest.py` | Dataset/conversion/comparison manifest schemas and validation. |
| `split.py` | Deterministic group/content-hash-linked split checker matching native semantics. |
| `leakage.py` | Exact and near-duplicate overlap audit that emits only hashes and counts. |
| `metrics.py` | Score coverage, native-compatible 10-bin calibration, and matched-recall workload analysis. |
| `compare.py` | Run inspection, fairness gates, metric summary, and Markdown/JSON comparison. |
| `fixture.py` | Small fully synthetic end-to-end fixture. |
| `test_systemone_eval.py` | CPU-only unit and end-to-end smoke tests. |

The only Python dependency beyond the standard library is PyYAML, already
listed in `scene1/requirements.txt`. No GPU is required or used.

## Input contract

SystemOne decision output is accepted in the native 1triage wire envelope,
including the SystemOne dialect below:

```json
{
  "capture_schema": "systemone-eval.decision-capture/v1",
  "alert_id": "syn-001",
  "arm": "unenriched",
  "run_id": "systemone-2026-01-01-a",
  "latency_ms": 123.0,
  "native_features": {
    "alert_id": "syn-001",
    "source": "generic",
    "correlation_key": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    "content_hash": "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
    "facts": []
  },
  "state": {"schema": "1triage.state/v1"},
  "response": {
    "answers": {
      "is_malicious": {"type": "noul", "noul": 0.94, "confidence": 0.9},
      "verdict": {
        "type": "choice",
        "choice": "malicious",
        "probabilities": {"malicious": 0.9}
      },
      "severity": {
        "type": "score",
        "score": 3,
        "label": "High",
        "probabilities": {"0": 0.0, "1": 0.0, "2": 0.0, "3": 1.0, "4": 0.0}
      }
    },
    "model": "systemone-cross-encoder",
    "model_version": "weights-sha256-or-revision",
    "usage": {"prompt_tokens": 1200, "completion_tokens": 80, "cost": 0.0}
  }
}
```

The example is abbreviated; a real row must contain one answer for every
question in `packs/soc-triage/v1/pack.yaml`. `type` remains `noul` in the
canonical answer because that is 1triage's nullable-probability type, but the
input value field may be either `noul` or `probability` and the converter never
emits the input `noul` value-key form. Choice probabilities may be an object or
a list of `{value, probability}` entries. Choice probabilities use the pack's canonical
option keys; score probabilities use ordinal keys such as `"0"` through `"4"`,
matching the SystemOne score legend. Keys are preserved rather than normalized.
Strict required fields are enforced inside the decision envelope; malformed or
incomplete envelopes become `provider_error` records with `error_kind=schema`.
Malformed capture wrappers are different: an invalid, missing, or out-of-scope
`alert_id`/arm attribution can contaminate coverage silently, so conversion
fails loudly rather than guessing an arm.

Accepted arm values are exactly `unenriched` and `enriched`. Preferred rows
include:

1. `alert_id`, arm, run/model/version/usage, finite nonnegative latency, the
   exact returned response, and exact native features when the serving system
   can emit them;
2. otherwise the exact `1triage.state/v1` sent to the model, either embedded in
   the row or in a separate state JSONL file containing
   `{alert_id, arm, state}` entries;
3. for errors, `response: null` or an omitted response plus `error_kind` and
   `error`; or no row at all, in which case conversion synthesizes a missing-
   output provider error for every expected arm.

Exact native features are preferred because truncation, redaction, compacting,
time windows, and enrichment budgets can make reconstruction from a state
non-identical to the native scorer's original feature derivation. Reconstructed
features are compatibility metadata and are recorded in feature-provenance
counts plus `content_hash_reconstructed_from_state` conversion warnings. Never
reconstruct benchmark labels into model input or vice versa.

## Exact fair-benchmark protocol

This protocol is designed for comparing SystemOne captures with qwen/logprob
and prior Scene1 outputs on the same frozen corpus.

### 1. Register the dataset before use

Create a dataset manifest before training or evaluation. It must contain only
metadata: source names, paths or URLs, licenses/terms, roles, row counts, file
hashes, corpus hashes, and a split specification. It must not embed row-level
upstream data. The conversion commands write a run manifest; the dataset
manifest is a separate provenance object and should be reviewed before any
experiment.

Validate it with:

```sh
python3 -m scene1.systemone_eval validate-manifest --manifest dataset-manifest.json
```

Use `role: benchmark` for the frozen benchmark and `role: training` only for
sources that are demonstrably outside every evaluation family. Sources whose
names or paths indicate `eval/alerts`, HALO, Wazuh lab, historical replay,
ORACLE upstream test, SecAlertBench, or near duplicates are hard violations for
training roles.

### 2. Audit training/evaluation overlap before training

The leakage helper never copies candidate text into its report. It reports
counts, alert IDs when present, containment scores, and SHA-256 hashes only:

```sh
python3 -m scene1.systemone_eval leakage \
  --training train-source.jsonl \
  --evaluation eval-source.jsonl \
  --out target/systemone-overlap.json
```

Exact overlap uses canonical raw-evidence JSON. Near overlap uses the same
normalization and threshold family as the existing Scene1 benchmark filter:
five-word shingles, at least eight distinct shingles, and 85% containment after
case-folding and normalizing timestamps, IP-like strings, long hexadecimal
strings, and numbers. This is a conservative metadata audit, not proof of zero
semantic overlap. Any exact or near overlap exits nonzero; remove or embargo
the affected training rows and re-audit before proceeding. Do not use benchmark
rows to construct or tune the removal rules.

### 3. Freeze labels, grouping, and split assignment

Use the corpus labels exactly once as the evaluation denominator. Preserve
`group` identifiers and native `content_hash` values. Grouped alerts and
content duplicates must remain on one side of a split, including transitive
linkage (`A` shares a group with `B`, and `B` shares content with `C`, so all
three share a split).

Check or reproduce an assignment with:

```sh
python3 -m scene1.systemone_eval split \
  --rows target/frozen-split-units.jsonl \
  --seed 20261212 \
  --out target/systemone-split.json
```

`target/frozen-split-units.jsonl` is metadata only (`alert_id`, `group`,
`content_hash`, label booleans, optional time/split). When reproducing an
already frozen native split, `--labels labels.jsonl --scored scored.jsonl` may
be used solely to recover those content hashes; model scores in that file must
not influence the assignment.

Native analysis remains authoritative. The default benchmark split is
stratified with seed `20261212`; upstream-predefined suites keep their upstream
splits. Calibration may fit operating thresholds. Test rows must not tune
thresholds, prompts, checkpoints, architectures, or inclusion/exclusion rules.

### 4. Capture SystemOne decisions once

Run serving in shadow mode for both arms over the same fixed input states.
Capture both successful envelopes and errors. Do not retry until the output
looks better: retries and timeouts are part of the measured serving system. Do
not alter policy actions; automatic drop remains disabled. Model weights and
row-level outputs stay outside git.

For each alert and arm there must be exactly one final row. If the serving
system retries internally, capture the terminal response or terminal error and
the aggregate latency/cost policy used by that serving system; document the
semantics in the run manifest.

### 5. Convert without dropping failures

Example conversion:

```sh
python3 -m scene1.systemone_eval convert \
  --decisions target/systemone-run/decisions-systemone.jsonl \
  --labels target/systemone-run/labels.jsonl \
  --states target/systemone-run/states.jsonl \
  --out target/systemone-run/native \
  --arms unenriched,enriched \
  --source generic \
  --model systemone-cross-encoder \
  --model-version '<weights-or-config-sha256>' \
  --evidence-class benchmark
```

`--arms` is the complete benchmark arm set being converted, not a filter. A
capture containing valid rows outside that set, or alert IDs outside the label
denominator, is rejected instead of silently mixing incompatible evidence. The
output directory must be new or empty so stale analysis cannot be mistaken for
the current conversion. The converter writes:

- `scored.jsonl` in `1triage.scored/v1`;
- copied `labels.jsonl` plus a `manifest.json` run manifest;
- `conversion-audit.json` with counts, input hashes, warnings, missing output
  pairs, feature provenance counts, model identity counts, score coverage,
  latency completeness, and usage/cost coverage.

`--evidence-class` must describe the corpus exactly. For example, the
repository's authored `eval/alerts` corpus is run as `synthetic` by the
existing experiment scripts, while external frozen suites are normally
`benchmark`; a mismatched evidence class correctly fails fairness.

The converter embeds the analysis controls in the run manifest so a later
offline `analyze` call uses the same configuration without provider calls.
Match the baseline run being compared rather than accepting defaults blindly:
the existing internal corpus uses `--split-repeats 50`; the current injection
and SecAlertBench scripts use `--split-repeats 20 --dedupe off`; ORACLE uses a
predefined split and zero repeats. Inspect the baseline `manifest.json` before
final measurement. When `eval/baselines/deterministic-fact-rules.yaml` exists,
it is recorded by default to match the native experiment scripts; use
`--no-fact-rules` only for a comparison in which every system deliberately
omitted deterministic fact rules. `analysis_config` mismatch is a hard
fairness failure, so an accidental mismatch is safe but not publishable.

Every expected `(alert_id, arm)` appears exactly once in the final effective
record set. Terminal malformed rows are complete provider errors; their
`raw_answers` are empty rather than partially trusted. A scored duplicate is
preferred over a skipped/error duplicate, matching native rescue semantics, but
duplicate lines are surfaced in coverage and fairness warnings. The alert's
deterministic prompt-injection guard is applied only as a floor on the
effective `is_prompt_injection` answer; raw model answers remain available for
model-quality analysis.

### 6. Analyze with the native harness

Use the same native binary or image for every system being compared:

```sh
target/debug/1triage analyze \
  --scored target/systemone-run/native/scored.jsonl \
  --labels target/systemone-run/native/labels.jsonl \
  --manifest target/systemone-run/native/manifest.json \
  --out target/systemone-run/native
```

Use a release binary for final measurements. Do not rebuild the binary between
systems in a comparison. Native `analysis.json` is the primary evidence because
it performs the same join, split, bootstrap, policy simulation, latency, cost,
calibration, and operating-point calculations for every run. The Python
metrics in this package are audit controls, not replacements for native
analysis.

### 7. Compare systems under fairness gates

Example:

```sh
python3 -m scene1.systemone_eval compare \
  --run qwen-logprob=target/qwen-run \
  --run scene1=target/scene1-run \
  --run systemone=target/systemone-run/native \
  --out target/systemone-comparison
```

If an older run lacks `analysis.json`, reanalyze it without provider calls:

```sh
python3 -m scene1.systemone_eval compare \
  --run qwen-logprob=target/qwen-run \
  --run systemone=target/systemone-run/native \
  --labels target/frozen-labels.jsonl \
  --reanalyze --bin target/debug/1triage \
  --out target/systemone-comparison
```

Fairness fails when compared runs differ in evaluated alert IDs/count, analysis
schema/config, split outcome, per-arm input feature fingerprints (content,
correlation, and fact-metadata digests), pack hash, policy hash, evidence class,
or labels hash (when labels are available). It also fails on incomplete or
contaminated evaluated coverage such as labels without records, rejected or
contradictory labels, unlabelled records, skipped-only alerts, invalid split,
predefined split exclusions/conflicts, mock-provider evidence, or cross-split
duplicates. Warnings cover arms that are not present in every system,
duplicate score lines, incomplete primary-answer coverage, content-hash
duplicates, missing labels copies, missing cost rows, conflicting labels, and
unavailable provenance hashes. A warning does not mean equality; it means the
comparison may be directionally useful but must be interpreted explicitly.

A comparison is publishable only when the fairness gate passes and the report
includes, side by side:

- operating threshold fit on calibration and achieved test recall/FN;
- workload reduction at that operating point;
- matched-recall workload reduction for recall targets actually reached by all
  compared systems, with `null` where a frontier is unavailable;
- verdict macro-F1 and other component metrics only within the same evidence
  class and arm semantics;
- score coverage, provider/schema/missing-output errors, and skipped rows;
- latency, token usage, cost completeness, and model/version hashes;
- prompt-injection guard interactions and shadow-policy behavior.

Matched-recall reduction is a descriptive test-set frontier. It must never be
used alone to choose a threshold, checkpoint, prompt, or model because doing so
would tune on the test set. Report achieved recall first; if systems do not
reach the same recall target, their workload reductions are not matched.

## Synthetic smoke fixture

The fixture is fully synthetic and hand-written. It is a wiring test only, not
model-quality evidence:

```sh
python3 -m scene1.systemone_eval fixture --out target/systemone-fixture
python3 -m scene1.systemone_eval convert \
  --decisions target/systemone-fixture/decisions-systemone.jsonl \
  --labels target/systemone-fixture/labels.jsonl \
  --states target/systemone-fixture/states.jsonl \
  --out target/systemone-fixture/native \
  --arms unenriched,enriched \
  --evidence-class synthetic
target/debug/1triage analyze \
  --scored target/systemone-fixture/native/scored.jsonl \
  --labels target/systemone-fixture/native/labels.jsonl \
  --manifest target/systemone-fixture/native/manifest.json \
  --out target/systemone-fixture/native
python3 -m scene1.systemone_eval compare \
  --run systemone=target/systemone-fixture/native \
  --run systemone-copy=target/systemone-fixture/native \
  --out target/systemone-fixture/comparison
```

The fixture has 12 alerts, six calibration and six test under the default seed,
and deliberately omits the enriched output for `syn-006`. Conversion therefore
produces 24 records: 23 successful scored rows plus one missing-output provider
error. It includes a prompt-injection case that exercises the deterministic
guard floor and a successful unenriched row with incomplete cost accounting.
Because the synthetic answers are near-oracle, its metrics are not meaningful
beyond end-to-end compatibility.

## Tests

From the repository root, after installing the small Python dependency set if
the environment has not already done so:

```sh
python3 -m pip install -r scene1/requirements.txt
python3 -m unittest scene1.systemone_eval.test_systemone_eval -v
```

The end-to-end test uses an existing `target/debug/1triage` or
`target/release/1triage` binary when present and skips that one integration if
the native binary has not been built. Build it CPU-only with:

```sh
cargo build -p triage-cli
```

## Known gaps and limitations

- This prototype does not know the final sibling `systemone_serving` capture
  format beyond the documented envelope; adapter additions should remain in
  `extract_capture` and must preserve terminal-error capture.
- Reconstructed content hashes match the native alert-only digest for exact,
  untruncated, unredacted default-builder states (the synthetic fixture pins a
  native-validated digest), but become approximate compatibility metadata when
  serving truncates, redacts, compacts, or otherwise transforms state. Exact
  native feature capture is required for strongest dedup and audit equivalence.
- The Python policy evaluator mirrors the packaged policy language closely
  enough for fixture conversion and audit, but the native Rust analyzer remains
  authoritative for benchmark claims.
- The Python prompt-injection guard mirrors current regex rules, but exact
  parity for future guard changes is not guaranteed; captured native guard
  features should supersede reconstruction when available.
- Leakage audit normalization is intentionally conservative and can produce
  false-positive near matches for template-generated logs, while semantic
  paraphrases can still evade it.
- Matched-recall analysis requires complete oracle curves in native analysis;
  it is unavailable for predefined split suites without independent calibration
  and for runs whose native summaries omit curve points. If any compared system
  lacks an arm, that arm's matched frontier is reported as unavailable rather
  than silently computed over a subset.
- `analysis.json` does not record the analyzer binary/version, so the comparator
  cannot cryptographically verify that the same analyzer build produced every
  run. Operators must still fix the binary/image externally.
- The scored schema has no byte-level digest of the complete serialized state.
  Input fingerprints cover alert content/correlation plus fact metadata, but
  exact equality of truncation/redaction envelope bytes still depends on using
  the same fixed state-capture pipeline.
- Published result directories in git intentionally omit row-level
  `scored.jsonl`; comparisons require the local experiment artifacts or a
  retained copy of those files. The comparator refuses to infer coverage from
  aggregate JSON alone.
- Cost comparison is only meaningful when all systems expose compatible cost
  accounting. Missing cost rows are warnings, not normalization.
