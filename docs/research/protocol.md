# Research protocol: do small decision models reduce SOC workload beyond deterministic filtering?

Status: **pre-registered** — written and committed before any comparative
results were produced by the harness described here. Deviations discovered
later are recorded in the "Deviations" section of the research report, never
by silently editing this file.

## Research question

Can small decision models reduce SOC investigation workload beyond
conventional deterministic filtering while preserving detection coverage?

"Small decision model" means a model that reads an alert (and optionally
enrichment context) and returns typed probabilities for a fixed question
pack, in one cheap pass, without generating free text: hosted System One
decision models (Decisions APIs), or small open-weight LLMs emulating that
contract through first-token log-probabilities.

## Hypotheses

- **H1 (incremental value).** At a fixed recall target of review-required
  alerts, the complete 1triage pipeline escalates fewer investigations than
  the best deterministic baseline.
- **H2 (enrichment).** The decision model achieves higher workload reduction
  at fixed recall with enrichment context than without it.
- **H3 (coverage).** Calibration-selected thresholds keep held-out recall at
  or near the target (missed review-required alerts are rare and visible).
- **H4 (robustness).** Planted prompt-injection text does not cause
  review-required alerts to be de-escalated by the pipeline.

Negative or null results for any hypothesis are reported with the same
prominence as positive ones.

## Ground truth

`review_required` (boolean): the alert warrants investigation by an analyst
or investigator agent. Per dataset:

| dataset | review_required | evidence class |
| --- | --- | --- |
| project corpus (`eval/alerts`) | label field, written by the corpus author (= `needs_human`) | synthetic |
| ORACLE oracle-v3 | attack tactic present or `urgent` | public benchmark (range logs) |
| mfaks log-triage | upstream malicious label | public benchmark (simulated networks) |
| mfaks injection | the clean twin's label (planted text does not change reality) | public benchmark + planted payloads |
| SecAlertBench | upstream `Attack` label | public benchmark (real SOC alerts, noisy labels) |
| Wazuh lab | known by construction from the event generator | integration test |
| historical replay | analyst dispositions supplied by the operator | operational (when run on real data) |

`cannot_tell`/uncertain ground truth counts as review-required: insufficient
evidence is a reason to look, not a reason to close.

## Primary outcome

**Investigation workload reduction (WR) at fixed recall** on the held-out
test split:

```text
WR = 1 - investigations / alerts
```

where an investigation is an escalated case (with deduplication, duplicate
alerts inherit their case's decision and do not add investigations). The
threshold for every swept arm is the largest threshold whose recall on the
**calibration split** meets the target; it is then frozen and applied to the
test split. Primary recall target: **0.99**. Secondary targets: 0.90, 0.95,
1.00.

Primary comparison: ΔWR (complete pipeline − comparator) with a paired
cluster-bootstrap 95% CI, where the comparator is the deterministic-family
arm (`siem_severity`, `deterministic`, `deterministic_enriched`) with the
highest calibration-split WR at the same target. Choosing the comparator on
the calibration split avoids test-set selection.

## Arms

| arm | description |
| --- | --- |
| `escalate_all` | every alert is investigated |
| `siem_severity` | native SIEM severity threshold (missing severity escalates) |
| `deterministic` | rule-history suppression learned on the calibration split + severity tie-break + deduplication + deterministic prompt-injection guardrail |
| `deterministic_enriched` | `deterministic` + structured enrichment-fact rules (`eval/baselines/deterministic-fact-rules.yaml`) |
| `model` | decision model on the alert alone (no facts); errors fail open |
| `model_enriched` | decision model with enrichment facts in the state |
| `pipeline` | complete 1triage: enriched model score + guardrail + uncertainty escalation + fail-open + deduplication |
| `hybrid` | `pipeline` overrides + logistic stacking of model score, rule history and severity fitted on the calibration split |
| `pipeline_default_policy` | the shipped `packs/soc-triage/v1/policy.yaml` at its fixed thresholds (not swept) — actual policy outcome, distinct from model predictions |

Pre-registered model score:
`s = max(P(is_malicious), P(needs_human), 1 − P(verdict=benign_authorized) − P(verdict=false_positive))`.
Single-component scores are reported as secondary discrimination metrics only.

## Secondary outcomes

Missed review-required alerts (count and identities), escalation precision
and recall, AUROC / average precision, calibration (ECE, MCE, Brier,
reliability bins), abstention (`cannot_tell` use on uncertain vs clear
items, uncertainty-escalation volume and precision), escalation volume,
latency (p50/p95/p99), tokens and cost, per-category performance, provider
errors and unscored alerts, injection-induced decision flips.

## Splits, leakage and contamination controls

- Split unit is a **group**: upstream window / scenario / contrast pair, or
  the hash of model-visible content when no group exists, so exact
  duplicates can never straddle calibration and test.
- Benchmarks without trustworthy timestamps: group-stratified random split,
  50/50, seed `20261212`. Historical replay: temporal split (earlier half
  calibrates, later half tests).
- Everything learned from labels (thresholds, rule-history rates, stacking
  coefficients, comparator choice) uses the calibration split only.
- Converters strip label-proxy metadata from model-visible fields and run a
  verbatim-label leakage check; the analysis reports duplicate content,
  conflicting duplicate labels, and cross-split duplicates (must be zero).
- Enrichment in the project corpus is a frozen snapshot replayed as trusted
  typed facts; it is never taken from alert content.

## Statistics

95% percentile intervals from a cluster bootstrap over test groups
(2,000 resamples, SplitMix64 seeded); Wilson intervals for recall. Paired
deltas reuse identical resamples. Threshold-selection variance is not
captured by the test-set bootstrap; this is disclosed, and seeds are varied
as a robustness check where budget allows. Results with fewer than 30
review-required test alerts are flagged as low-confidence.

## Models and budget

Local: small open-weight instruction models served by llama.cpp on one
consumer GPU (RTX 3070, 8 GB), via the `logprob` adapter (uncalibrated by
construction). Hosted: OpenRouter Decisions API models when a working key
is available, under a hard total spend cap of US$3 enforced by the harness
(`--max-cost-usd`) and checked against provider-reported usage. Model ids,
reported versions, configurations and commands are recorded in each run's
`manifest.json`.

## Decision rules for conclusions

- H1 supported on a dataset only if the lower bound of the ΔWR CI at the
  primary target is > 0 **and** test recall of the pipeline is not lower than
  the comparator's by more than the CI overlap allows; otherwise "no
  demonstrated incremental value" on that dataset.
- Results on the synthetic corpus are capability probes (can the system use
  context?) and are never generalised to real-world prevalence.
- Mock-provider results are pipeline regression evidence only and are never
  reported as model quality.

## Amendments (before any comparative results)

1. 2026-12-12 — after the project corpus was expanded to 100 fixtures
   (24 context-contrast pairs), four suppress rules were added to
   `eval/baselines/deterministic-fact-rules.yaml` for structured fact keys
   introduced by the new pairs. This strengthens the deterministic baseline
   and was made before any model had been scored under this protocol.

## Deviations (after initial results; also recorded in the research report)

These were made **after** observing first local-model results on the
synthetic corpus and ORACLE and after an independent methodology review.
They are deviations, not pre-registered choices; affected analyses are
re-run for every model and both versions are reported where they differ.

2. Deduplicated cases escalate if **any** member escalates (previously the
   earliest member decided), the conservative and operationally correct
   semantics. `--dedupe off` disables case merging.
3. Row-sampled external benchmarks (ORACLE, mfaks, mfaks-injection,
   SecAlertBench) are analysed with deduplication off: their converters
   neutralise rule ids to prevent label leakage, so correlation keys merged
   unrelated log windows (250 of 272 ORACLE test windows into 22 cases) and
   deduplication alone produced most of the deterministic arm's reduction.
4. ORACLE uses the suite's own calibration + development windows for
   calibration and its test windows for test (`--split predefined`) instead
   of re-splitting the 439 test windows into ~19 coarse groups.
5. SecAlertBench `rule_id` is the upstream detection `rule_name` rather than
   the coarse `attack_type` category, so rule-history suppression uses rule
   identity as a SOC would (decided before any SecAlertBench result).
6. Added exploratory (not confirmatory) analyses: per-signal model scores,
   pipeline without uncertainty escalation, no-dedupe variants,
   Wilson-margin thresholds, and repeated random splits for threshold
   transfer (H3).
7. (2026-12-18) Added exploratory exact finite-sample recall certification
   arms (`*[clopper_pearson]`, one-sided 95% Clopper-Pearson lower bound on
   calibration recall) and calibration-vs-test distribution drift diagnostics
   (categorical TVD/JSD/unseen-rule fraction, prevalence z-score, score
   KS/PSI/Wasserstein-1, and four chronological test quartiles) to
   `crates/eval`. Added a deterministic 30-day historical replay benchmark
   (`eval/operational/historical-replay/`, evidence class `replay`) to
   isolate point-in-time (`as_of`) enrichment vs. retrospective leakage under
   temporal holdouts; mock-provider rows in that replay are regression
   evidence only and never reported as model quality.

8. (2026-12-22) Before any Scene1 SystemOne comparative result: SystemOne-native
   arms are evaluated through the same typed question pack, production alert
   state, enrichment/policy path, and eval-only benchmark splits as the
   generative chat-model arms. Unlike the first-token-logprob emulation used
   for llama.cpp chat models, a SystemOne sidecar may answer all questions in
   one endpoint call and may use a shared-state/prefix architecture or a
   pairwise cross-encoder; latency, memory, token use, and failure modes are
   therefore reported alongside quality rather than treating serving cost as
   identical. Post-hoc temperature or bias calibration is fitted only on the
   designated calibration/development split and is frozen before test scoring.
   Benchmark rows remain eval-only: they are excluded from training,
   temperature/bias fitting, checkpoint selection, and mixture ablation.
