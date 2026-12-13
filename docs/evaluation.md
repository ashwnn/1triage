# Evaluation, replay, and canary methodology

Status: target evaluation methodology for the implementation in `PLAN.md`. It defines how to measure models, packs, thresholds, enrichment value, and drift before relying on live policy. It does not claim that any external SIEM or hosted provider has already been tested.

## Objectives

Evaluation answers four separate questions:

1. **Decision quality:** how well does a `(provider, model, pack)` distinguish malicious/suspicious activity from benign activity on this organization's alerts?
2. **Policy safety/workload trade-off:** what happens when deterministic thresholds convert probabilities into `drop`, `annotate`, or `escalate`?
3. **Enrichment value:** which enrichment sources improve outcomes enough to justify latency, quota, privacy, and cost?
4. **Operational stability:** does performance remain stable after deployment and provider weight/version updates?

Never tune on production outcomes alone and never promote a policy out of shadow mode based only on aggregate vendor benchmarks.

## Labels and positive-class definitions

Labels come from:

- analyst dispositions in the SIEM;
- Grok/agent verdicts submitted through 1triage;
- controlled red-team or test data explicitly marked as such.

Map labels into these evaluation groups:

| Group | Labels included | Use |
|---|---|---|
| `harmful` | `malicious` | Strict attack-detection metrics |
| `attention` | `malicious`, `suspicious` | Escalation/workload metrics |
| `benign` | `benign_authorized`, `false_positive` | Drop/annotate safety metrics |
| `abstain` | `cannot_tell`, unlabeled, disputed | Excluded from binary quality metrics; reported separately |

Do not silently treat `suspicious` as malicious. A model can have good `harmful` detection but poor workload reduction because it overuses `suspicious`.

Every evaluation row should carry at least:

```json
{
  "alert_id": "source-specific id",
  "case_id": "optional grouped case id",
  "source": "sentinel-prod",
  "rule": "rule name/id",
  "event_time": "RFC3339 timestamp",
  "entities": [
    {"kind": "host", "value": "..."},
    {"kind": "user", "value": "..."},
    {"kind": "ip", "value": "..."}
  ],
  "label": "malicious | suspicious | benign_authorized | false_positive | cannot_tell",
  "label_source": "analyst | agent | test",
  "label_time": "RFC3339 timestamp",
  "fingerprint": "deterministic dedupe fingerprint"
}
```

## Experimental hygiene

### Use time-aware splits

Split by time, not randomly by row:

- **training/calibration window:** optional, for provider/pack exploration;
- **validation window:** fit policy thresholds and choose models;
- **test window:** score once after thresholds are frozen.

Alert bursts are correlated. When bootstrapping or splitting, cluster by case, day, and strong entity where practical. Otherwise one incident can appear many times and inflate precision/recall.

### Freeze artifacts

Record immutable hashes for:

- normalized alert rows;
- question pack YAML;
- policy file/version;
- provider/model/version;
- enrichment snapshot or retrieval time;
- redaction configuration;
- evaluation command/version.

Hosted models can change behind stable names. A result without model version/provider metadata is not reproducible.

### Avoid enrichment leakage

Historical replay ideally uses point-in-time enrichment. Modern reputation, WHOIS, vulnerability, identity, and asset facts may not represent what was knowable at alert time. When point-in-time reconstruction is impossible:

- record enrichment retrieval time;
- label the replay as retrospective enrichment;
- prefer shadow-mode prospective evaluation before high-risk policy promotion.

### Report abstention and missingness

Do not drop missing enrichment, provider errors, timeouts, or `cannot_tell` rows without reporting them. Missingness is operationally significant and can correlate with attack type or provider outage.

## Replay workflow

Export historical alerts and analyst dispositions from the SIEM first. Replay
reads those JSONL files, normalizes and scores them, and evaluates without
sending agent webhooks. This example uses the checked-in Wazuh lab export and
the built-in mock provider:

```bash
cargo run -p triage-cli --bin 1triage -- replay \
  --source wazuh \
  --input eval/operational/wazuh-lab/alerts.jsonl \
  --labels eval/operational/wazuh-lab/dispositions.jsonl \
  --compare-baselines --evidence-class integration --out target/benchmarks-replay
```

Evaluate the synthetic fixture corpus separately:

```bash
cargo run -p triage-cli --bin 1triage -- eval \
  --directory eval/alerts --out target/benchmarks-corpus
```

`--config` selects a configured provider; direct SIEM export (`--since` and
`--labels-from`) is not implemented. See [benchmarks](benchmarks.md) for
outputs, splits, resume, and quality gates.

## Live shadow workflow

After replay, run in `mode: shadow` prospectively:

1. Ingest real alerts.
2. Enrich and decide normally within budgets.
3. Evaluate candidate policies and record hypothetical actions.
4. Do not drop alerts, do not send Grok webhooks, and do not mutate SIEM state beyond explicitly approved annotations.
5. Compare hypothetical actions with analyst/agent outcomes after enough maturation time.

Shadow evaluation is stronger than retrospective replay because enrichment, redaction, grouping, provider latency, failure modes, and alert bursts are realistic.

## Promotion path

A conservative promotion path is:

1. **Offline replay:** select candidate models/packs and initial thresholds.
2. **Prospective shadow:** validate stability on live traffic.
3. **Escalate live, drop nothing:** deliver `escalate` cases to agents while merely recording `drop`/`annotate` candidates.
4. **Annotate live:** write low-risk annotations if precision is acceptable.
5. **Drop live:** enable only for narrow policy rules with measured unsafe-drop risk below an organization-approved budget.

Each step should have a rollback mechanism and a defined minimum sample size/duration. Do not auto-close SIEM incidents merely because 1triage chooses `drop` unless a separate organizational decision approves that behavior.

## Metric definitions

### Binary detection metrics

For a selected positive class (`harmful` or `attention`), define:

- `TP`: predicted positive and truly positive
- `FP`: predicted positive and truly benign
- `TN`: predicted benign and truly benign
- `FN`: predicted benign and truly positive

Then:

```text
precision = TP / (TP + FP)
recall    = TP / (TP + FN)
specificity = TN / (TN + FP)
F1        = 2 * precision * recall / (precision + recall)
```

Report both:

- `harmful_precision`, `harmful_recall` using `malicious` as positive;
- `attention_precision`, `attention_recall` using `malicious + suspicious` as positive.

Also report per-choice multiclass precision/recall for `malicious`, `suspicious`, `benign_authorized`, `false_positive`, and `cannot_tell` where sample sizes permit.

### Policy/action metrics

The most important metrics are over final policy actions, not raw model labels.

| Metric | Definition | Why it matters |
|---|---|---|
| `escalation_rate` | `escalated / total` | Direct agent workload/cost |
| `workload_reduction` | `1 - escalation_rate` | Triage value, but unsafe if bought by false drops |
| `escalation_precision` | truly `attention` among escalations / all escalations | Quality of agent queue |
| `escalation_recall` | truly `attention` escalated / all truly `attention` | Coverage of cases needing review |
| `drop_precision` | truly `benign` among drops / all drops | Safety of drop automation; also called negative predictive value in this use |
| `unsafe_drop_rate` | truly `attention` among dropped / all truly `attention` | Fraction of attention-worthy cases incorrectly dropped |
| `false_drop_rate` | truly `attention` among dropped / all dropped | Contamination of dropped set |
| `over_escalation_rate` | truly `benign` escalated / all truly `benign` | Wasted agent attention |
| `annotation_precision` | truly correct annotation class / all annotations | Usefulness of write-back annotations |
| `abstention_rate` | `cannot_tell` / total | Coverage and uncertainty behavior |
| `uncertain_escalation_rate` | low-confidence cases escalated / total | Cost of uncertainty-safe policy |

For safety, report confidence intervals, not just point estimates. In particular, an `unsafe_drop_rate` of zero on 20 samples is not evidence of safety.

### Calibration metrics

Calibration is measured per `(provider, model, model_version, pack)` and per question where applicable.

For probability bins \(b\):

```text
ECE = sum_b (count_b / N) * abs(observed_frequency_b - mean_predicted_probability_b)
MCE = max_b abs(observed_frequency_b - mean_predicted_probability_b)
```

Also report:

- reliability curve/bin table for `is_malicious` and `needs_human`;
- Brier score for binary questions;
- choice-confidence calibration for `verdict` and `attack_tactic`;
- score distribution for `severity`.

Thresholds must not be copied across models without recalibration. A `0.70` on one provider can represent a different empirical risk on another.

### Cost and latency metrics

Report means and percentiles (`p50`, `p95`, `p99` where sample sizes support it):

- end-to-end ingest-to-policy latency;
- enrichment latency by tier/provider;
- decision latency by provider/model;
- tokens in/out and estimated cost per alert and per 1,000 alerts;
- enrichment API calls, quota use, and monetary cost where metered;
- percentage of decisions served from cache;
- provider timeout/retry/failure rate;
- policy-action mix over time.

Cost should be reported alongside quality. A small recall gain at 10x cost may not be acceptable at SIEM scale.

### Enrichment lift and ablation

Automated enrichment-source leave-one-out and leave-one-in ablation are **not
implemented**. The following is a recommended methodology for separately
constructed runs, not a current CLI feature.

Measure each enrichment source by comparing otherwise identical runs:

- full enrichment baseline;
- source removed (`leave-one-out`);
- source added to tier 0 only (`leave-one-in` for high-cost sources).

Useful lift metrics:

```text
delta_attention_precision = precision_with_source - precision_without_source
delta_attention_recall    = recall_with_source - recall_without_source
delta_escalation_rate     = escalation_with_source - escalation_without_source
delta_unsafe_drop_rate    = unsafe_drop_with_source - unsafe_drop_without_source
delta_cost_per_1k         = cost_with_source - cost_without_source
```

A provider is justified only when its quality/safety improvement or workload reduction is worth its measured cost, latency, quota use, privacy exposure, and operational complexity.

### Agent-feedback metrics

After agent verdicts exist, report:

- `model_agent_agreement_rate`: model choice equals agent verdict / cases with both;
- `policy_agent_agreement_rate`: policy/action appropriateness as determined from final labels;
- `overturn_rate`: cases where agent/analyst overturns model choice;
- `time_to_verdict` percentiles from delivery receipt to accepted verdict;
- `callback_missing_rate`: escalations with no verdict before timeout;
- verdict distribution by source/rule/model;
- repeat-disagreement clusters by rule, entity pattern, or enrichment source.

Agreement is not ground truth by itself. Agents can be wrong, and targeted analyst review is still needed for disputed/high-impact slices.

## Confidence intervals and minimum samples

Use cluster bootstrap intervals, clustering at least by case/day and preferably by strong entity where appropriate. Report:

- metric point estimate;
- 95% confidence interval;
- number of total, positive, benign, dropped, escalated, and abstaining cases;
- time window and source slice.

Small slices should be marked low confidence. Do not promote a rule-specific drop policy until the slice has enough benign and harmful examples to bound unsafe-drop risk.

## Drift canary

A canary set is a fixed, versioned, representative bundle of alerts with stored labels and, where possible, stored point-in-time enrichment facts.

`eval --canary` and automatic drift comparison are **not implemented**. The
implemented `canary` command sends one synthetic payload to a running server;
it requires an ingest key and is not a labelled drift evaluation. For a
repeatable offline fixture check, use a fresh output directory:

```bash
cargo run -p triage-cli --bin 1triage -- eval \
  --directory eval/alerts --out target/benchmarks-corpus
```

For drift monitoring, run a fixed labelled corpus on a schedule and compare
stored results separately after provider, model, pack, redaction, or enrichment
changes; the harness does not automate that comparison.

### Canary metrics

Track against the approved baseline:

- decision flip rate per question;
- mean absolute probability delta for `is_malicious` and `needs_human`;
- `verdict` choice distribution shift;
- `severity` mean and distribution shift;
- calibration drift when labels are known;
- latency and token/cost drift;
- provider error/timeout rate.

Useful distribution-shift measures include Jensen–Shannon divergence for categorical choices and population stability index or Jensen–Shannon divergence for binned probabilities. Thresholds are deployment-specific; the important requirement is that alerts are explicit, trended, and tied to a rollback/review process.

### Drift response

When canary drift crosses the configured threshold:

1. annotate the affected `(provider, model, version, pack)`;
2. freeze threshold promotion or route to fallback/shadow depending on severity;
3. re-run validation on recent labelled data;
4. refit per-model thresholds only on validation data;
5. test once on the held-out window;
6. document the approval decision.

## Required evaluation report sections

Every eval report should include:

1. dataset window, source mix, label counts, and label provenance;
2. artifact hashes and exact model/pack/policy versions;
3. action-level safety/workload metrics with confidence intervals;
4. calibration tables/curves;
5. cost and latency;
6. missing enrichment/provider errors and excluded rows;
7. slice analysis by source, rule, severity, entity type, and time;
8. enrichment ablation if applicable;
9. recommendation: reject, continue shadow, escalate-only, annotate, or limited drop;
10. rollback conditions and canary baseline.

## Anti-patterns

- Tuning thresholds on the test set.
- Copying thresholds between providers or packs.
- Counting a grouped incident once in a confusion matrix but many times in workload reduction without disclosing the difference.
- Treating `suspicious` as benign in order to improve recall or drop safety.
- Dropping `cannot_tell` rows silently.
- Measuring only model accuracy while ignoring action consequences.
- Using current enrichment facts as if they were available months earlier without disclosure.
- Enabling drop because precision is high on all alerts while recall on rare critical rules is unmeasured.
- Treating a webhook delivery receipt as a completed agent investigation.
