# 30-day shadow evaluation methodology

This is the practical procedure for deciding, on your own alerts, whether
1triage is worth enabling. It assumes the reference Wazuh integration
([docs/wazuh.md](wazuh.md)) but applies to any supported SIEM. Nothing in
this procedure drops an alert or sends an escalation to an agent: 1triage
runs in `mode: shadow` throughout. Annotations reach the SIEM only if you
configure a `siem_writeback` sink; leave it unconfigured for a strictly
read-only evaluation.

The question you are answering is the project's research question applied
to your environment: **at the recall you require, how many investigations
would 1triage remove compared with the deterministic filtering you could
already do, and what does it miss?**

## Evidence classes — do not mix them up

| class | what it is | what it can show |
| --- | --- | --- |
| synthetic | `eval/alerts` corpus | the pipeline can use context; regression safety |
| integration test | Wazuh lab, scripted events through a real manager | ingestion/normalization/policy/reporting work end to end |
| retrospective replay | your historical alerts + past dispositions, scored offline | first estimate of workload reduction on your data (enrichment is retrospective) |
| prospective shadow | live alerts scored in real time, dispositions collected afterwards | the operational evidence this document produces |

Only the last two are evidence about *your* SOC, and only prospective shadow
captures real enrichment timing, provider latency/outages and alert bursts.

## Before day 1 (week 0): retrospective replay

1. Export 30–90 days of alerts (Wazuh: `alerts.json` archives or an indexer
   query; one alert JSON per line) and the matching analyst dispositions as
   `1triage.disposition/v1` JSONL:
   `{"alert_id": "<SIEM alert id>", "disposition": "true_positive|false_positive|benign_positive|...", "review_required": true|false, "closed_at": "RFC3339"}`.
   Wazuh has no native case disposition; take dispositions from your
   ticketing/case system (or from 1triage verdict callbacks). Rows whose
   disposition cannot be mapped are rejected and reported, never guessed.
2. Run the replay with your provider configuration and an explicit budget:

   ```bash
   1triage replay --source wazuh \
     --input alerts.jsonl --labels dispositions.jsonl \
     --config config.yaml --compare-baselines \
     --out replay-week0 --report replay-week0/report.html \
     --max-cost-usd 5
   ```

3. Read the report's comparator line first: workload reduction of
   `pipeline` versus the best deterministic arm at 0.99 recall, with its
   confidence interval, and the missed-case table. If the CI for the
   difference includes zero, 1triage has not yet demonstrated value over
   rule tuning on your data — that is a legitimate stop point.
4. Freeze the configuration for the shadow period: provider/model id,
   pack, policy file, fact rules, and the calibration-selected threshold.
   Record the hashes from `manifest.json`.

## Days 1–30: prospective shadow

- Run `1triage serve` in `mode: shadow` with the frozen configuration. Every
  decision (raw answers, effective answers, requested action, model id and
  version) is stored; nothing is dropped and no escalation is delivered
  (shadowed escalations are recorded as annotations, which go only to a
  configured `siem_writeback` sink).
- Check for model drift weekly and after any provider/model/pack change by
  re-running the frozen configuration on the fixed project corpus
  (`1triage eval --directory eval/alerts --config config.yaml --out drift-<date>`)
  and comparing `analysis.json` with the week-0 run (scored records carry the
  backend-reported model identity). A dedicated `--canary` mode is not
  implemented. A provider-side model update during the window splits the
  evaluation into before/after segments.
- Export dispositions weekly. Allow a **maturation lag** (we suggest 7 days)
  before treating a disposition as final: the tool does not enforce it, so
  leave alerts younger than the lag, or still open, out of the dispositions
  file. Unlabelled alerts are reported as unlabelled, never as negatives.
- **Label audit.** Every week, send a random sample of 25 alerts that the
  candidate policy would *not* have escalated for an independent second
  review. Disagreements size label noise and are the only way to discover
  misses that analysts also missed.
- Do not change thresholds mid-window. If you must, restart the window.

## Day 30+: analysis

Export the decisions 1triage recorded during the window and analyse them
against the matured dispositions:

```bash
1triage export --database /var/lib/1triage/1triage.db --out shadow/scored.jsonl
1triage analyze --scored shadow/scored.jsonl --labels dispositions.jsonl   --split temporal --calibration-fraction 0.5   --evidence-class operational --out shadow --report shadow/report.html
```

The temporal split orders alerts by alert time and puts the earlier half
(by alert count, not by calendar day) in calibration and the later half in
test. Report the test half only. The deterministic baselines are computed on
exactly the same alerts. Exported shadow decisions contain the enriched
pipeline arm only; to compare against the model without enrichment, replay
the same exported alerts with `1triage replay --arms unenriched,enriched`.

### How many review-required alerts do you need?

If the test half contains `n` review-required alerts and the policy misses
none, the 95% upper bound on the true miss rate is about `3/n` (rule of
three). Missing even one widens it.

| review-required alerts in test half | 95% upper bound on miss rate with 0 misses |
| ---: | ---: |
| 30 | 10% |
| 100 | 3% |
| 300 | 1% |
| 1,000 | 0.3% |

A small SOC may not see 300 review-required alerts in 15 days. In that case
either extend the window or accept a looser bound explicitly; never report
"zero misses" without the denominator.

### Promotion criteria (decide these before day 1)

Write the numbers down in advance. A reasonable default:

1. Test-half recall of review-required alerts ≥ 0.99 with the miss rate
   upper bound within your risk appetite, and every missed alert reviewed.
2. Lower bound of the workload-reduction CI versus the best deterministic
   arm > 0 (otherwise invest in rule tuning instead).
3. No prompt-injection alert was de-escalated; provider error rate and
   p95 latency within your operating limits.
4. Canary stable; no unexplained model version change.

Promotion order is conservative: keep shadow → deliver escalations only
(nothing dropped) → write annotations → narrow, rule-scoped drops. Each step
gets its own window and rollback condition.

## What this cannot tell you

- Value for alert types that did not occur in the window.
- Performance after a hosted model update (re-run the canary and re-validate).
- Whether analysts' historical dispositions were right; the label audit only
  bounds that.
