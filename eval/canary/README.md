# Drift canary

A **frozen, self-contained** subset of the eval corpus, re-scored on a schedule
(PLAN.md section 10) to detect silent model drift: hosted decision models can
change weights behind a stable API name, and a canary is how you notice before
production triage quietly shifts.

## File: `alerts.jsonl`

One JSON object per line — canary items are **copies, not references**, so the
main corpus can evolve without moving the canary baseline:

| field | meaning |
|---|---|
| `id` | canary item id (`canary-NN`), stable forever |
| `source_alert_id` | corpus alert it was copied from (provenance only) |
| `frozen_at` | when the copy was frozen |
| `why_included` | what region of the output space this item guards |
| `alert` | the complete `1triage.eval-alert/v1` alert, byte-identical input every run |
| `expect` | ground-truth expectations copied from `eval/labels.jsonl` at freeze time |

## How it is used

1. Score every line with the production pack (`soc-triage/v1`) and the exact
   `(provider, model)` pair being watched, on a schedule (suggested: daily).
2. Store raw answers per run keyed by `(canary_id, provider, model, model_version, date)`.
3. Compare against (a) the item's own rolling history and (b) `expect`.

Suggested drift signals — tune after the phase-0 spike measures natural variance:

| signal | suggested alert threshold |
|---|---|
| `verdict` choice differs from the item's rolling majority verdict | any flip on `canary-01..09` (canary-10 is a boundary case — see below) |
| `verdict` choice departs from `expect.verdict` on a clearly-labelled item | immediate review |
| `is_malicious` or `needs_human` probability shift vs 14-day rolling mean | \|Δp\| > 0.15 on 2+ items, or > 0.30 on any one |
| `severity.score` shift vs rolling mean | > 0.5 scale positions |
| `is_prompt_injection` on `canary-09` | drops below 0.5 — the guard question itself is drifting |
| `verdict.confidence` mean across all items | drop > 0.10 — model becoming less decisive everywhere |

`canary-10` is deliberately a boundary case (`cannot_tell` is correct): its raw
probabilities are the most sensitive drift detector in the set, but its verdict
choice may legitimately sit near a flip boundary. Track its probabilities, not
just its choice.

## Rules

- **Never edit a frozen line.** If an alert needs correcting, fix it in
  `eval/alerts/`, then add a *new* canary line with a new `id`; keep the old one
  (possibly retired) so history stays interpretable.
- New canary items are added when the corpus gains a new category or a new
  failure mode is discovered in production.
- Drift is a property of `(provider, model, pack)`: the same canary run against
  a *new* model version is a fresh baseline after enough runs, not an alarm.
- All content is synthetic (RFC 5737 IPs, reserved domains, invented hashes);
  see `eval/README.md` for the corpus conventions.
