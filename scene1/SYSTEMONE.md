# Scene1 SystemOne data provenance and licences

This document is the provenance notice for portable SystemOne JSONL rows built
by `scene1/systemone_data.py`. It contains source terms and attribution only;
upstream row-level data must remain in the gitignored `target/` tree.

## Microsoft GUIDE (`microsoft-guide`)

Source: [Microsoft Security Incident Prediction](https://www.kaggle.com/datasets/Microsoft/microsoft-security-incident-prediction)
(GUIDE), Microsoft Security AI Research. The dataset is released under the
[Community Data License Agreement — Permissive — Version 2.0](https://cdla.dev/permissive-2-0/)
(CDLA-Permissive-2.0). That licence permits use, modification, and sharing of
Data when the licence text is made available with shared Data, and explicitly
places no restriction on Results such as machine-learning models or model
insights. Converted rows retain machine-readable licence, citation, upstream
URL, retrieval date, and zip digest in `provenance`.

Requested citation:

> Scott Freitas, Jovan Kalajdjieski, Amir Gharib, and Robert McCann.
> “AI-Driven Guided Response for Security Operation Centers with Microsoft
> Copilot for Security.” *Companion Proceedings of the ACM on Web Conference
> 2025*, pp. 191–200 (2025). https://doi.org/10.1145/3701716.3715209

The converter uses only upstream `GUIDE_Train.csv` for training rows. GUIDE's
own train/test split is not a cross-tenant generalization split: incidents are
disjoint, but most organizations occur on both sides and 257,060 anonymized
`AlertId` values occur in both upstream files. Consequently, upstream test is
not consumed by the training converter, and converted validation rows are
deterministically grouped by organization. In upstream train, every distinct
`AlertId` belongs to only one organization (although 295,643 alerts appear in
up to 23 incidents), so organization grouping also prevents train/validation
AlertId straddling in the converted corpus. `(OrgId, IncidentId)` remains the
incident key because `IncidentId` is only organizationally unique.

Organization grouping is necessary but not sufficient for exact-input
independence. Conservative ID stripping and incident-local re-keying can make
sparse, genuinely distinct incidents indistinguishable after normalization.
The default deterministic `--collision-policy train` therefore treats every
normalized state hash produced by more than one distinct incident as
train-only: frequency duplicates remain in training, where they approximate
the conditional label mixture, and any validation row in such a collision
group is moved to train rather than silently deduplicated or label-averaged.
Rows moved this way carry `collision_forced_to_train` and collision-group
provenance; `--collision-policy allow` is an explicit ablation lane. Validation
reports exact-state cross-split counts, and the optional collision report
compares validation target distributions including versus excluding those
collision-affected rows.

This policy is an explicit trade-off: moving a validation-organization incident
into train means that organization can appear on both sides of the final row
split. Validation therefore reports both the raw mixed-organization count and
the count excluding rows marked `collision_forced_to_train`; only unexplained
organization straddling is a strict error. Consumers that require strict
organization-disjoint validation at the expense of frequency supervision can
filter `collision_forced_to_train` rows out of training as a stricter ablation.

GUIDE evidence rows are aggregated into bounded incident summaries
(`guide-incident-summary/v2`). Inputs include detector/title identifiers,
categories, MITRE mappings, evidence roles, entity-type structure, relative
time offsets/spans, and incident-locally re-keyed opaque entity identifiers.
Inputs exclude organization, incident, alert, and row identifiers; customer
outcome grades; remediation actions; queue labels; upstream split labels; and
absolute timestamps. Dominant anonymized sentinel placeholders such as FileName
`289573`, FolderPath `117668`, URL `160396`, IpAddress `360606`, AccountName
`453297`, DeviceName `153085`, and related constants are treated as missing,
never as literal filenames, paths, URLs, addresses, users, or hosts. Entity IDs
are re-keyed per incident so equality structure is preserved without
encouraging cross-incident memorization of random upstream identifiers. Rare
redacted categorical placeholders of the form `DomainPII_<hash>` are collapsed
to `redacted-domain-pii` rather than exposed as unique pseudo-identifiers.
Because upstream timestamps are privacy-noised and exact times can act as
incident fingerprints, absolute timestamps are replaced by a fixed anchor; only
relative ordering, offsets, and spans are retained. Calendar-derived hour/date
features are also omitted because upstream timestamp noise makes their absolute
meaning unreliable. Detail is reduced by a deterministic representation ladder
so the derived payload normally remains inside the production state/token
budget rather than being wholesale omitted by the renderer.

The label mapping is intentionally narrow:

- `TruePositive` → malicious-leaning soft verdict and high maliciousness;
- `BenignPositive` → non-malicious benign/false-positive soft verdict and low
  maliciousness, never malicious merely because analysts acted on it;
- `FalsePositive` → false-positive-leaning soft verdict and very low
  maliciousness.

The distributions are heuristic ontology-bridging weak supervision, not
measured customer confidence or calibrated probabilities. They are appropriate
for a prototype because GUIDE's three customer grades do not align exactly with
the five-option 1triage verdict ontology. This matters most for BP: the GUIDE
paper describes BP as informational and notes that it lacks a standardized
definition across and within SOCs. The residual false-positive mass reflects
that mismatch; it is not a measured fraction of authorized versus noisy BP
incidents. Hard-label and confidence ablations should be compared before
treating the exact masses as final.

GUIDE does not independently support severity, human-review need,
prompt-injection, additional-context, or MITRE-tactic targets in this
conversion, so those questions are left unsupervised for GUIDE rows. QueueRank
is relative priority rather than triage outcome, and customer remediation
actions are observed behavior rather than best-practice labels.

`SuspicionLevel` and evidence-level `LastVerdict` are included only as clearly
named automated analysis metadata. Their precise point-in-time semantics are
not fully specified upstream (`LastVerdict` is described as the final verdict
of threat analysis), so `--exclude-analysis-verdicts` provides a stricter
ablation lane. They are never confused with the customer `IncidentGrade`, which
is always excluded from inputs.

A second causal limitation is intrinsic to incident-level supervision: GUIDE
does not provide the moment at which an analyst triaged the incident. The
converter represents the correlated incident as upstream defines it, so some
alerts in long incidents may have arrived after the first triage decision. This
is not outcome-field leakage, but it is a point-in-time approximation. An
early-window/first-alert conversion should be evaluated before relying on the
representation as a causally exact training corpus.

GUIDE contains little raw log text: most entities are anonymized numeric IDs
and timestamps are privacy-noised. It teaches incident/evidence correlation
and operational triage priors, not textual log semantics. Pair it with raw or
synthetic telemetry corpora before expecting evidence-reading improvements.

## Publishable-lane policy

`microsoft-guide` is allowed in the publishable-permissive lane because
CDLA-Permissive-2.0 is permissive and Results are not encumbered. Any shared
converted Data must include the licence text; this repository also retains the
upstream attribution and requested citation in generated provenance. This repository
still does not commit upstream CSVs, row-level extracts, secrets, model
weights, or generated GUIDE JSONL; generated files belong under `target/`.

Benchmark and restricted sources remain excluded as implemented in
`scene1/systemone_data.py`; adding GUIDE does not relax those exclusions.
