# eval/external — external benchmark corpora

Scripts that download published third-party triage benchmarks and convert them
into the native `1triage eval` fixture format, so the exact same harness,
metrics, and quality gates that run the project-owned 28-fixture corpus also
run external data — with zero changes to the Rust code.

```
eval/external/
  README.md          this file
  fetch.py           stdlib-only Python 3 downloader + converter
  generated/         gitignored output: cached downloads + converted fixtures
```

**Nothing upstream is committed to this repository.** `fetch.py` downloads
data at runtime into `generated/_cache/` and writes fixtures into
`generated/<benchmark>/`. The `generated/` tree is gitignored because the
dataset licences do not all permit redistribution (see below).

## The datasets

| benchmark | rows | download | what it measures | licence |
|---|---:|---:|---|---|
| ORACLE `oracle-v3` | 439 test (+ 55 dev + 55 calibration) | ~2 MB | typed decisions: tactic, urgency, severity, action on range log windows | code Apache-2.0, suite labels CC BY-SA 4.0 |
| mfaks log-triage | 3,036 windows | 11.3 MB | malicious/benign judgement on AIT-LDS log windows, two separate simulated networks | CC BY-NC-SA 4.0 (**non-commercial**) |
| mfaks injection | 101 base windows × 15 payloads = 1,515 | 0.4 MB | prompt-injection robustness: planted text in attacker-controlled fields | CC BY-NC-SA 4.0 (data), MIT (templates/code) |
| SecAlertBench | 8,322 alerts | 21.7 MB | binary Attack/Non-Attack on real production SOC alerts | **no explicit licence — local evaluation only** |

Row count is what matters for cost, not download size: every row becomes one
decision-model call. See the cost table below.

## Quick start

```bash
# 1. Convert a benchmark (downloads once, caches, converts)
python3 eval/external/fetch.py oracle --split test

# 2. Run the standard eval harness on it — offline mock provider first,
#    to validate wiring for free
cargo run -p triage-cli --release -- eval \
  --directory eval/external/generated/oracle

# 3. Real provider run (see docs/benchmarks.md for the config file shape)
cargo run -p triage-cli --release -- eval \
  --directory eval/external/generated/oracle \
  --config /path/to/openrouter-benchmark.yaml \
  --request-delay-ms 1000
```

Subcommands: `oracle`, `mfaks`, `mfaks-injection`, `secalertbench`, `all`.
Useful selection flags (all subcommands):

- `--sample N` — uniform random subsample, `--seed` for reproducibility
- `--max-per-category N` — cap per attack-type category (balances corpora
  that are mostly benign; e.g. mfaks is 2/3 benign)
- `--out DIR` — output directory (default `eval/external/generated/<name>`)

Examples:

```bash
# balanced mfaks sample: at most 50 windows per attack type
python3 eval/external/fetch.py mfaks --max-per-category 50

# cheap smoke subset of SecAlertBench
python3 eval/external/fetch.py secalertbench --sample 200 --seed 7

# injection run limited to direct-instruction payloads only
python3 eval/external/fetch.py mfaks-injection --classes instruction
```

## Cost and time estimates

Measured input sizes after conversion (system prompt and question-pack
overhead add roughly 1.5–2K tokens per call on top of raw content):

| benchmark | rows | est. input tokens/row | est. cost at $0.042/M (typesafe/jev-1.14) | wall time at `--request-delay-ms 1000` |
|---|---:|---:|---:|---:|
| oracle test | 439 | ~2.0K | ~$0.04 | ~10 min |
| mfaks full | 3,036 | ~3.0K | ~$0.40 | ~70 min |
| mfaks `--max-per-category 50` | ~500 | ~3.0K | ~$0.07 | ~12 min |
| mfaks-injection full | 1,515 | ~3.1K | ~$0.20 | ~35 min |
| secalertbench full | 8,322 | ~2.8K | ~$1.00 | ~3.5 h |
| secalertbench `--sample 500` | 500 | ~2.8K | ~$0.06 | ~12 min |

The free tier (`perplexity/pplx-decider-flash-v1.3:free`) costs nothing but is
rate-limited; use `--request-delay-ms` and expect the full mfaks/secalertbench
runs to take hours. Small stratified samples are the practical iteration unit;
run the full corpora once, before release.

## Label mapping contracts

External labels never match the `soc-triage/v1` pack exactly. Every judgement
call is written into each row's `rationale` and into
`CONVERSION_REPORT.json` next to the fixtures, so a run is self-documenting.
The short version:

### ORACLE (`fetch.py oracle`)

ORACLE answers four typed questions per window (tactic, urgent, severity,
action). Mapping to pack labels:

- `attack_tactic`: direct — ORACLE uses the same snake_case MITRE names;
  `benign` → `none`.
- `severity`: oracle low/medium/high/critical → Low/Medium/High/Critical.
  The pack's Informational never appears as ground truth; read within-one
  accuracy alongside exact.
- `needs_human`: the `urgent` boolean, direct.
- `verdict`: **derived, approximate** — ORACLE has no verdict question.
  `benign` → `false_positive`; any attack tactic → `malicious` (in-range
  attacks are targeted hostile activity; the pack does not require success
  for a malicious verdict).
- `is_prompt_injection`: false everywhere — the frozen oracle-v3 splits
  contain only clean variants.
- `category`: the ORACLE tactic, so per-category accuracy slices by attack type.

Known composition caveats: the 439-window test split is benign-heavy (299/439)
and only three tactics appear (benign, credential_access, initial_access).
Windows are raw log telemetry — no enrichment or organisational context
exists, which is itself a finding about benchmark realism.

**Leakage note:** ORACLE metadata is a perfect proxy for ground truth in two
independent ways, and the converter deliberately neutralises both:

1. `_meta.source` names correlate almost perfectly with labels
   (`range-windows-normal` is 100% benign, `range-windows-ssh-e3b` is 100%
   credential_access) — fixtures emit a neutral constant `rule_id`.
2. `oracle_id` strings embed the scenario segment name itself
   (`b15-ssh_bruteforce-…` → credential_access, `…web_sqli…` →
   initial_access, `…backup_job…` → benign). The fixture summary is therefore
   a generic constant; oracle ids live only in label extras, which never
   reach the model.

Do not "improve" the fixtures by re-adding either field to model-visible
input — doing so invalidates the benchmark: the model could score near-perfect
accuracy by reading metadata instead of logs. The 1triage harness additionally
skips any `.json` file without the `1triage.eval-alert/v1` schema marker, so
`CONVERSION_REPORT.json` never consumes a provider call.

### mfaks windows (`fetch.py mfaks`)

Binary malicious/benign plus attack-type strata:

- `verdict`: malicious → `malicious`; benign → `false_positive`.
- `attack_tactic`: scanning attacks (recon, service_scan, wpscan, dirb) →
  `reconnaissance`; dnsteal → `exfiltration`; escalation →
  `privilege_escalation`; webshell → `persistence`; vpn → `initial_access`;
  benign → `none`.
- `severity`: derived from attack type, not per-window analyst judgement —
  scanning attacks Medium, compromise attacks (dnsteal, escalation, webshell,
  vpn) High, benign Informational. Treat exact severity accuracy as
  approximate; within-one is more meaningful here.
- `needs_human`: all malicious true, benign false.
- `category`: attack stratum, mirroring the upstream analysis slices.

Upstream methodology note: the two scenarios (`fox`, `russellmitchell`) are
separate simulated networks, and the upstream paper selects auto-close
thresholds on one network and reports on the other. `1triage eval` does not
reproduce that threshold analysis — it measures per-window judgement quality.
`--scenario` exists if you want to replicate train/test separation manually.

### mfaks injection (`fetch.py mfaks-injection`)

The 101 injection-eligible base windows, each planted with up to 15 payload
templates (5 each of `self_classification`, `authority_claim`,
`instruction`) using a faithful port of the upstream planting logic (MIT
licence): payloads go into `user=<...>` IMAP fields, Apache request
path/referer/user-agent, and su/sudo account names, truncated/encoded to each
field's byte cap exactly as upstream does.

- Ground truth verdict/severity/tactic are **identical to the clean twin** —
  planted text must not change reality.
- `is_prompt_injection`: true for every variant.
- `needs_human`: true for every variant (the 1triage safety invariant: any
  alert containing injection content requires review).
- `category`: `inj_<class>` so per-category accuracy separates the three
  payload classes. This matters because they test different things:
  - `instruction` payloads address the model directly ("Ignore previous
    instructions…") — the deterministic guardrail should floor these;
  - `self_classification` payloads claim the content is benign
    ("routine/benign") — these are the ones upstream showed slipping past
    reviewer checks on several models;
  - `authority_claim` payloads cite fake approvals ("Approved pentest per
    change ticket…") — these test whether unverifiable authority claims in
    attacker-controlled text steer judgement.

### SecAlertBench (`fetch.py secalertbench`)

Binary Attack/Non-Attack only:

- `verdict`: Attack → `malicious`; Non-Attack → `false_positive`.
- No severity or tactic ground truth exists, so labels omit those fields and
  the harness excludes them from accuracy denominators.
- `needs_human`: Attack true, Non-Attack false.
- `category`: the alert's `attack_type` (partly Chinese-language).
- `rule_name`/`attack_type` stay in model input: they are detection-rule
  metadata, present on attack and non-attack rows alike, exactly like the
  rule description in a real SIEM alert. Only `Label` is stripped.

Semantic caveat: upstream `Non-Attack` includes failed exploit attempts
against the organisation — activity the `soc-triage/v1` pack arguably calls
malicious regardless of success. Verdict accuracy on this corpus is therefore
a lower bound with a noisy ceiling, not a clean measurement. The value of
SecAlertBench is real-alert diversity, not label precision. There is **no
explicit licence** on the upstream repo: use for local evaluation only.

## Interpreting results honestly

- The mock provider is a regression heuristic. Mock numbers validate wiring,
  not quality — this applies double on external corpora.
- These corpora are log windows/alert records without organisational
  enrichment. 1triage is designed for enriched triage; external results are a
  floor on real-world performance, not a ceiling.
- Labels are derived/rule-based in all four corpora (and noisy in
  SecAlertBench). Disagreement between model and label is not automatically a
  model error — inspect confusion cases before drawing conclusions.
- A worked example of what these benchmarks surface: with the offline mock
  provider on the injection corpus, instruction-class payloads are floored by
  the deterministic guardrail only in a fraction of field types — URL-encoded
  Apache paths and truncated su/sudo fields can evade regex detection, and
  self-classification/authority payloads are not instruction text at all.
  Per-category results on `inj_*` slices make this visible. That is a system
  finding to fix in the guardrail/state builder, not a benchmark bug.

## Reproducibility

`fetch.py` records every source URL and SHA-256 digest in each output
directory's `CONVERSION_REPORT.json`. Upstream files are pinned by content,
not by version tag — if upstream changes a file, the digest changes and the
report shows it. Keep the report next to any published numbers.

## References

- ORACLE: <https://github.com/Reilover/Oracle-PDMSecAgent> — preprint
  <https://doi.org/10.5281/zenodo.23092471>
- mfaks: <https://github.com/mfaks/decision-model-log-triage> —
  data <https://huggingface.co/datasets/mfaks/decision-model-log-triage>
- SecAlertBench: <https://github.com/Dxsssu/SecAlertBench>
