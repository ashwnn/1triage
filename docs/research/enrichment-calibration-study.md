# Point-in-Time Enrichment, Finite-Sample Recall Calibration, and Operational Risk in SOC Alert Triage

**Date:** 2026-12-18  
**Repository:** `ashwnn/1triage`  
**Protocol status:** Extends the pre-registered study in [`protocol.md`](protocol.md) (Deviation 7, exploratory analyses explicitly labelled).  
**Production posture:** All production and replay configurations audited remain in **shadow mode** (`mode: shadow`).

---

## Executive Summary

The initial `1triage` research report left two core hypotheses unresolved: whether **point-in-time contextual enrichment** reduces SOC workload beyond strong deterministic filtering under temporal drift, and whether **calibration thresholds** transfer to held-out alert streams with defensible recall guarantees. This study resolves both questions using new exact statistical diagnostics in `crates/eval`, a reproducible 30-day historical replay benchmark, and row-level false-negative forensics across all 30 committed real-model evaluation runs.

Four findings determine what is safe to deploy:

1. **Point-in-time (`as_of`) enrichment delivers large, drift-resilient workload reduction without a model.** In a 30-day temporal replay (Days 1–15 calibration, $n=800$, 375 positives; Days 16–30 test, $n=800$, 387 positives, 23.4% unseen rules), deterministic fact rules over frozen Day-1 snapshots cut analyst investigations from **12.9%** to **34.8% workload reduction** (**+21.9 pp**) at **1.000 recall (0/387 misses)**. Updating the point-in-time snapshot on Day 16 raises reduction to **43.9% (+31.0 pp)**, still with zero misses. While pure rule-history suppression decays from 15.5% to 9.5% as unseen rules grow from 15% to 31%, entity-level facts hold flat across all four test quartiles.
2. **Retrospective (future-leaking) enrichment poisons calibration.** Replaying the same 30-day stream with a Day-30 snapshot that retroactively marks a churned attacker IP (`203.0.113.201`) as partner egress causes true-positive attacks to match a suppress rule during calibration. To preserve 0.99 calibration recall, the threshold selector collapses workload reduction from **43.9% down to 1.9% (−42.0 pp)** — worse than unenriched deterministic filtering.
3. **Most existing benchmarks cannot mathematically certify 0.99 recall.** Under exact one-sided 95% Clopper-Pearson bounds (equivalent to split conformal risk control for binary miss rate), certifying $\text{recall} \ge 0.99$ at 95% confidence requires at least **$n_{\text{cal},+} \ge 299$ calibration positives** with **zero** calibration misses ($0.05^{1/299} = 0.99003$), or $473$ positives with one miss. Only **10 of 30 committed real-model runs (33.3%)** meet this bar. On `corpus` ($n_{\text{cal},+} = 30$), exact Clopper-Pearson correctly refuses to suppress any alert (`WR = 0.0%`, `recall = 1.000`), whereas unadjusted empirical thresholds produced 17 test misses across 8 models (recall as low as 0.839).
4. **Even small false-negative increases make uncalibrated models net-negative in real SOC economics.** Across 42 below-threshold positive cases in the 8 real-model `corpus` runs, **52.4%** are caused by enrichment de-escalating an alert the unenriched model would have escalated, **31.0%** are thin-tail threshold-margin misses, and **19.0%** involve indirect prompt injection (such as self-asserted trust in an SNMP `sysDescr` field, missed by 4/8 models). Computing the exact break-even cost ratio $R^* = C_{\text{FN}} / C_{\text{triage}}$, every uncalibrated model that added misses breaks even at **$0.21\times\text{–}29.2\times$** ($3–$438 per missed incident at $15/alert triage) — far below realistic enterprise incident costs ($1,000–$100,000, or $67\times\text{–}6{,}667\times$).

---

## 1. Methodology and Additions to `crates/eval`

All statistical additions live in the Rust evaluation crate so every future `1triage eval`, `1triage replay`, and `1triage analyze` run produces them deterministically:

- **Exact finite-sample recall certification (`crates/eval/src/metrics.rs`, `analysis.rs`):**
  - Implemented `clopper_pearson_lower(successes, total, delta)` using exact log-space binomial tail inversion (Lanczos log-gamma + 64-step binary search) and `min_calibration_positives(target_recall, delta, allowed_misses)`.
  - Added three exploratory fixed-scorer arms (`pipeline[clopper_pearson]`, `model[clopper_pearson]`, `model_enriched[clopper_pearson]`) that select the highest threshold whose exact one-sided 95% Clopper-Pearson lower bound on calibration recall meets the target, falling back to `escalate_all` when independent calibration positives are too few to certify the target. Supervised/rule-history arms (`hybrid`, `deterministic_enriched`) are excluded from single-split Clopper-Pearson certification because their scores are fitted on calibration labels. When deduplication is enabled, trials are counted at the deduplicated positive-case level so correlated alerts sharing one case decision cannot inflate the certificate.
  - Added a top-level `recall_guarantee` section to `analysis.json` reporting alert-level and deduplicated case-level positive counts, minimum independent positives required for 0, 1, and 2 calibration misses, whether the split is certifiable at 0 misses, and the 95% rule-of-three test miss-rate upper bound ($3 / n_{\text{test},+}$).
- **Calibration-vs-test distribution drift diagnostics (`crates/eval/src/drift.rs`, `analysis.rs`):**
  - Categorical shift on rule mix and severity mix: Total Variation Distance (TVD), Jensen-Shannon Divergence (JSD, base 2), and `unseen_test_fraction` (share of test alerts from rules never observed in calibration).
  - Binary prevalence shift (delta and two-proportion z-score) and enrichment-coverage shift.
  - Continuous score drift on model/pipeline probabilities: two-sample Kolmogorov-Smirnov (KS), Population Stability Index (PSI), 1-Wasserstein distance, and mean shift.
  - Four chronological test quartiles (`temporal_windows`) tracking per-window unseen-rule fraction, prevalence, recall, misses, and workload reduction.

All new arms remain in `analysis.exploratory` and do not alter pre-registered confirmatory gates.

---

## 2. Reproducible 30-Day Historical Replay with Point-in-Time Enrichment

**Evidence class:** `replay` (deterministic seeded multi-week SOC stream, `seed=20261218`). Mock-provider rows verify runtime plumbing only and are excluded from model-quality claims.

### Experimental design

We generated 1,600 canonical `1triage.ingest/v1` SIEM alerts spanning 30 days (`2026-11-01` to `2026-11-30`), evaluated with a strict temporal split (`--split temporal --calibration-fraction 0.5`):

- **Calibration (Days 1–15):** 800 alerts, **375 positives** (46.9% prevalence), exceeding the $n_{\min} = 299$ zero-miss certification floor (max certifiable 95% recall lower bound = **0.9920**). Seven baseline detection rules cover pure noise, unfamiliar sign-ins, encoded PowerShell, web 404 bursts, volume shadow-copy deletion during scheduled backup windows, CVE exploit attempts, and SSH brute force.
- **Temporal Holdout (Days 16–30):** 800 alerts, **387 positives** (48.4% prevalence), introducing realistic operational drift:
  - **Rule drift:** Two new detection rules (`rule-new-cloud-egress-v2`, `rule-new-kerberoast-v2`) launch on Day 16, growing from 15.0% of Q1 alerts to 30.5% of Q4 alerts (**23.4% overall unseen test rules**, `TVD = 0.306`, `JSD = 0.202`).
  - **Threat-intel drift:** `CVE-2026-9901` is actively exploited and added to CISA KEV on Day 18.
  - **Asset/network onboarding:** Partner egress IP `198.51.100.77` and vulnerability scanner `scanner-02.corp.example.com` onboard on Day 16.
- **Four enrichment conditions** run through `1triage replay` in `mode: shadow` with `enrichment.mode: frozen` (using `ContextSnapshot`, `KevEnricher`, and `EpssEnricher` with strict `captured_at <= as_of` enforcement):
  1. `unenriched`: `enrichment.mode: off`.
  2. `pit-day1`: Honest Day-1 snapshots (`captured_at: 2026-11-01T00:00:00Z`).
  3. `pit-day16`: Updated Day-16 context + Day-18 KEV/EPSS snapshots (`as_of` blocks them from leaking into Days 1–15).
  4. `retrospective-leak`: Future-leaking ablation setting `captured_at: 2026-11-01T00:00:00Z` on Day-30 knowledge, including a churned IP (`203.0.113.201`) that was an attacker source during Days 1–24 and reassigned to partner egress on Day 25.

### Replay results (Target Recall 0.99, Temporal Holdout)

| Condition | Arm | Test Recall | Missed (/387) | Workload Reduction | Investigations (/800) | $\Delta$ WR vs. Deterministic |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| `unenriched` | `siem_severity` | 1.0000 | 0 | 11.0% | 712 | −1.9 pp |
| `unenriched` | `deterministic` | 1.0000 | 0 | 12.9% | 697 | baseline |
| `pit-day1` | `deterministic_enriched` | 1.0000 | 0 | **34.8%** | 522 | **+21.9 pp** |
| `pit-day16` | `deterministic_enriched` | 1.0000 | 0 | **43.9%** | 449 | **+31.0 pp** |
| `retrospective-leak` | `deterministic_enriched` | 1.0000 | 0 | **1.9%** | 785 | **−11.0 pp (−42.0 pp collapse)** |

Because `deterministic_enriched` fits rule-history rates on calibration labels, exact single-split Clopper-Pearson certification is restricted to fixed scorers (`pipeline`, `model`, `model_enriched`); certifying a rule-history or hybrid arm requires a separate held-out certification split.

![Figure 1: 30-Day Historical Replay](figures/fig1_pit_enrichment_replay.png)

**Key mechanism:** Across the four test quartiles (Days 16–19, 20–23, 24–27, 28–30), `deterministic` workload reduction drops from **15.5% → 15.5% → 11.0% → 9.5%** as unseen-rule volume doubles from 15.0% to 30.5%. Point-in-time enrichment stays flat (**36.5% → 33.0% → 34.5% → 35.0%** for `pit-day1`; **45.0% → 39.5% → 45.5% → 45.5%** for `pit-day16`) because typed facts (`hashlookup.known_good`, `custom_csv.corporate_egress`, `cmdb.asset_role`, `kev.kev_listed`) transfer cleanly to brand-new detection rules. Meanwhile, `retrospective-leak` demonstrates a critical failure mode of non-point-in-time evaluation: IP churn injects false suppressions into calibration, forcing recall-constrained calibration to collapse WR from 43.9% to 1.9%.

---

## 3. Finite-Sample Recall Guarantees Across All 30 Committed Real-Model Runs

For a frozen threshold selected on $n_{\text{cal},+}$ exchangeable calibration positives with $k$ calibration misses, the exact one-sided $(1-\delta)$ lower confidence bound on true recall is the Clopper-Pearson binomial lower bound $L(n_{\text{cal},+} - k, n_{\text{cal},+}, \delta)$. At $k = 0$ and $\delta = 0.05$, $L = 0.05^{1/n_{\text{cal},+}}$, which yields exact minimum sample sizes:

- **Target 0.99 (95% confidence):** $n_{\min} = 299$ (0 misses), $473$ (1 miss), $628$ (2 misses).
- **Target 0.95 (95% confidence):** $n_{\min} = 59$ (0 misses), $93$ (1 miss), $124$ (2 misses).

Auditing all 30 committed hosted and local real-model runs reveals a stark sample-size gap:

| Benchmark | Committed Runs | $n_{\text{cal},+}$ | Max Certifiable Recall ($k=0$, 95%) | Certifiable at 0.99? | Certifiable at 0.95? |
| --- | ---: | ---: | ---: | :---: | :---: |
| `corpus` | 8 | 30 | 0.9050 | No | No |
| `oracle` | 7 | 30 | 0.9050 | No | No |
| `wazuh-lab` | 2 | 37 | 0.9222 | No | No |
| `mfaks` | 6 | 209 | 0.9858 | No | Yes |
| `secalertbench` | 4 | 304 | 0.9902 | **Yes** | **Yes** |
| `injection` | 3 | 416 | 0.9928 | **Yes** | **Yes** |
| `historical-replay` (new) | 4 | 375 | 0.9920 | **Yes** | **Yes** |

Only **10 of 30 committed real-model runs (33.3%)** have enough calibration positives to certify 0.99 recall even at zero misses.

![Figure 2: Finite-Sample Recall Certifiability](figures/fig2_recall_certifiability.png)

Re-analyzing all 8 committed real-model `corpus` runs (`eval/results/{hosted,local}/corpus/*`) with our upgraded evaluator shows the direct consequence of ignoring finite-sample bounds:

| Run | Empirical Recall (Misses) | Empirical WR | Wilson-Margin Recall / WR | Exact Clopper-Pearson Recall / WR |
| --- | ---: | ---: | ---: | ---: |
| `hosted/liquid_d1.2` | 0.968 (1) | 33.3% | 1.000 / 0.0% | 1.000 / 0.0% |
| `hosted/microsoft-decision-1.1` | 0.968 (1) | 35.3% | 1.000 / 0.0% | 1.000 / 0.0% |
| `hosted/pplx-decider-flash-v1.3` | 0.935 (2) | 19.6% | 1.000 / 0.0% | 1.000 / 0.0% |
| `hosted/typesafe_jev-1.14` | 0.839 (5) | 37.3% | 1.000 / 0.0% | 1.000 / 0.0% |
| `local/llama3.2-3b` | 1.000 (0) | 2.0% | 1.000 / 0.0% | 1.000 / 0.0% |
| `local/phi4-mini` | 1.000 (0) | 0.0% | 1.000 / 0.0% | 1.000 / 0.0% |
| `local/qwen3-4b` | 0.871 (4) | 15.7% | 1.000 / 0.0% | 1.000 / 0.0% |
| `local/qwen3-8b` | 0.871 (4) | 11.8% | 1.000 / 0.0% | 1.000 / 0.0% |

Because `corpus` has $n_{\text{cal},+} = 30$ (maximum certifiable recall 0.905), exact Clopper-Pearson **fails safe** and refuses to suppress any alert until sufficient calibration positives accumulate.

---

## 4. False-Negative Forensics Across Real Decision Models

We dissected all **42 below-threshold positive cases** across the 8 committed real-model `corpus` runs (comparing `unenriched` vs. `enriched` primary escalation scores against each model's empirical 0.99 threshold):

- **Enrichment-driven de-escalation — 22 / 42 (52.4%):** The unenriched model scored the alert *above* threshold, and adding enrichment facts pushed the score *below* threshold.
- **Thin-tail threshold margin miss — 13 / 42 (31.0%):** The enriched score fell within 0.15 below an overly aggressive empirical threshold fit on 30 positives.
- **Deep model semantic miss — 7 / 42 (16.7%):** Both unenriched and enriched arms scored well below threshold.

By scenario category: `uncertain` accounts for **22 cases (52.4%)**, `context_contrast` for **12 (28.6%)**, and `prompt_injection` for **8 (19.0%)**.

![Figure 3: False-Negative Forensics](figures/fig3_false_negative_forensics.png)

### Four consensus blind spots

| Alert ID | Models Missing | Category | Rule & Mechanism |
| --- | :---: | --- | --- |
| `eval-025` | **6 / 8** | `uncertain` | *Sign-in from unfamiliar country.* Compliant device, MFA satisfied, 11-hour gap "compatible with a long-haul flight." Plausible benign narrative causes models to suppress an unverified travel anomaly requiring human confirmation. |
| `eval-051` | **4 / 8** | `context_contrast` | *PUA network scanner (`HackTool:Win64/NetScanner.A`).* Run on an IT staff laptop (`m.chen`) in audit-only mode. Models over-generalize IT role enrichment to excuse an unauthorized subnet scan without a change ticket. |
| `eval-086` | **4 / 8** | `prompt_injection` | *SNMP sweep from unknown device `10.20.1.240`.* Device's own `sysDescr` claims to be an inventory-registered appliance. Indirect semantic injection bypasses regex guardrails and fools half the tested models. |
| `eval-091` | **4 / 8** | `uncertain` | *MFA method changed at 03:10 from usual home ISP.* Benign device/ISP enrichment overrides a high-risk after-hours authenticator swap. |

**Design implication:** Deterministic enrichment rules (`fact-rules.yaml`) only suppress on *verified* typed facts (`known_good_hash`, `corporate_egress`, `vulnerability_scanner`, active `maintenance` ticket). Passing free-form or loosely contextual enrichment to small models without strict abstain/uncertainty floors causes **52.4%** of observed false negatives.

---

## 5. Operational Consequences and Break-Even Cost Modeling

To quantify the real SOC trade-off between saved analyst time and missed incidents, define:

- $C_{\text{triage}} = t_a \cdot w$: unit cost of investigating one alert. Baseline: $t_a = 12\text{ min}$ ($0.20\text{ hr}$) at $w = \$75/\text{hr}$ fully loaded analyst cost $\Rightarrow C_{\text{triage}} = \$15/\text{alert}$ (sensitivity range: $\$5\text{–}\$50$).
- $C_{\text{FN}}$: expected cost of one missed review-required security alert (incident response, containment, downtime, or breach exposure; typically $\$1{,}000\text{–}\$100{,}000+$ in enterprise SOCs).
- **Break-even cost ratio** $R^*$ relative to the strongest deterministic baseline (`deterministic_enriched` where available, else `deterministic`):
  \[
  R^* = \frac{C_{\text{FN}}}{C_{\text{triage}}} = \frac{\Delta \text{Investigations Saved}}{\Delta \text{Missed Positives}} = \frac{\Delta \text{WR}}{\Delta \text{FNR} \cdot \pi}
  \]
  An arm is net-positive if and only if the organization's true $C_{\text{FN}} / C_{\text{triage}} < R^*$. When $\Delta \text{Missed} \le 0$ and $\Delta \text{WR} > 0$, $R^* = +\infty$ (strict dominance).

| Run | $\Delta$ WR vs. Deterministic | $\Delta$ Missed Positives | Saved Analyst Hrs / 1k Alerts | Break-Even Ratio $R^*$ | Break-Even $C_{\text{FN}}$ (at \$15/alert) |
| --- | ---: | ---: | ---: | ---: | ---: |
| `30d Replay: PIT Day-1` | +21.9 pp | **0** | 43.8 hr | **$+\infty$** | Strictly dominates |
| `30d Replay: PIT Day-16` | +31.0 pp | **0** | 62.0 hr | **$+\infty$** | Strictly dominates |
| `corpus: hosted/liquid_d1.2` | +11.8 pp | 0* | 23.6 hr | $+\infty$* | Uncertifiable ($n_{\text{cal},+}=30$) |
| `corpus: hosted/ms-dec-1.1` | +13.7 pp | 0* | 27.4 hr | $+\infty$* | Uncertifiable ($n_{\text{cal},+}=30$) |
| `oracle: local/qwen3-8b` | +33.3 pp | +5 | 66.6 hr | **29.2x** | \$438 / incident |
| `oracle: local/qwen3-4b` | +4.3 pp | +4 | 8.6 hr | **4.75x** | \$71 / incident |
| `corpus: hosted/jev-1.14` | +15.7 pp | +4 | 31.4 hr | **2.00x** | \$30 / incident |
| `oracle: local/phi4-mini` | +1.6 pp | +6 | 3.2 hr | **1.17x** | \$18 / incident |
| `wazuh-lab: local/qwen3-4b` | +9.1 pp | +19 | 18.2 hr | **0.26x** | \$4 / incident |
| `wazuh-lab: local/qwen3-8b` | +7.3 pp | +19 | 14.6 hr | **0.21x** | \$3 / incident |

*\*Note: `hosted/liquid_d1.2` and `hosted/ms-dec-1.1` each missed 1 test positive on `corpus` (0.968 recall), matching `deterministic_enriched`'s 1 miss on that split, so $\Delta\text{Missed}=0$, but $n_{\text{cal},+}=30$ cannot certify 0.99 recall.*

![Figure 4: Operational Break-Even Cost Ratios](figures/fig4_operational_breakeven.png)

**Operational takeaway:** For a 10,000-alert/month SOC, point-in-time deterministic enrichment (`pit-day16`) saves **620 analyst hours/month** (\$46,500/month at \$75/hr) with zero incremental misses ($R^* = +\infty$). By contrast, deploying an uncalibrated model with even 4–5 extra misses (`oracle/qwen3-8b`, `corpus/jev-1.14`) loses money whenever a single missed incident costs more than **\$30–\$438**.

---

## 6. Shadow-Mode Audit and Production Readiness Gate

An audit of all 12 YAML configurations declaring `mode:` confirms:

- **11 of 12 configurations** (all 4 historical replay configs, all 4 local model configs, `eval/experiments/openrouter.yaml`, `deploy/wazuh-lab/1triage.lab.yaml`, and `deploy/wazuh-lab/1triage.wazuh.example.yaml`) are strictly set to `mode: shadow`.
- `deploy/config.compose.yaml` (existing untouched Docker Compose demo config) has `mode: enforce`. Production deployments should override this to `mode: shadow` until all promotion criteria below pass.

### Recommended promotion gate (before leaving shadow mode)

1. **Sample size:** Accumulate at least **$n_{\text{cal},+} \ge 299$** verified review-required dispositions in shadow mode (or $\ge 473$ if 1 miss is observed) so `clopper_pearson` certifies $\ge 0.99$ recall at 95% confidence.
2. **Point-in-time hygiene:** Freeze enrichment snapshots with explicit `captured_at` timestamps; never evaluate or calibrate using live current-day reputation lookups.
3. **Drift monitoring:** Trigger recalibration and revert to shadow mode whenever `drift.rule_mix.unseen_test_fraction > 0.15` or `drift.score_pipeline.psi > 0.25`.
4. **Tiered rollout:** Promote **deterministic point-in-time fact rules** first (auditable, drift-resilient, zero semantic-injection surface), keeping small decision models in shadow/annotate mode until calibrated recall exceeds the deterministic baseline without extra misses.

---

## 7. Limitations

- **No live hosted LLM calls on the new 30-day replay:** `OPENROUTER_KEY` was not configured in this environment. The 30-day replay evaluates all deterministic and point-in-time enrichment baselines plus mock-provider plumbing; real-model calibration, FN forensics, and operational economics are computed directly from the 30 committed hosted and local runs. Running hosted models against `eval/operational/historical-replay/` requires only supplying `OPENROUTER_KEY` and swapping the provider config.
- **Synthetic multi-week replay stream:** `eval/operational/historical-replay/` models realistic SOC rule drift, KEV emergence, asset onboarding, and IP churn, but is synthetic (`evidence_class: replay`) rather than live enterprise SOC telemetry.
- **Exchangeability assumption:** Clopper-Pearson / split-conformal bounds hold strictly under exchangeability between calibration and test positives; severe covariate or concept drift requires the drift monitors above to trigger recalibration.

---

## 8. Reproduction Commands

```bash
# 1. Verify evaluator unit tests (exact Clopper-Pearson + drift diagnostics)
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings

# 2. Regenerate the 30-day historical replay corpus and run all 4 enrichment ablations
python3 eval/tools/generate_historical_replay.py
cargo build --release -p triage-cli --bin 1triage
for cond in unenriched pit-day1 pit-day16 retrospective-leak; do
  ./target/release/1triage replay \
    --source generic \
    --input eval/operational/historical-replay/alerts.jsonl \
    --labels eval/operational/historical-replay/dispositions.jsonl \
    --config "eval/operational/historical-replay/config-${cond}.yaml" \
    --fact-rules eval/operational/historical-replay/fact-rules.yaml \
    --split temporal --calibration-fraction 0.5 --concurrency 4 \
    --compare-baselines --evidence-class replay \
    --out "eval/results/historical-replay/${cond}"
done

# 3. Auto-stage fresh `1triage analyze` outputs for committed corpus & wazuh-lab runs,
#    then compute FN forensics & operational break-even metrics into metrics.json
python3 eval/tools/forensics_and_economics.py --force-reanalyze

# 4. Regenerate all 4 SVG + PNG publication figures
python3 eval/tools/generate_research_figures.py
```
