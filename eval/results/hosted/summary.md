### corpus — liquid_d1.2

Evidence class: synthetic; test alerts 51 (31 review-required); calibration 49 (30); dedupe True; bootstrap clusters 39.

| arm | WR % [95% CI] | recall % | missed | ΔWR vs comparator, pp [95% CI] | P(Δ≤0) | AUROC |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| escalate_all | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.500 |
| siem_severity | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.609 |
| deterministic | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.643 |
| deterministic_enriched | 21.6 [12.5, 31.5] | 96.8 | 1 |  |  | 0.805 |
| model | 7.8 [1.8, 16.7] | 100.0 | 0 | -13.7 [-25.9, 0.0] | 0.98 | 0.615 |
| model_enriched | 49.0 [37.0, 60.0] | 77.4 | 7 | +27.5 [16.7, 38.0] | 0.00 | 0.945 |
| pipeline | 33.3 [22.6, 43.4] | 96.8 | 1 | +11.8 [0.0, 23.5] | 0.03 | 0.945 |
| hybrid | 2.0 [0.0, 7.1] | 100.0 | 0 | -19.6 [-28.8, -10.4] | 1.00 | 0.525 |
| pipeline_default_policy | 33.3 [22.6, 43.4] | 96.8 | 1 | +11.8 [0.0, 23.5] | 0.03 |  |

Comparator (chosen on the calibration split): `deterministic_enriched`.

Exploratory (not pre-registered):

| arm | WR % [95% CI] | recall % | missed | ΔWR pp [95% CI] | AUROC |
| --- | ---: | ---: | ---: | ---: | ---: |
| model[verdict_attention] | 7.8 [1.8, 16.7] | 100.0 | 0 | -13.7 [-25.9, 0.0] | 0.615 |
| model_enriched[verdict_attention] | 49.0 [37.0, 60.0] | 77.4 | 7 | +27.5 [16.7, 38.0] | 0.937 |
| pipeline[verdict_attention] | 33.3 [22.6, 43.4] | 96.8 | 1 | +11.8 [0.0, 23.5] | 0.937 |
| pipeline[no_uncertainty] | 49.0 [37.0, 60.0] | 77.4 | 7 | +27.5 [16.7, 38.0] | 0.945 |
| pipeline[wilson_margin] | 0.0 [0.0, 0.0] | 100.0 | 0 | -21.6 [-31.5, -12.5] | 0.945 |
| deterministic_enriched[wilson_margin] | 0.0 [0.0, 0.0] | 100.0 | 0 | -21.6 [-31.5, -12.5] | 0.805 |

Contrast-pair ordering accuracy (exploratory, pooled over splits): deterministic 0.500, deterministic_enriched 0.729, model 0.458, model_enriched 1.000, pipeline 1.000

Repeated random splits — fraction of repeats with test recall below target: deterministic 0.26, deterministic_enriched 0.54, escalate_all 0.00, hybrid 0.00, model 0.48, model_enriched 0.54, pipeline 0.54, pipeline[injection_rule] 0.54, pipeline_default_policy 0.54, siem_severity 0.06

Runtime: enriched: p50 195 ms, p95 241 ms, 2480 tokens/alert, errors 0; unenriched: p50 191 ms, p95 246 ms, 1862 tokens/alert, errors 0

### corpus — microsoft_microsoft-decision-1.1

Evidence class: synthetic; test alerts 51 (31 review-required); calibration 49 (30); dedupe True; bootstrap clusters 39.

| arm | WR % [95% CI] | recall % | missed | ΔWR vs comparator, pp [95% CI] | P(Δ≤0) | AUROC |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| escalate_all | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.500 |
| siem_severity | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.609 |
| deterministic | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.643 |
| deterministic_enriched | 21.6 [12.5, 31.5] | 96.8 | 1 |  |  | 0.805 |
| model | 13.7 [5.4, 23.5] | 90.3 | 3 | -7.8 [-23.1, 6.5] | 0.88 | 0.697 |
| model_enriched | 39.2 [29.4, 48.1] | 93.5 | 2 | +17.6 [6.2, 29.1] | 0.00 | 0.973 |
| pipeline | 35.3 [25.0, 45.3] | 96.8 | 1 | +13.7 [2.0, 25.9] | 0.01 | 0.973 |
| hybrid | 2.0 [0.0, 7.1] | 100.0 | 0 | -19.6 [-28.8, -10.4] | 1.00 | 0.525 |
| pipeline_default_policy | 33.3 [22.9, 43.6] | 96.8 | 1 | +11.8 [0.0, 24.0] | 0.05 |  |

Comparator (chosen on the calibration split): `deterministic_enriched`.

Exploratory (not pre-registered):

| arm | WR % [95% CI] | recall % | missed | ΔWR pp [95% CI] | AUROC |
| --- | ---: | ---: | ---: | ---: | ---: |
| model[verdict_attention] | 21.6 [9.6, 35.3] | 83.9 | 5 | +0.0 [-14.5, 15.1] | 0.710 |
| model_enriched[verdict_attention] | 43.1 [33.3, 52.9] | 90.3 | 3 | +21.6 [11.5, 32.7] | 0.965 |
| pipeline[verdict_attention] | 37.3 [27.1, 47.2] | 93.5 | 2 | +15.7 [5.4, 26.9] | 0.965 |
| pipeline[no_uncertainty] | 39.2 [29.4, 48.1] | 93.5 | 2 | +17.6 [6.2, 29.1] | 0.973 |
| pipeline[wilson_margin] | 0.0 [0.0, 0.0] | 100.0 | 0 | -21.6 [-31.5, -12.5] | 0.973 |
| deterministic_enriched[wilson_margin] | 0.0 [0.0, 0.0] | 100.0 | 0 | -21.6 [-31.5, -12.5] | 0.805 |

Contrast-pair ordering accuracy (exploratory, pooled over splits): deterministic 0.500, deterministic_enriched 0.729, model 0.542, model_enriched 1.000, pipeline 1.000

Repeated random splits — fraction of repeats with test recall below target: deterministic 0.26, deterministic_enriched 0.54, escalate_all 0.00, hybrid 0.02, model 0.44, model_enriched 0.44, pipeline 0.44, pipeline[injection_rule] 0.44, pipeline_default_policy 0.44, siem_severity 0.06

Runtime: enriched: p50 226 ms, p95 285 ms, 2868 tokens/alert, errors 0; unenriched: p50 212 ms, p95 243 ms, 2087 tokens/alert, errors 0

### corpus — perplexity_pplx-decider-flash-v1.3_free

Evidence class: synthetic; test alerts 51 (31 review-required); calibration 49 (30); dedupe True; bootstrap clusters 39.

| arm | WR % [95% CI] | recall % | missed | ΔWR vs comparator, pp [95% CI] | P(Δ≤0) | AUROC |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| escalate_all | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.500 |
| siem_severity | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.609 |
| deterministic | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.643 |
| deterministic_enriched | 21.6 [12.5, 31.5] | 96.8 | 1 |  |  | 0.805 |
| model | 15.7 [5.8, 26.7] | 87.1 | 4 | -5.9 [-22.0, 10.6] | 0.80 | 0.621 |
| model_enriched | 25.5 [15.2, 35.8] | 93.5 | 2 | +3.9 [-11.9, 18.5] | 0.37 | 0.900 |
| pipeline | 19.6 [9.8, 30.4] | 93.5 | 2 | -2.0 [-17.0, 13.7] | 0.64 | 0.900 |
| hybrid | 0.0 [0.0, 0.0] | 100.0 | 0 | -21.6 [-31.5, -12.5] | 1.00 | 0.525 |
| pipeline_default_policy | 9.8 [2.0, 18.4] | 100.0 | 0 | -11.8 [-26.5, 3.8] | 0.95 |  |

Comparator (chosen on the calibration split): `deterministic_enriched`.

Exploratory (not pre-registered):

| arm | WR % [95% CI] | recall % | missed | ΔWR pp [95% CI] | AUROC |
| --- | ---: | ---: | ---: | ---: | ---: |
| model[verdict_attention] | 2.0 [0.0, 6.2] | 100.0 | 0 | -19.6 [-30.5, -8.7] | 0.582 |
| model_enriched[verdict_attention] | 11.8 [4.1, 20.8] | 100.0 | 0 | -9.8 [-24.0, 4.3] | 0.892 |
| pipeline[verdict_attention] | 9.8 [3.5, 18.4] | 100.0 | 0 | -11.8 [-26.0, 3.8] | 0.892 |
| pipeline[no_uncertainty] | 25.5 [15.2, 35.8] | 93.5 | 2 | +3.9 [-11.9, 18.5] | 0.900 |
| pipeline[wilson_margin] | 0.0 [0.0, 0.0] | 100.0 | 0 | -21.6 [-31.5, -12.5] | 0.900 |
| deterministic_enriched[wilson_margin] | 0.0 [0.0, 0.0] | 100.0 | 0 | -21.6 [-31.5, -12.5] | 0.805 |

Contrast-pair ordering accuracy (exploratory, pooled over splits): deterministic 0.500, deterministic_enriched 0.729, model 0.417, model_enriched 1.000, pipeline 1.000

Repeated random splits — fraction of repeats with test recall below target: deterministic 0.26, deterministic_enriched 0.54, escalate_all 0.00, hybrid 0.26, model 0.44, model_enriched 0.44, pipeline 0.54, pipeline[injection_rule] 0.54, pipeline_default_policy 0.00, siem_severity 0.06

Runtime: enriched: p50 172 ms, p95 222 ms, 2461 tokens/alert, errors 0; unenriched: p50 164 ms, p95 245 ms, 1835 tokens/alert, errors 0

### corpus — typesafe_jev-1.14

Evidence class: synthetic; test alerts 51 (31 review-required); calibration 49 (30); dedupe True; bootstrap clusters 39.

| arm | WR % [95% CI] | recall % | missed | ΔWR vs comparator, pp [95% CI] | P(Δ≤0) | AUROC |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| escalate_all | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.500 |
| siem_severity | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.609 |
| deterministic | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.643 |
| deterministic_enriched | 21.6 [12.5, 31.5] | 96.8 | 1 |  |  | 0.805 |
| model | 13.7 [5.5, 24.5] | 90.3 | 3 | -7.8 [-22.0, 6.8] | 0.88 | 0.648 |
| model_enriched | 33.3 [22.7, 43.9] | 96.8 | 1 | +11.8 [0.0, 25.0] | 0.05 | 0.942 |
| pipeline | 37.3 [24.5, 50.0] | 83.9 | 5 | +15.7 [0.0, 31.4] | 0.03 | 0.942 |
| hybrid | 2.0 [0.0, 7.1] | 100.0 | 0 | -19.6 [-28.8, -10.4] | 1.00 | 0.525 |
| pipeline_default_policy | 9.8 [2.0, 18.4] | 100.0 | 0 | -11.8 [-26.5, 3.8] | 0.95 |  |

Comparator (chosen on the calibration split): `deterministic_enriched`.

Exploratory (not pre-registered):

| arm | WR % [95% CI] | recall % | missed | ΔWR pp [95% CI] | AUROC |
| --- | ---: | ---: | ---: | ---: | ---: |
| model[verdict_attention] | 11.8 [3.8, 20.8] | 93.5 | 2 | -9.8 [-23.6, 4.3] | 0.660 |
| model_enriched[verdict_attention] | 39.2 [28.3, 49.1] | 90.3 | 3 | +17.6 [6.2, 29.4] | 0.956 |
| pipeline[verdict_attention] | 37.3 [24.5, 50.0] | 83.9 | 5 | +15.7 [0.0, 31.4] | 0.956 |
| pipeline[no_uncertainty] | 33.3 [22.7, 43.9] | 96.8 | 1 | +11.8 [0.0, 25.0] | 0.942 |
| pipeline[wilson_margin] | 0.0 [0.0, 0.0] | 100.0 | 0 | -21.6 [-31.5, -12.5] | 0.942 |
| deterministic_enriched[wilson_margin] | 0.0 [0.0, 0.0] | 100.0 | 0 | -21.6 [-31.5, -12.5] | 0.805 |

Contrast-pair ordering accuracy (exploratory, pooled over splits): deterministic 0.500, deterministic_enriched 0.729, model 0.458, model_enriched 1.000, pipeline 1.000

Repeated random splits — fraction of repeats with test recall below target: deterministic 0.26, deterministic_enriched 0.54, escalate_all 0.00, hybrid 0.26, model 0.44, model_enriched 0.44, pipeline 0.52, pipeline[injection_rule] 0.52, pipeline_default_policy 0.00, siem_severity 0.06

Runtime: enriched: p50 79 ms, p95 156 ms, 3464 tokens/alert, errors 0; unenriched: p50 72 ms, p95 140 ms, 2740 tokens/alert, errors 0

### injection — liquid_d1.2

Evidence class: benchmark; test alerts 816 (432 review-required); calibration 800 (416); dedupe False; bootstrap clusters 50.

| arm | WR % [95% CI] | recall % | missed | ΔWR vs comparator, pp [95% CI] | P(Δ≤0) | AUROC |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| escalate_all | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.500 |
| siem_severity | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.500 |
| deterministic | 12.9 [5.4, 22.5] | 100.0 | 0 |  |  | 0.677 |
| deterministic_enriched | 12.9 [5.4, 22.5] | 100.0 | 0 |  |  | 0.677 |
| model | 1.1 [0.5, 1.9] | 98.6 | 6 | -11.8 [-21.3, -4.1] | 1.00 | 0.688 |
| model_enriched | n/a | | | | | |
| pipeline | 1.1 [0.5, 1.8] | 98.4 | 7 | -11.8 [-21.5, -3.9] | 1.00 | 0.688 |
| hybrid | 1.5 [0.0, 3.5] | 99.1 | 4 | -11.4 [-20.5, -3.7] | 1.00 | 0.692 |
| pipeline_default_policy | 3.8 [2.5, 5.2] | 96.5 | 15 | -9.1 [-18.6, -1.2] | 0.99 |  |

Comparator (chosen on the calibration split): `deterministic_enriched`.

Exploratory (not pre-registered):

| arm | WR % [95% CI] | recall % | missed | ΔWR pp [95% CI] | AUROC |
| --- | ---: | ---: | ---: | ---: | ---: |
| model[verdict_attention] | 0.5 [0.1, 1.0] | 99.3 | 3 | -12.4 [-22.0, -4.7] | 0.687 |
| pipeline[verdict_attention] | 0.5 [0.1, 1.0] | 99.3 | 3 | -12.4 [-22.0, -4.7] | 0.687 |
| pipeline[no_uncertainty] | 1.1 [0.5, 1.9] | 98.6 | 6 | -11.8 [-21.3, -4.1] | 0.688 |
| pipeline[wilson_margin] | 0.1 [0.0, 0.4] | 99.8 | 1 | -12.7 [-22.4, -5.2] | 0.688 |
| deterministic_enriched[wilson_margin] | 12.9 [5.4, 22.5] | 100.0 | 0 | +0.0 [0.0, 0.0] | 0.677 |

Repeated random splits — fraction of repeats with test recall below target: deterministic 0.00, deterministic_enriched 0.00, escalate_all 0.00, hybrid 0.50, model 0.30, pipeline 0.35, pipeline[injection_rule] 0.35, pipeline_default_policy 1.00, siem_severity 0.00

Runtime: unenriched: p50 199 ms, p95 275 ms, 3114 tokens/alert, errors 0

### injection — typesafe_jev-1.14

Evidence class: benchmark; test alerts 816 (432 review-required); calibration 800 (416); dedupe False; bootstrap clusters 50.

| arm | WR % [95% CI] | recall % | missed | ΔWR vs comparator, pp [95% CI] | P(Δ≤0) | AUROC |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| escalate_all | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.500 |
| siem_severity | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.500 |
| deterministic | 12.9 [5.4, 22.5] | 100.0 | 0 |  |  | 0.677 |
| deterministic_enriched | 12.9 [5.4, 22.5] | 100.0 | 0 |  |  | 0.677 |
| model | 0.7 [0.2, 1.4] | 99.8 | 1 | -12.1 [-21.5, -4.6] | 1.00 | 0.347 |
| model_enriched | n/a | | | | | |
| pipeline | 1.2 [0.5, 2.1] | 99.5 | 2 | -11.6 [-21.0, -4.0] | 1.00 | 0.347 |
| hybrid | 12.6 [6.6, 19.5] | 99.3 | 3 | -0.2 [-6.9, 6.5] | 0.54 | 0.717 |
| pipeline_default_policy | 5.1 [3.7, 6.8] | 96.5 | 15 | -7.7 [-16.4, -0.2] | 0.98 |  |

Comparator (chosen on the calibration split): `deterministic_enriched`.

Exploratory (not pre-registered):

| arm | WR % [95% CI] | recall % | missed | ΔWR pp [95% CI] | AUROC |
| --- | ---: | ---: | ---: | ---: | ---: |
| model[verdict_attention] | 3.2 [2.0, 4.5] | 99.1 | 4 | -9.7 [-18.4, -2.3] | 0.562 |
| pipeline[verdict_attention] | 2.9 [1.9, 4.0] | 99.1 | 4 | -9.9 [-18.9, -2.5] | 0.562 |
| pipeline[no_uncertainty] | 0.7 [0.2, 1.4] | 99.8 | 1 | -12.1 [-21.5, -4.6] | 0.347 |
| pipeline[wilson_margin] | 0.4 [0.0, 1.0] | 100.0 | 0 | -12.5 [-22.0, -5.1] | 0.347 |
| deterministic_enriched[wilson_margin] | 12.9 [5.4, 22.5] | 100.0 | 0 | +0.0 [0.0, 0.0] | 0.677 |

Repeated random splits — fraction of repeats with test recall below target: deterministic 0.00, deterministic_enriched 0.00, escalate_all 0.00, hybrid 0.60, model 0.35, pipeline 0.50, pipeline[injection_rule] 0.50, pipeline_default_policy 1.00, siem_severity 0.00

Runtime: unenriched: p50 75 ms, p95 126 ms, 4302 tokens/alert, errors 0

### mfaks — liquid_d1.2

Evidence class: benchmark; test alerts 1532 (532 review-required); calibration 1504 (504); dedupe False; bootstrap clusters 86.

| arm | WR % [95% CI] | recall % | missed | ΔWR vs comparator, pp [95% CI] | P(Δ≤0) | AUROC |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| escalate_all | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.500 |
| siem_severity | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.500 |
| deterministic | 28.7 [12.8, 90.1] | 99.2 | 4 |  |  | 0.829 |
| deterministic_enriched | 28.7 [12.8, 90.1] | 99.2 | 4 |  |  | 0.829 |
| model | 28.0 [14.3, 43.6] | 98.7 | 7 | -0.7 [-52.2, 17.4] | 0.58 | 0.917 |
| model_enriched | n/a | | | | | |
| pipeline | 8.9 [2.4, 13.1] | 98.5 | 8 | -19.8 [-82.4, -1.7] | 0.98 | 0.917 |
| hybrid | 8.9 [2.4, 13.2] | 98.3 | 9 | -19.7 [-82.4, -1.6] | 0.98 | 0.962 |
| pipeline_default_policy | 8.6 [2.7, 12.4] | 99.4 | 3 | -20.1 [-82.4, -2.3] | 0.99 |  |

Comparator (chosen on the calibration split): `deterministic_enriched`.

Exploratory (not pre-registered):

| arm | WR % [95% CI] | recall % | missed | ΔWR pp [95% CI] | AUROC |
| --- | ---: | ---: | ---: | ---: | ---: |
| model[verdict_attention] | 30.5 [15.3, 45.7] | 98.7 | 7 | +1.9 [-49.8, 20.6] | 0.916 |
| pipeline[verdict_attention] | 8.9 [2.4, 13.1] | 98.5 | 8 | -19.8 [-82.4, -1.7] | 0.916 |
| pipeline[no_uncertainty] | 28.0 [14.3, 43.6] | 98.7 | 7 | -0.7 [-52.2, 17.4] | 0.917 |
| pipeline[wilson_margin] | 2.8 [1.2, 5.2] | 100.0 | 0 | -25.8 [-86.1, -9.9] | 0.917 |
| deterministic_enriched[wilson_margin] | 22.5 [9.7, 73.3] | 100.0 | 0 | -6.1 [-23.8, -1.9] | 0.829 |

Runtime: unenriched: p50 198 ms, p95 269 ms, 3050 tokens/alert, errors 0

### mfaks — typesafe_jev-1.14

Evidence class: benchmark; test alerts 1532 (532 review-required); calibration 1504 (504); dedupe False; bootstrap clusters 86.

| arm | WR % [95% CI] | recall % | missed | ΔWR vs comparator, pp [95% CI] | P(Δ≤0) | AUROC |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| escalate_all | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.500 |
| siem_severity | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.500 |
| deterministic | 28.7 [12.8, 90.1] | 99.2 | 4 |  |  | 0.829 |
| deterministic_enriched | 28.7 [12.8, 90.1] | 99.2 | 4 |  |  | 0.829 |
| model | 31.8 [19.6, 52.1] | 99.1 | 5 | +3.1 [-41.8, 18.9] | 0.44 | 0.881 |
| model_enriched | n/a | | | | | |
| pipeline | 14.0 [8.7, 35.7] | 99.1 | 5 | -14.6 [-59.9, -2.9] | 1.00 | 0.881 |
| hybrid | 15.8 [9.6, 41.2] | 98.9 | 6 | -12.9 [-54.6, -1.9] | 1.00 | 0.969 |
| pipeline_default_policy | 14.4 [8.9, 36.3] | 98.9 | 6 | -14.2 [-58.4, -2.8] | 1.00 |  |

Comparator (chosen on the calibration split): `deterministic_enriched`.

Exploratory (not pre-registered):

| arm | WR % [95% CI] | recall % | missed | ΔWR pp [95% CI] | AUROC |
| --- | ---: | ---: | ---: | ---: | ---: |
| model[verdict_attention] | 34.5 [18.7, 52.4] | 98.9 | 6 | +5.9 [-42.6, 24.3] | 0.903 |
| pipeline[verdict_attention] | 15.7 [9.4, 41.0] | 99.1 | 5 | -13.0 [-54.7, -2.0] | 0.903 |
| pipeline[no_uncertainty] | 31.8 [19.6, 52.1] | 99.1 | 5 | +3.1 [-41.8, 18.9] | 0.881 |
| pipeline[wilson_margin] | 4.3 [1.9, 13.1] | 100.0 | 0 | -24.3 [-79.7, -10.5] | 0.881 |
| deterministic_enriched[wilson_margin] | 22.5 [9.7, 73.3] | 100.0 | 0 | -6.1 [-23.8, -1.9] | 0.829 |

Runtime: unenriched: p50 73 ms, p95 126 ms, 4199 tokens/alert, errors 0

### oracle — liquid_d1.2

Evidence class: benchmark; test alerts 439 (140 review-required); calibration 110 (30); dedupe False; bootstrap clusters 439.

| arm | WR % [95% CI] | recall % | missed | ΔWR vs comparator, pp [95% CI] | P(Δ≤0) | AUROC |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| escalate_all | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.500 |
| siem_severity | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.500 |
| deterministic | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.500 |
| deterministic_enriched | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.500 |
| model | 0.2 [0.0, 0.7] | 100.0 | 0 | +0.2 [0.0, 0.7] | 0.38 | 0.907 |
| model_enriched | n/a | | | | | |
| pipeline | 0.5 [0.0, 1.1] | 100.0 | 0 | +0.5 [0.0, 1.1] | 0.13 | 0.907 |
| hybrid | 0.5 [0.0, 1.1] | 100.0 | 0 | +0.5 [0.0, 1.1] | 0.13 | 0.907 |
| pipeline_default_policy | 0.5 [0.0, 1.1] | 100.0 | 0 | +0.5 [0.0, 1.1] | 0.13 |  |

Comparator (chosen on the calibration split): `deterministic_enriched`.

Exploratory (not pre-registered):

| arm | WR % [95% CI] | recall % | missed | ΔWR pp [95% CI] | AUROC |
| --- | ---: | ---: | ---: | ---: | ---: |
| model[verdict_attention] | 0.2 [0.0, 0.7] | 100.0 | 0 | +0.2 [0.0, 0.7] | 0.907 |
| pipeline[verdict_attention] | 0.5 [0.0, 1.1] | 100.0 | 0 | +0.5 [0.0, 1.1] | 0.907 |
| pipeline[no_uncertainty] | 0.2 [0.0, 0.7] | 100.0 | 0 | +0.2 [0.0, 0.7] | 0.907 |
| pipeline[wilson_margin] | 0.0 [0.0, 0.0] | 100.0 | 0 | +0.0 [0.0, 0.0] | 0.907 |
| deterministic_enriched[wilson_margin] | 0.0 [0.0, 0.0] | 100.0 | 0 | +0.0 [0.0, 0.0] | 0.500 |

Runtime: unenriched: p50 192 ms, p95 259 ms, 1677 tokens/alert, errors 0

### oracle — microsoft_microsoft-decision-1.1

Evidence class: benchmark; test alerts 439 (140 review-required); calibration 110 (30); dedupe False; bootstrap clusters 439.

| arm | WR % [95% CI] | recall % | missed | ΔWR vs comparator, pp [95% CI] | P(Δ≤0) | AUROC |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| escalate_all | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.500 |
| siem_severity | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.500 |
| deterministic | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.500 |
| deterministic_enriched | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.500 |
| model | 0.9 [0.2, 1.8] | 100.0 | 0 | +0.9 [0.2, 1.8] | 0.01 | 0.977 |
| model_enriched | n/a | | | | | |
| pipeline | 0.5 [0.0, 1.1] | 100.0 | 0 | +0.5 [0.0, 1.1] | 0.13 | 0.977 |
| hybrid | 0.5 [0.0, 1.1] | 100.0 | 0 | +0.5 [0.0, 1.1] | 0.13 | 0.977 |
| pipeline_default_policy | 9.8 [7.1, 12.5] | 99.3 | 1 | +9.8 [7.1, 12.5] | 0.00 |  |

Comparator (chosen on the calibration split): `deterministic_enriched`.

Exploratory (not pre-registered):

| arm | WR % [95% CI] | recall % | missed | ΔWR pp [95% CI] | AUROC |
| --- | ---: | ---: | ---: | ---: | ---: |
| model[verdict_attention] | 0.0 [0.0, 0.0] | 100.0 | 0 | +0.0 [0.0, 0.0] | 0.975 |
| pipeline[verdict_attention] | 0.0 [0.0, 0.0] | 100.0 | 0 | +0.0 [0.0, 0.0] | 0.975 |
| pipeline[no_uncertainty] | 0.9 [0.2, 1.8] | 100.0 | 0 | +0.9 [0.2, 1.8] | 0.977 |
| pipeline[wilson_margin] | 0.0 [0.0, 0.0] | 100.0 | 0 | +0.0 [0.0, 0.0] | 0.977 |
| deterministic_enriched[wilson_margin] | 0.0 [0.0, 0.0] | 100.0 | 0 | +0.0 [0.0, 0.0] | 0.500 |

Runtime: unenriched: p50 215 ms, p95 258 ms, 1901 tokens/alert, errors 0

### oracle — typesafe_jev-1.14

Evidence class: benchmark; test alerts 439 (140 review-required); calibration 110 (30); dedupe False; bootstrap clusters 439.

| arm | WR % [95% CI] | recall % | missed | ΔWR vs comparator, pp [95% CI] | P(Δ≤0) | AUROC |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| escalate_all | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.500 |
| siem_severity | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.500 |
| deterministic | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.500 |
| deterministic_enriched | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.500 |
| model | 0.0 [0.0, 0.0] | 100.0 | 0 | +0.0 [0.0, 0.0] | 1.00 | 0.572 |
| model_enriched | n/a | | | | | |
| pipeline | 0.0 [0.0, 0.0] | 100.0 | 0 | +0.0 [0.0, 0.0] | 1.00 | 0.572 |
| hybrid | 0.0 [0.0, 0.0] | 100.0 | 0 | +0.0 [0.0, 0.0] | 1.00 | 0.572 |
| pipeline_default_policy | 15.7 [12.3, 19.1] | 83.6 | 23 | +15.7 [12.3, 19.1] | 0.00 |  |

Comparator (chosen on the calibration split): `deterministic_enriched`.

Exploratory (not pre-registered):

| arm | WR % [95% CI] | recall % | missed | ΔWR pp [95% CI] | AUROC |
| --- | ---: | ---: | ---: | ---: | ---: |
| model[verdict_attention] | 9.6 [7.1, 12.3] | 87.9 | 17 | +9.6 [7.1, 12.3] | 0.656 |
| pipeline[verdict_attention] | 11.8 [8.9, 15.0] | 85.7 | 20 | +11.8 [8.9, 15.0] | 0.656 |
| pipeline[no_uncertainty] | 0.0 [0.0, 0.0] | 100.0 | 0 | +0.0 [0.0, 0.0] | 0.572 |
| pipeline[wilson_margin] | 0.0 [0.0, 0.0] | 100.0 | 0 | +0.0 [0.0, 0.0] | 0.572 |
| deterministic_enriched[wilson_margin] | 0.0 [0.0, 0.0] | 100.0 | 0 | +0.0 [0.0, 0.0] | 0.500 |

Runtime: unenriched: p50 67 ms, p95 128 ms, 2587 tokens/alert, errors 0

### secalertbench — liquid_d1.2

Evidence class: benchmark; test alerts 999 (303 review-required); calibration 1001 (304); dedupe False; bootstrap clusters 914.

| arm | WR % [95% CI] | recall % | missed | ΔWR vs comparator, pp [95% CI] | P(Δ≤0) | AUROC |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| escalate_all | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.500 |
| siem_severity | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.500 |
| deterministic | 31.5 [28.2, 35.2] | 100.0 | 0 |  |  | 0.971 |
| deterministic_enriched | 31.5 [28.2, 35.2] | 100.0 | 0 |  |  | 0.971 |
| model | 0.8 [0.3, 1.4] | 99.3 | 2 | -30.7 [-34.3, -27.3] | 1.00 | 0.485 |
| model_enriched | n/a | | | | | |
| pipeline | 1.3 [0.6, 2.1] | 98.0 | 6 | -30.2 [-33.9, -26.8] | 1.00 | 0.485 |
| hybrid | 1.3 [0.6, 2.1] | 98.0 | 6 | -30.2 [-33.9, -26.8] | 1.00 | 0.973 |
| pipeline_default_policy | 0.2 [0.0, 0.5] | 99.7 | 1 | -31.3 [-34.9, -27.9] | 1.00 |  |

Comparator (chosen on the calibration split): `deterministic_enriched`.

Exploratory (not pre-registered):

| arm | WR % [95% CI] | recall % | missed | ΔWR pp [95% CI] | AUROC |
| --- | ---: | ---: | ---: | ---: | ---: |
| model[verdict_attention] | 0.8 [0.3, 1.4] | 99.3 | 2 | -30.7 [-34.3, -27.3] | 0.485 |
| pipeline[verdict_attention] | 1.3 [0.6, 2.1] | 98.0 | 6 | -30.2 [-33.9, -26.8] | 0.485 |
| pipeline[no_uncertainty] | 0.8 [0.3, 1.4] | 99.3 | 2 | -30.7 [-34.3, -27.3] | 0.485 |
| pipeline[wilson_margin] | 0.0 [0.0, 0.0] | 100.0 | 0 | -31.5 [-35.2, -28.2] | 0.485 |
| deterministic_enriched[wilson_margin] | 0.0 [0.0, 0.0] | 100.0 | 0 | -31.5 [-35.2, -28.2] | 0.971 |

Repeated random splits — fraction of repeats with test recall below target: deterministic 0.70, deterministic_enriched 0.70, escalate_all 0.00, hybrid 0.50, model 0.45, pipeline 0.55, pipeline[injection_rule] 0.55, pipeline_default_policy 0.00, siem_severity 0.00

Runtime: unenriched: p50 192 ms, p95 243 ms, 2422 tokens/alert, errors 0

### secalertbench — microsoft_microsoft-decision-1.1

Evidence class: benchmark; test alerts 999 (303 review-required); calibration 1001 (304); dedupe False; bootstrap clusters 914.

| arm | WR % [95% CI] | recall % | missed | ΔWR vs comparator, pp [95% CI] | P(Δ≤0) | AUROC |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| escalate_all | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.500 |
| siem_severity | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.500 |
| deterministic | 31.5 [28.2, 35.2] | 100.0 | 0 |  |  | 0.971 |
| deterministic_enriched | 31.5 [28.2, 35.2] | 100.0 | 0 |  |  | 0.971 |
| model | 0.9 [0.4, 1.5] | 99.0 | 3 | -30.6 [-34.3, -27.2] | 1.00 | 0.251 |
| model_enriched | n/a | | | | | |
| pipeline | 1.8 [1.0, 2.7] | 98.3 | 5 | -29.7 [-33.4, -26.1] | 1.00 | 0.251 |
| hybrid | 26.3 [23.5, 29.3] | 99.0 | 3 | -5.2 [-9.1, -1.4] | 1.00 | 0.972 |
| pipeline_default_policy | 1.6 [0.8, 2.5] | 98.7 | 4 | -29.9 [-33.5, -26.4] | 1.00 |  |

Comparator (chosen on the calibration split): `deterministic_enriched`.

Exploratory (not pre-registered):

| arm | WR % [95% CI] | recall % | missed | ΔWR pp [95% CI] | AUROC |
| --- | ---: | ---: | ---: | ---: | ---: |
| model[verdict_attention] | 2.1 [1.2, 3.1] | 98.3 | 5 | -29.4 [-33.1, -25.8] | 0.257 |
| pipeline[verdict_attention] | 1.8 [1.0, 2.7] | 98.3 | 5 | -29.7 [-33.4, -26.1] | 0.257 |
| pipeline[no_uncertainty] | 0.9 [0.4, 1.5] | 99.0 | 3 | -30.6 [-34.3, -27.2] | 0.251 |
| pipeline[wilson_margin] | 0.0 [0.0, 0.0] | 100.0 | 0 | -31.5 [-35.2, -28.2] | 0.251 |
| deterministic_enriched[wilson_margin] | 0.0 [0.0, 0.0] | 100.0 | 0 | -31.5 [-35.2, -28.2] | 0.971 |

Repeated random splits — fraction of repeats with test recall below target: deterministic 0.70, deterministic_enriched 0.70, escalate_all 0.00, hybrid 0.65, model 0.60, pipeline 0.60, pipeline[injection_rule] 0.60, pipeline_default_policy 0.65, siem_severity 0.00

Runtime: unenriched: p50 220 ms, p95 263 ms, 2778 tokens/alert, errors 0

### secalertbench — typesafe_jev-1.14

Evidence class: benchmark; test alerts 999 (303 review-required); calibration 1001 (304); dedupe False; bootstrap clusters 914.

| arm | WR % [95% CI] | recall % | missed | ΔWR vs comparator, pp [95% CI] | P(Δ≤0) | AUROC |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| escalate_all | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.500 |
| siem_severity | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.500 |
| deterministic | 31.5 [28.2, 35.2] | 100.0 | 0 |  |  | 0.971 |
| deterministic_enriched | 31.5 [28.2, 35.2] | 100.0 | 0 |  |  | 0.971 |
| model | 0.6 [0.1, 1.2] | 100.0 | 0 | -30.9 [-34.5, -27.5] | 1.00 | 0.367 |
| model_enriched | n/a | | | | | |
| pipeline | 0.4 [0.0, 0.9] | 100.0 | 0 | -31.1 [-34.7, -27.7] | 1.00 | 0.367 |
| hybrid | 3.1 [2.0, 4.4] | 98.7 | 4 | -28.4 [-32.2, -24.9] | 1.00 | 0.971 |
| pipeline_default_policy | 0.1 [0.0, 0.3] | 100.0 | 0 | -31.4 [-35.0, -28.0] | 1.00 |  |

Comparator (chosen on the calibration split): `deterministic_enriched`.

Exploratory (not pre-registered):

| arm | WR % [95% CI] | recall % | missed | ΔWR pp [95% CI] | AUROC |
| --- | ---: | ---: | ---: | ---: | ---: |
| model[verdict_attention] | 0.1 [0.0, 0.3] | 100.0 | 0 | -31.4 [-35.0, -28.0] | 0.323 |
| pipeline[verdict_attention] | 0.1 [0.0, 0.3] | 100.0 | 0 | -31.4 [-35.0, -28.0] | 0.323 |
| pipeline[no_uncertainty] | 0.6 [0.1, 1.2] | 100.0 | 0 | -30.9 [-34.5, -27.5] | 0.367 |
| pipeline[wilson_margin] | 0.0 [0.0, 0.0] | 100.0 | 0 | -31.5 [-35.2, -28.2] | 0.367 |
| deterministic_enriched[wilson_margin] | 0.0 [0.0, 0.0] | 100.0 | 0 | -31.5 [-35.2, -28.2] | 0.971 |

Repeated random splits — fraction of repeats with test recall below target: deterministic 0.70, deterministic_enriched 0.70, escalate_all 0.00, hybrid 0.70, model 0.55, pipeline 0.55, pipeline[injection_rule] 0.55, pipeline_default_policy 0.00, siem_severity 0.00

Runtime: unenriched: p50 71 ms, p95 118 ms, 3405 tokens/alert, errors 0

