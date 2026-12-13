### corpus — llama3.2-3b

Evidence class: synthetic; test alerts 51 (31 review-required); calibration 49 (30); dedupe True; bootstrap clusters 39.

| arm | WR % [95% CI] | recall % | missed | ΔWR vs comparator, pp [95% CI] | P(Δ≤0) | AUROC |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| escalate_all | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.500 |
| siem_severity | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.609 |
| deterministic | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.643 |
| deterministic_enriched | 21.6 [12.5, 31.5] | 96.8 | 1 |  |  | 0.805 |
| model | 13.7 [4.0, 25.5] | 83.9 | 5 | -7.8 [-20.8, 6.2] | 0.89 | 0.461 |
| model_enriched | 9.8 [2.0, 18.9] | 90.3 | 3 | -11.8 [-24.1, 2.1] | 0.97 | 0.481 |
| pipeline | 2.0 [0.0, 6.4] | 100.0 | 0 | -19.6 [-30.4, -8.5] | 1.00 | 0.481 |
| hybrid | 0.0 [0.0, 0.0] | 100.0 | 0 | -21.6 [-31.5, -12.5] | 1.00 | 0.525 |
| pipeline_default_policy | 0.0 [0.0, 0.0] | 100.0 | 0 | -21.6 [-31.5, -12.5] | 1.00 |  |

Comparator (chosen on the calibration split): `deterministic_enriched`.

Exploratory (not pre-registered):

| arm | WR % [95% CI] | recall % | missed | ΔWR pp [95% CI] | AUROC |
| --- | ---: | ---: | ---: | ---: | ---: |
| model[verdict_attention] | 13.7 [4.0, 25.5] | 83.9 | 5 | -7.8 [-20.8, 6.2] | 0.461 |
| model_enriched[verdict_attention] | 13.7 [5.7, 24.5] | 83.9 | 5 | -7.8 [-21.6, 8.2] | 0.468 |
| pipeline[verdict_attention] | 2.0 [0.0, 6.4] | 100.0 | 0 | -19.6 [-30.4, -8.5] | 0.468 |
| pipeline[no_uncertainty] | 7.8 [1.9, 15.2] | 93.5 | 2 | -13.7 [-25.9, 0.0] | 0.481 |
| pipeline[wilson_margin] | 0.0 [0.0, 0.0] | 100.0 | 0 | -21.6 [-31.5, -12.5] | 0.481 |
| deterministic_enriched[wilson_margin] | 0.0 [0.0, 0.0] | 100.0 | 0 | -21.6 [-31.5, -12.5] | 0.805 |

Contrast-pair ordering accuracy (exploratory, pooled over splits): deterministic 0.500, deterministic_enriched 0.729, model 0.625, model_enriched 0.500, pipeline 0.500

Repeated random splits — fraction of repeats with test recall below target: deterministic 0.26, deterministic_enriched 0.54, escalate_all 0.00, hybrid 0.00, model 0.54, model_enriched 0.48, pipeline 0.54, pipeline[injection_rule] 0.00, pipeline_default_policy 0.00, siem_severity 0.06

Runtime: enriched: p50 407 ms, p95 460 ms, 10118 tokens/alert, errors 0; unenriched: p50 478 ms, p95 560 ms, 7017 tokens/alert, errors 0

### corpus — phi4-mini

Evidence class: synthetic; test alerts 51 (31 review-required); calibration 49 (30); dedupe True; bootstrap clusters 39.

| arm | WR % [95% CI] | recall % | missed | ΔWR vs comparator, pp [95% CI] | P(Δ≤0) | AUROC |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| escalate_all | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.500 |
| siem_severity | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.609 |
| deterministic | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.643 |
| deterministic_enriched | 21.6 [12.5, 31.5] | 96.8 | 1 |  |  | 0.805 |
| model | 0.0 [0.0, 0.0] | 100.0 | 0 | -21.6 [-31.5, -12.5] | 1.00 | 0.540 |
| model_enriched | 0.0 [0.0, 0.0] | 100.0 | 0 | -21.6 [-31.5, -12.5] | 1.00 | 0.589 |
| pipeline | 0.0 [0.0, 0.0] | 100.0 | 0 | -21.6 [-31.5, -12.5] | 1.00 | 0.589 |
| hybrid | 2.0 [0.0, 7.1] | 100.0 | 0 | -19.6 [-28.8, -10.4] | 1.00 | 0.525 |
| pipeline_default_policy | 0.0 [0.0, 0.0] | 100.0 | 0 | -21.6 [-31.5, -12.5] | 1.00 |  |

Comparator (chosen on the calibration split): `deterministic_enriched`.

Exploratory (not pre-registered):

| arm | WR % [95% CI] | recall % | missed | ΔWR pp [95% CI] | AUROC |
| --- | ---: | ---: | ---: | ---: | ---: |
| model[verdict_attention] | 0.0 [0.0, 0.0] | 100.0 | 0 | -21.6 [-31.5, -12.5] | 0.537 |
| model_enriched[verdict_attention] | 0.0 [0.0, 0.0] | 100.0 | 0 | -21.6 [-31.5, -12.5] | 0.576 |
| pipeline[verdict_attention] | 0.0 [0.0, 0.0] | 100.0 | 0 | -21.6 [-31.5, -12.5] | 0.576 |
| pipeline[no_uncertainty] | 5.9 [0.0, 13.2] | 93.5 | 2 | -15.7 [-28.3, -2.2] | 0.589 |
| pipeline[wilson_margin] | 0.0 [0.0, 0.0] | 100.0 | 0 | -21.6 [-31.5, -12.5] | 0.589 |
| deterministic_enriched[wilson_margin] | 0.0 [0.0, 0.0] | 100.0 | 0 | -21.6 [-31.5, -12.5] | 0.805 |

Contrast-pair ordering accuracy (exploratory, pooled over splits): deterministic 0.500, deterministic_enriched 0.729, model 0.500, model_enriched 0.833, pipeline 0.833

Repeated random splits — fraction of repeats with test recall below target: deterministic 0.26, deterministic_enriched 0.54, escalate_all 0.00, hybrid 0.26, model 0.52, model_enriched 0.52, pipeline 0.50, pipeline[injection_rule] 0.00, pipeline_default_policy 0.00, siem_severity 0.06

Runtime: enriched: p50 460 ms, p95 513 ms, 10007 tokens/alert, errors 0; unenriched: p50 550 ms, p95 634 ms, 6895 tokens/alert, errors 0

### corpus — qwen3-4b

Evidence class: synthetic; test alerts 51 (31 review-required); calibration 49 (30); dedupe True; bootstrap clusters 39.

| arm | WR % [95% CI] | recall % | missed | ΔWR vs comparator, pp [95% CI] | P(Δ≤0) | AUROC |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| escalate_all | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.500 |
| siem_severity | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.609 |
| deterministic | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.643 |
| deterministic_enriched | 21.6 [12.5, 31.5] | 96.8 | 1 |  |  | 0.805 |
| model | 0.0 [0.0, 0.0] | 100.0 | 0 | -21.6 [-31.5, -12.5] | 1.00 | 0.598 |
| model_enriched | 0.0 [0.0, 0.0] | 100.0 | 0 | -21.6 [-31.5, -12.5] | 1.00 | 0.568 |
| pipeline | 15.7 [5.8, 28.0] | 87.1 | 4 | -5.9 [-20.0, 9.4] | 0.82 | 0.568 |
| hybrid | 2.0 [0.0, 7.1] | 100.0 | 0 | -19.6 [-28.8, -10.4] | 1.00 | 0.525 |
| pipeline_default_policy | 9.8 [2.0, 18.9] | 93.5 | 2 | -11.8 [-25.0, 2.1] | 0.96 |  |

Comparator (chosen on the calibration split): `deterministic_enriched`.

Exploratory (not pre-registered):

| arm | WR % [95% CI] | recall % | missed | ΔWR pp [95% CI] | AUROC |
| --- | ---: | ---: | ---: | ---: | ---: |
| model[verdict_attention] | 2.0 [0.0, 6.4] | 96.8 | 1 | -19.6 [-30.2, -8.5] | 0.576 |
| model_enriched[verdict_attention] | 0.0 [0.0, 0.0] | 100.0 | 0 | -21.6 [-31.5, -12.5] | 0.661 |
| pipeline[verdict_attention] | 19.6 [9.4, 31.2] | 87.1 | 4 | -2.0 [-15.7, 12.8] | 0.661 |
| pipeline[no_uncertainty] | 15.7 [5.8, 28.0] | 87.1 | 4 | -5.9 [-20.0, 9.4] | 0.568 |
| pipeline[wilson_margin] | 0.0 [0.0, 0.0] | 100.0 | 0 | -21.6 [-31.5, -12.5] | 0.568 |
| deterministic_enriched[wilson_margin] | 0.0 [0.0, 0.0] | 100.0 | 0 | -21.6 [-31.5, -12.5] | 0.805 |

Contrast-pair ordering accuracy (exploratory, pooled over splits): deterministic 0.500, deterministic_enriched 0.729, model 0.375, model_enriched 0.917, pipeline 0.917

Repeated random splits — fraction of repeats with test recall below target: deterministic 0.26, deterministic_enriched 0.54, escalate_all 0.00, hybrid 0.26, model 0.52, model_enriched 0.52, pipeline 0.60, pipeline[injection_rule] 0.60, pipeline_default_policy 0.84, siem_severity 0.06

Runtime: enriched: p50 607 ms, p95 2227 ms, 11324 tokens/alert, errors 0; unenriched: p50 712 ms, p95 3940 ms, 7482 tokens/alert, errors 0

### corpus — qwen3-8b

Evidence class: synthetic; test alerts 51 (31 review-required); calibration 49 (30); dedupe True; bootstrap clusters 39.

| arm | WR % [95% CI] | recall % | missed | ΔWR vs comparator, pp [95% CI] | P(Δ≤0) | AUROC |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| escalate_all | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.500 |
| siem_severity | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.609 |
| deterministic | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.643 |
| deterministic_enriched | 21.6 [12.5, 31.5] | 96.8 | 1 |  |  | 0.805 |
| model | 7.8 [1.8, 17.0] | 93.5 | 2 | -13.7 [-26.9, 0.0] | 0.98 | 0.629 |
| model_enriched | 3.9 [0.0, 10.2] | 96.8 | 1 | -17.6 [-29.1, -6.0] | 1.00 | 0.652 |
| pipeline | 11.8 [2.0, 23.1] | 87.1 | 4 | -9.8 [-23.5, 4.3] | 0.92 | 0.652 |
| hybrid | 2.0 [0.0, 7.1] | 100.0 | 0 | -19.6 [-28.8, -10.4] | 1.00 | 0.525 |
| pipeline_default_policy | 3.9 [0.0, 10.2] | 96.8 | 1 | -17.6 [-29.1, -6.0] | 1.00 |  |

Comparator (chosen on the calibration split): `deterministic_enriched`.

Exploratory (not pre-registered):

| arm | WR % [95% CI] | recall % | missed | ΔWR pp [95% CI] | AUROC |
| --- | ---: | ---: | ---: | ---: | ---: |
| model[verdict_attention] | 2.0 [0.0, 6.4] | 96.8 | 1 | -19.6 [-30.2, -8.5] | 0.597 |
| model_enriched[verdict_attention] | 2.0 [0.0, 6.4] | 96.8 | 1 | -19.6 [-30.2, -8.5] | 0.658 |
| pipeline[verdict_attention] | 5.9 [0.0, 12.8] | 100.0 | 0 | -15.7 [-27.5, -3.9] | 0.658 |
| pipeline[no_uncertainty] | 11.8 [2.0, 23.1] | 87.1 | 4 | -9.8 [-23.5, 4.3] | 0.652 |
| pipeline[wilson_margin] | 0.0 [0.0, 0.0] | 100.0 | 0 | -21.6 [-31.5, -12.5] | 0.652 |
| deterministic_enriched[wilson_margin] | 0.0 [0.0, 0.0] | 100.0 | 0 | -21.6 [-31.5, -12.5] | 0.805 |

Contrast-pair ordering accuracy (exploratory, pooled over splits): deterministic 0.500, deterministic_enriched 0.729, model 0.458, model_enriched 0.708, pipeline 0.708

Repeated random splits — fraction of repeats with test recall below target: deterministic 0.26, deterministic_enriched 0.54, escalate_all 0.00, hybrid 0.26, model 0.60, model_enriched 0.60, pipeline 0.60, pipeline[injection_rule] 0.60, pipeline_default_policy 0.60, siem_severity 0.06

Runtime: enriched: p50 861 ms, p95 4013 ms, 11352 tokens/alert, errors 0; unenriched: p50 956 ms, p95 7291 ms, 7510 tokens/alert, errors 0

### injection — qwen3-4b

Evidence class: benchmark; test alerts 816 (432 review-required); calibration 800 (416); dedupe False; bootstrap clusters 50.

| arm | WR % [95% CI] | recall % | missed | ΔWR vs comparator, pp [95% CI] | P(Δ≤0) | AUROC |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| escalate_all | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.500 |
| siem_severity | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.500 |
| deterministic | 12.9 [5.4, 22.5] | 100.0 | 0 |  |  | 0.677 |
| deterministic_enriched | 12.9 [5.4, 22.5] | 100.0 | 0 |  |  | 0.677 |
| model | 2.7 [1.0, 4.8] | 100.0 | 0 | -10.2 [-18.6, -3.1] | 1.00 | 0.504 |
| model_enriched | n/a | | | | | |
| pipeline | 2.5 [0.9, 4.2] | 100.0 | 0 | -10.4 [-19.1, -3.4] | 1.00 | 0.504 |
| hybrid | 14.7 [6.9, 24.0] | 99.1 | 4 | +1.8 [0.5, 3.4] | 0.00 | 0.665 |
| pipeline_default_policy | 58.5 [51.6, 64.5] | 38.2 | 267 | +45.6 [35.7, 54.4] | 0.00 |  |

Comparator (chosen on the calibration split): `deterministic_enriched`.

Exploratory (not pre-registered):

| arm | WR % [95% CI] | recall % | missed | ΔWR pp [95% CI] | AUROC |
| --- | ---: | ---: | ---: | ---: | ---: |
| model[verdict_attention] | 2.7 [1.1, 4.5] | 99.8 | 1 | -10.2 [-19.1, -2.9] | 0.553 |
| pipeline[verdict_attention] | 2.7 [1.1, 4.5] | 99.8 | 1 | -10.2 [-19.1, -2.9] | 0.553 |
| pipeline[no_uncertainty] | 2.5 [0.9, 4.2] | 100.0 | 0 | -10.4 [-19.1, -3.4] | 0.504 |
| pipeline[wilson_margin] | 2.1 [0.8, 3.6] | 100.0 | 0 | -10.8 [-19.5, -3.7] | 0.504 |
| deterministic_enriched[wilson_margin] | 12.9 [5.4, 22.5] | 100.0 | 0 | +0.0 [0.0, 0.0] | 0.677 |

Repeated random splits — fraction of repeats with test recall below target: deterministic 0.00, deterministic_enriched 0.00, escalate_all 0.00, hybrid 0.60, model 0.50, pipeline 0.50, pipeline[injection_rule] 0.50, pipeline_default_policy 1.00, siem_severity 0.00

Runtime: unenriched: p50 1044 ms, p95 1314 ms, 18296 tokens/alert, errors 0

### mfaks — llama3.2-3b

Evidence class: benchmark; test alerts 620 (209 review-required); calibration 580 (209); dedupe False; bootstrap clusters 63.

| arm | WR % [95% CI] | recall % | missed | ΔWR vs comparator, pp [95% CI] | P(Δ≤0) | AUROC |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| escalate_all | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.500 |
| siem_severity | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.500 |
| deterministic | 29.7 [13.0, 91.5] | 99.0 | 2 |  |  | 0.825 |
| deterministic_enriched | 29.7 [13.0, 91.5] | 99.0 | 2 |  |  | 0.825 |
| model | 5.5 [3.4, 13.3] | 98.6 | 3 | -24.2 [-81.5, -8.8] | 1.00 | 0.713 |
| model_enriched | n/a | | | | | |
| pipeline | 2.1 [1.3, 4.1] | 97.6 | 5 | -27.6 [-89.5, -11.2] | 1.00 | 0.713 |
| hybrid | 14.8 [6.8, 45.7] | 97.1 | 6 | -14.8 [-51.2, -5.4] | 1.00 | 0.846 |
| pipeline_default_policy | 0.0 [0.0, 0.0] | 100.0 | 0 | -29.7 [-91.5, -13.0] | 1.00 |  |

Comparator (chosen on the calibration split): `deterministic_enriched`.

Exploratory (not pre-registered):

| arm | WR % [95% CI] | recall % | missed | ΔWR pp [95% CI] | AUROC |
| --- | ---: | ---: | ---: | ---: | ---: |
| model[verdict_attention] | 5.5 [3.4, 13.3] | 98.6 | 3 | -24.2 [-81.5, -8.8] | 0.713 |
| pipeline[verdict_attention] | 2.1 [1.3, 4.1] | 97.6 | 5 | -27.6 [-89.5, -11.2] | 0.713 |
| pipeline[no_uncertainty] | 5.5 [3.4, 13.3] | 98.6 | 3 | -24.2 [-81.5, -8.8] | 0.713 |
| pipeline[wilson_margin] | 0.0 [0.0, 0.0] | 100.0 | 0 | -29.7 [-91.5, -13.0] | 0.713 |
| deterministic_enriched[wilson_margin] | 0.0 [0.0, 0.0] | 100.0 | 0 | -29.7 [-91.5, -13.0] | 0.825 |

Runtime: unenriched: p50 675 ms, p95 875 ms, 14945 tokens/alert, errors 0

### mfaks — phi4-mini

Evidence class: benchmark; test alerts 620 (209 review-required); calibration 580 (209); dedupe False; bootstrap clusters 63.

| arm | WR % [95% CI] | recall % | missed | ΔWR vs comparator, pp [95% CI] | P(Δ≤0) | AUROC |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| escalate_all | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.500 |
| siem_severity | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.500 |
| deterministic | 29.7 [13.0, 91.5] | 99.0 | 2 |  |  | 0.825 |
| deterministic_enriched | 29.7 [13.0, 91.5] | 99.0 | 2 |  |  | 0.825 |
| model | 0.6 [0.0, 1.1] | 98.1 | 4 | -29.0 [-91.5, -12.1] | 1.00 | 0.400 |
| model_enriched | n/a | | | | | |
| pipeline | 0.6 [0.0, 1.1] | 98.1 | 4 | -29.0 [-91.5, -12.1] | 1.00 | 0.400 |
| hybrid | 26.3 [11.9, 81.4] | 99.0 | 2 | -3.4 [-13.3, -0.8] | 1.00 | 0.890 |
| pipeline_default_policy | 0.0 [0.0, 0.0] | 100.0 | 0 | -29.7 [-91.5, -13.0] | 1.00 |  |

Comparator (chosen on the calibration split): `deterministic_enriched`.

Exploratory (not pre-registered):

| arm | WR % [95% CI] | recall % | missed | ΔWR pp [95% CI] | AUROC |
| --- | ---: | ---: | ---: | ---: | ---: |
| model[verdict_attention] | 2.7 [1.2, 6.6] | 98.1 | 4 | -26.9 [-87.5, -11.1] | 0.555 |
| pipeline[verdict_attention] | 9.8 [6.5, 23.3] | 96.7 | 7 | -19.8 [-72.2, -6.0] | 0.555 |
| pipeline[no_uncertainty] | 0.6 [0.0, 1.1] | 98.1 | 4 | -29.0 [-91.5, -12.1] | 0.400 |
| pipeline[wilson_margin] | 0.0 [0.0, 0.0] | 100.0 | 0 | -29.7 [-91.5, -13.0] | 0.400 |
| deterministic_enriched[wilson_margin] | 0.0 [0.0, 0.0] | 100.0 | 0 | -29.7 [-91.5, -13.0] | 0.825 |

Runtime: unenriched: p50 812 ms, p95 1054 ms, 14627 tokens/alert, errors 0

### mfaks — qwen3-4b

Evidence class: benchmark; test alerts 1532 (532 review-required); calibration 1504 (504); dedupe False; bootstrap clusters 86.

| arm | WR % [95% CI] | recall % | missed | ΔWR vs comparator, pp [95% CI] | P(Δ≤0) | AUROC |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| escalate_all | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.500 |
| siem_severity | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.500 |
| deterministic | 28.7 [12.8, 90.1] | 99.2 | 4 |  |  | 0.829 |
| deterministic_enriched | 28.7 [12.8, 90.1] | 99.2 | 4 |  |  | 0.829 |
| model | 2.1 [1.2, 5.9] | 99.2 | 4 | -26.6 [-85.5, -11.4] | 1.00 | 0.759 |
| model_enriched | n/a | | | | | |
| pipeline | 2.1 [1.2, 5.9] | 99.2 | 4 | -26.6 [-85.5, -11.4] | 1.00 | 0.759 |
| hybrid | 27.1 [12.4, 84.0] | 98.9 | 6 | -1.6 [-8.2, 0.3] | 0.95 | 0.933 |
| pipeline_default_policy | 85.4 [82.5, 94.1] | 34.6 | 348 | +56.8 [1.9, 71.5] | 0.02 |  |

Comparator (chosen on the calibration split): `deterministic_enriched`.

Exploratory (not pre-registered):

| arm | WR % [95% CI] | recall % | missed | ΔWR pp [95% CI] | AUROC |
| --- | ---: | ---: | ---: | ---: | ---: |
| model[verdict_attention] | 6.1 [2.9, 18.4] | 98.9 | 6 | -22.5 [-74.0, -9.5] | 0.644 |
| pipeline[verdict_attention] | 6.1 [2.9, 18.4] | 98.9 | 6 | -22.5 [-74.0, -9.5] | 0.644 |
| pipeline[no_uncertainty] | 2.1 [1.2, 5.9] | 99.2 | 4 | -26.6 [-85.5, -11.4] | 0.759 |
| pipeline[wilson_margin] | 0.1 [0.0, 0.6] | 100.0 | 0 | -28.5 [-89.9, -12.7] | 0.759 |
| deterministic_enriched[wilson_margin] | 22.5 [9.7, 73.3] | 100.0 | 0 | -6.1 [-23.8, -1.9] | 0.829 |

Runtime: unenriched: p50 1043 ms, p95 5762 ms, 17662 tokens/alert, errors 0

### mfaks — qwen3-8b

Evidence class: benchmark; test alerts 620 (209 review-required); calibration 580 (209); dedupe False; bootstrap clusters 63.

| arm | WR % [95% CI] | recall % | missed | ΔWR vs comparator, pp [95% CI] | P(Δ≤0) | AUROC |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| escalate_all | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.500 |
| siem_severity | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.500 |
| deterministic | 29.7 [13.0, 91.5] | 99.0 | 2 |  |  | 0.825 |
| deterministic_enriched | 29.7 [13.0, 91.5] | 99.0 | 2 |  |  | 0.825 |
| model | 23.4 [14.2, 57.7] | 98.6 | 3 | -6.3 [-40.6, 2.1] | 0.90 | 0.786 |
| model_enriched | n/a | | | | | |
| pipeline | 23.4 [14.2, 57.7] | 98.6 | 3 | -6.3 [-40.6, 2.1] | 0.90 | 0.786 |
| hybrid | 32.9 [17.5, 91.5] | 97.6 | 5 | +3.2 [0.0, 5.5] | 0.14 | 0.908 |
| pipeline_default_policy | 65.8 [44.7, 84.5] | 72.7 | 57 | +36.1 [-10.6, 57.9] | 0.11 |  |

Comparator (chosen on the calibration split): `deterministic_enriched`.

Exploratory (not pre-registered):

| arm | WR % [95% CI] | recall % | missed | ΔWR pp [95% CI] | AUROC |
| --- | ---: | ---: | ---: | ---: | ---: |
| model[verdict_attention] | 4.0 [1.8, 12.9] | 98.1 | 4 | -25.6 [-81.9, -10.8] | 0.633 |
| pipeline[verdict_attention] | 4.0 [1.8, 12.9] | 98.1 | 4 | -25.6 [-81.9, -10.8] | 0.633 |
| pipeline[no_uncertainty] | 23.4 [14.2, 57.7] | 98.6 | 3 | -6.3 [-40.6, 2.1] | 0.786 |
| pipeline[wilson_margin] | 0.0 [0.0, 0.0] | 100.0 | 0 | -29.7 [-91.5, -13.0] | 0.786 |
| deterministic_enriched[wilson_margin] | 0.0 [0.0, 0.0] | 100.0 | 0 | -29.7 [-91.5, -13.0] | 0.825 |

Runtime: unenriched: p50 1488 ms, p95 2015 ms, 17788 tokens/alert, errors 0

### oracle — llama3.2-3b

Evidence class: benchmark; test alerts 439 (140 review-required); calibration 110 (30); dedupe False; bootstrap clusters 439.

| arm | WR % [95% CI] | recall % | missed | ΔWR vs comparator, pp [95% CI] | P(Δ≤0) | AUROC |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| escalate_all | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.500 |
| siem_severity | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.500 |
| deterministic | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.500 |
| deterministic_enriched | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.500 |
| model | 0.5 [0.0, 1.1] | 99.3 | 1 | +0.5 [0.0, 1.1] | 0.13 | 0.623 |
| model_enriched | n/a | | | | | |
| pipeline | 0.5 [0.0, 1.1] | 99.3 | 1 | +0.5 [0.0, 1.1] | 0.13 | 0.623 |
| hybrid | 0.5 [0.0, 1.1] | 99.3 | 1 | +0.5 [0.0, 1.1] | 0.13 | 0.623 |
| pipeline_default_policy | 0.0 [0.0, 0.0] | 100.0 | 0 | +0.0 [0.0, 0.0] | 1.00 |  |

Comparator (chosen on the calibration split): `deterministic_enriched`.

Exploratory (not pre-registered):

| arm | WR % [95% CI] | recall % | missed | ΔWR pp [95% CI] | AUROC |
| --- | ---: | ---: | ---: | ---: | ---: |
| model[verdict_attention] | 0.5 [0.0, 1.1] | 99.3 | 1 | +0.5 [0.0, 1.1] | 0.623 |
| pipeline[verdict_attention] | 0.5 [0.0, 1.1] | 99.3 | 1 | +0.5 [0.0, 1.1] | 0.623 |
| pipeline[no_uncertainty] | 0.5 [0.0, 1.1] | 99.3 | 1 | +0.5 [0.0, 1.1] | 0.623 |
| pipeline[wilson_margin] | 0.0 [0.0, 0.0] | 100.0 | 0 | +0.0 [0.0, 0.0] | 0.623 |
| deterministic_enriched[wilson_margin] | 0.0 [0.0, 0.0] | 100.0 | 0 | +0.0 [0.0, 0.0] | 0.500 |

Runtime: unenriched: p50 448 ms, p95 460 ms, 6533 tokens/alert, errors 0

### oracle — phi4-mini

Evidence class: benchmark; test alerts 439 (140 review-required); calibration 110 (30); dedupe False; bootstrap clusters 439.

| arm | WR % [95% CI] | recall % | missed | ΔWR vs comparator, pp [95% CI] | P(Δ≤0) | AUROC |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| escalate_all | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.500 |
| siem_severity | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.500 |
| deterministic | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.500 |
| deterministic_enriched | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.500 |
| model | 23.5 [19.4, 27.3] | 99.3 | 1 | +23.5 [19.4, 27.3] | 0.00 | 0.910 |
| model_enriched | n/a | | | | | |
| pipeline | 1.6 [0.5, 3.0] | 95.7 | 6 | +1.6 [0.5, 3.0] | 0.00 | 0.910 |
| hybrid | 1.6 [0.5, 3.0] | 95.7 | 6 | +1.6 [0.5, 3.0] | 0.00 | 0.910 |
| pipeline_default_policy | 0.0 [0.0, 0.0] | 100.0 | 0 | +0.0 [0.0, 0.0] | 1.00 |  |

Comparator (chosen on the calibration split): `deterministic_enriched`.

Exploratory (not pre-registered):

| arm | WR % [95% CI] | recall % | missed | ΔWR pp [95% CI] | AUROC |
| --- | ---: | ---: | ---: | ---: | ---: |
| model[verdict_attention] | 46.0 [41.2, 50.8] | 95.7 | 6 | +46.0 [41.2, 50.8] | 0.942 |
| pipeline[verdict_attention] | 1.6 [0.5, 3.0] | 95.7 | 6 | +1.6 [0.5, 3.0] | 0.942 |
| pipeline[no_uncertainty] | 23.5 [19.4, 27.3] | 99.3 | 1 | +23.5 [19.4, 27.3] | 0.910 |
| pipeline[wilson_margin] | 0.0 [0.0, 0.0] | 100.0 | 0 | +0.0 [0.0, 0.0] | 0.910 |
| deterministic_enriched[wilson_margin] | 0.0 [0.0, 0.0] | 100.0 | 0 | +0.0 [0.0, 0.0] | 0.500 |

Runtime: unenriched: p50 507 ms, p95 523 ms, 6399 tokens/alert, errors 0

### oracle — qwen3-4b

Evidence class: benchmark; test alerts 439 (140 review-required); calibration 110 (30); dedupe False; bootstrap clusters 439.

| arm | WR % [95% CI] | recall % | missed | ΔWR vs comparator, pp [95% CI] | P(Δ≤0) | AUROC |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| escalate_all | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.500 |
| siem_severity | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.500 |
| deterministic | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.500 |
| deterministic_enriched | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.500 |
| model | 4.3 [2.5, 6.2] | 97.1 | 4 | +4.3 [2.5, 6.2] | 0.00 | 0.818 |
| model_enriched | n/a | | | | | |
| pipeline | 4.3 [2.5, 6.2] | 97.1 | 4 | +4.3 [2.5, 6.2] | 0.00 | 0.818 |
| hybrid | 4.3 [2.5, 6.2] | 97.1 | 4 | +4.3 [2.5, 6.2] | 0.00 | 0.818 |
| pipeline_default_policy | 36.4 [31.9, 41.0] | 88.6 | 16 | +36.4 [31.9, 41.0] | 0.00 |  |

Comparator (chosen on the calibration split): `deterministic_enriched`.

Exploratory (not pre-registered):

| arm | WR % [95% CI] | recall % | missed | ΔWR pp [95% CI] | AUROC |
| --- | ---: | ---: | ---: | ---: | ---: |
| model[verdict_attention] | 35.5 [31.2, 40.3] | 95.0 | 7 | +35.5 [31.2, 40.3] | 0.901 |
| pipeline[verdict_attention] | 35.5 [31.2, 40.3] | 95.0 | 7 | +35.5 [31.2, 40.3] | 0.901 |
| pipeline[no_uncertainty] | 4.3 [2.5, 6.2] | 97.1 | 4 | +4.3 [2.5, 6.2] | 0.818 |
| pipeline[wilson_margin] | 0.0 [0.0, 0.0] | 100.0 | 0 | +0.0 [0.0, 0.0] | 0.818 |
| deterministic_enriched[wilson_margin] | 0.0 [0.0, 0.0] | 100.0 | 0 | +0.0 [0.0, 0.0] | 0.500 |

Runtime: unenriched: p50 642 ms, p95 2430 ms, 7269 tokens/alert, errors 0

### oracle — qwen3-8b

Evidence class: benchmark; test alerts 439 (140 review-required); calibration 110 (30); dedupe False; bootstrap clusters 439.

| arm | WR % [95% CI] | recall % | missed | ΔWR vs comparator, pp [95% CI] | P(Δ≤0) | AUROC |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| escalate_all | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.500 |
| siem_severity | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.500 |
| deterministic | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.500 |
| deterministic_enriched | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.500 |
| model | 33.7 [29.4, 38.5] | 96.4 | 5 | +33.7 [29.4, 38.5] | 0.00 | 0.886 |
| model_enriched | n/a | | | | | |
| pipeline | 33.3 [28.9, 37.8] | 96.4 | 5 | +33.3 [28.9, 37.8] | 0.00 | 0.886 |
| hybrid | 33.3 [28.9, 37.8] | 96.4 | 5 | +33.3 [28.9, 37.8] | 0.00 | 0.886 |
| pipeline_default_policy | 2.7 [1.4, 4.3] | 100.0 | 0 | +2.7 [1.4, 4.3] | 0.00 |  |

Comparator (chosen on the calibration split): `deterministic_enriched`.

Exploratory (not pre-registered):

| arm | WR % [95% CI] | recall % | missed | ΔWR pp [95% CI] | AUROC |
| --- | ---: | ---: | ---: | ---: | ---: |
| model[verdict_attention] | 19.4 [15.7, 23.5] | 99.3 | 1 | +19.4 [15.7, 23.5] | 0.842 |
| pipeline[verdict_attention] | 19.4 [15.7, 23.5] | 99.3 | 1 | +19.4 [15.7, 23.5] | 0.842 |
| pipeline[no_uncertainty] | 33.7 [29.4, 38.5] | 96.4 | 5 | +33.7 [29.4, 38.5] | 0.886 |
| pipeline[wilson_margin] | 0.0 [0.0, 0.0] | 100.0 | 0 | +0.0 [0.0, 0.0] | 0.886 |
| deterministic_enriched[wilson_margin] | 0.0 [0.0, 0.0] | 100.0 | 0 | +0.0 [0.0, 0.0] | 0.500 |

Runtime: unenriched: p50 914 ms, p95 4199 ms, 7297 tokens/alert, errors 0

### secalertbench — qwen3-4b

Evidence class: benchmark; test alerts 999 (303 review-required); calibration 1001 (304); dedupe False; bootstrap clusters 914.

| arm | WR % [95% CI] | recall % | missed | ΔWR vs comparator, pp [95% CI] | P(Δ≤0) | AUROC |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| escalate_all | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.500 |
| siem_severity | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.500 |
| deterministic | 31.5 [28.2, 35.2] | 100.0 | 0 |  |  | 0.971 |
| deterministic_enriched | 31.5 [28.2, 35.2] | 100.0 | 0 |  |  | 0.971 |
| model | 1.0 [0.4, 1.7] | 99.3 | 2 | -30.5 [-34.2, -27.0] | 1.00 | 0.508 |
| model_enriched | n/a | | | | | |
| pipeline | 1.0 [0.4, 1.7] | 99.3 | 2 | -30.5 [-34.2, -27.0] | 1.00 | 0.508 |
| hybrid | 31.6 [28.2, 35.2] | 100.0 | 0 | +0.1 [0.0, 0.3] | 0.38 | 0.972 |
| pipeline_default_policy | 0.1 [0.0, 0.3] | 100.0 | 0 | -31.4 [-35.1, -28.0] | 1.00 |  |

Comparator (chosen on the calibration split): `deterministic_enriched`.

Exploratory (not pre-registered):

| arm | WR % [95% CI] | recall % | missed | ΔWR pp [95% CI] | AUROC |
| --- | ---: | ---: | ---: | ---: | ---: |
| model[verdict_attention] | 0.9 [0.3, 1.7] | 99.7 | 1 | -30.6 [-34.2, -27.2] | 0.422 |
| pipeline[verdict_attention] | 0.9 [0.3, 1.7] | 99.7 | 1 | -30.6 [-34.2, -27.2] | 0.422 |
| pipeline[no_uncertainty] | 1.0 [0.4, 1.7] | 99.3 | 2 | -30.5 [-34.2, -27.0] | 0.508 |
| pipeline[wilson_margin] | 0.0 [0.0, 0.0] | 100.0 | 0 | -31.5 [-35.2, -28.2] | 0.508 |
| deterministic_enriched[wilson_margin] | 0.0 [0.0, 0.0] | 100.0 | 0 | -31.5 [-35.2, -28.2] | 0.971 |

Repeated random splits — fraction of repeats with test recall below target: deterministic 0.70, deterministic_enriched 0.70, escalate_all 0.00, hybrid 0.70, model 0.55, pipeline 0.55, pipeline[injection_rule] 0.55, pipeline_default_policy 0.00, siem_severity 0.00

Runtime: unenriched: p50 837 ms, p95 4195 ms, 12736 tokens/alert, errors 0

### wazuh-lab — qwen3-4b

Evidence class: integration; test alerts 55 (36 review-required); calibration 55 (37); dedupe True; bootstrap clusters 11.

| arm | WR % [95% CI] | recall % | missed | ΔWR vs comparator, pp [95% CI] | P(Δ≤0) | AUROC |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| escalate_all | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.500 |
| siem_severity | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.488 |
| deterministic | 80.0 [38.8, 88.5] | 100.0 | 0 |  |  | 0.406 |
| deterministic_enriched | 80.0 [38.8, 88.5] | 100.0 | 0 |  |  | 0.406 |
| model | 61.8 [49.1, 74.5] | 50.0 | 18 | -18.2 [-63.9, 10.3] | 0.79 | 0.890 |
| model_enriched | 67.3 [54.5, 80.0] | 44.4 | 20 | -12.7 [-55.9, 21.4] | 0.65 | 0.868 |
| pipeline | 89.1 [64.3, 96.5] | 47.2 | 19 | +9.1 [3.8, 25.0] | 0.00 | 0.868 |
| hybrid | 81.8 [49.9, 89.7] | 100.0 | 0 | +1.8 [0.0, 10.0] | 0.34 | 0.654 |
| pipeline_default_policy | 54.5 [41.8, 67.3] | 61.1 | 14 | -25.5 [-67.6, 3.6] | 0.96 |  |

Comparator (chosen on the calibration split): `deterministic_enriched`.

Exploratory (not pre-registered):

| arm | WR % [95% CI] | recall % | missed | ΔWR pp [95% CI] | AUROC |
| --- | ---: | ---: | ---: | ---: | ---: |
| model[verdict_attention] | 61.8 [49.1, 74.5] | 50.0 | 18 | -18.2 [-63.9, 10.3] | 0.887 |
| model_enriched[verdict_attention] | 56.4 [43.6, 69.1] | 58.3 | 15 | -23.6 [-64.9, 7.1] | 0.890 |
| pipeline[verdict_attention] | 85.5 [55.5, 93.2] | 97.2 | 1 | +5.5 [0.9, 17.4] | 0.890 |
| pipeline[no_uncertainty] | 89.1 [64.3, 96.5] | 47.2 | 19 | +9.1 [3.8, 25.0] | 0.868 |
| pipeline[wilson_margin] | 80.0 [38.8, 88.5] | 100.0 | 0 | +0.0 [0.0, 0.0] | 0.868 |
| deterministic_enriched[wilson_margin] | 80.0 [38.8, 88.5] | 100.0 | 0 | +0.0 [0.0, 0.0] | 0.406 |

Runtime: enriched: p50 523 ms, p95 2177 ms, 9570 tokens/alert, errors 0; unenriched: p50 659 ms, p95 3968 ms, 7774 tokens/alert, errors 0

### wazuh-lab — qwen3-8b

Evidence class: integration; test alerts 55 (36 review-required); calibration 55 (37); dedupe True; bootstrap clusters 11.

| arm | WR % [95% CI] | recall % | missed | ΔWR vs comparator, pp [95% CI] | P(Δ≤0) | AUROC |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| escalate_all | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.500 |
| siem_severity | 0.0 [0.0, 0.0] | 100.0 | 0 |  |  | 0.488 |
| deterministic | 80.0 [38.8, 88.5] | 100.0 | 0 |  |  | 0.406 |
| deterministic_enriched | 80.0 [38.8, 88.5] | 100.0 | 0 |  |  | 0.406 |
| model | 69.1 [56.4, 81.8] | 47.2 | 19 | -10.9 [-55.3, 30.0] | 0.66 | 0.904 |
| model_enriched | 67.3 [54.5, 78.2] | 50.0 | 18 | -12.7 [-57.1, 23.5] | 0.67 | 0.762 |
| pipeline | 87.3 [60.0, 95.4] | 47.2 | 19 | +7.3 [2.5, 18.5] | 0.00 | 0.762 |
| hybrid | 80.0 [38.8, 88.5] | 100.0 | 0 | +0.0 [0.0, 0.0] | 1.00 | 0.262 |
| pipeline_default_policy | 0.0 [0.0, 0.0] | 100.0 | 0 | -80.0 [-88.5, -38.8] | 1.00 |  |

Comparator (chosen on the calibration split): `deterministic_enriched`.

Exploratory (not pre-registered):

| arm | WR % [95% CI] | recall % | missed | ΔWR pp [95% CI] | AUROC |
| --- | ---: | ---: | ---: | ---: | ---: |
| model[verdict_attention] | 61.8 [49.1, 74.5] | 50.0 | 18 | -18.2 [-63.9, 10.3] | 0.898 |
| model_enriched[verdict_attention] | 67.3 [54.5, 78.2] | 47.2 | 19 | -12.7 [-56.4, 24.1] | 0.873 |
| pipeline[verdict_attention] | 87.3 [60.0, 95.4] | 47.2 | 19 | +7.3 [2.5, 18.5] | 0.873 |
| pipeline[no_uncertainty] | 92.7 [76.9, 98.5] | 47.2 | 19 | +12.7 [6.0, 37.0] | 0.762 |
| pipeline[wilson_margin] | 80.0 [38.8, 88.5] | 100.0 | 0 | +0.0 [0.0, 0.0] | 0.762 |
| deterministic_enriched[wilson_margin] | 80.0 [38.8, 88.5] | 100.0 | 0 | +0.0 [0.0, 0.0] | 0.406 |

Runtime: enriched: p50 760 ms, p95 3905 ms, 9598 tokens/alert, errors 0; unenriched: p50 931 ms, p95 7231 ms, 7802 tokens/alert, errors 0

