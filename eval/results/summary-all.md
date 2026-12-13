# Combined evaluation results

## corpus

| Suite | Model | Test alerts / review-required | Comparator (WR %, recall %) | Pipeline WR % [95% CI] | Pipeline recall % (missed) | ΔWR pp [95% CI] | Hybrid WR % | Hybrid ΔWR pp [95% CI] | Model AUROC | Comparator AUROC | Run cost USD | Models observed |
| --- | --- | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| hosted | liquid_d1.2 | 51 / 31 | deterministic_enriched (21.6%, 96.8%) | 33.3 [22.6, 43.4] | 96.8 (1) | +11.8 [0.0, 23.5] | 2.0 | -19.6 [-28.8, -10.4] | 0.615 | 0.805 | $0.008686 | openrouter/liquid/d1.2@liquid/d1.2-20261116 |
| hosted | microsoft_microsoft-decision-1.1 | 51 / 31 | deterministic_enriched (21.6%, 96.8%) | 35.3 [25.0, 45.3] | 96.8 (1) | +13.7 [2.0, 25.9] | 2.0 | -19.6 [-28.8, -10.4] | 0.697 | 0.805 | $0.020750 | openrouter/microsoft/microsoft-decision-1.1@microsoft/microsoft-decision-1.1-20261117 |
| hosted | perplexity_pplx-decider-flash-v1.3_free | 51 / 31 | deterministic_enriched (21.6%, 96.8%) | 19.6 [9.8, 30.4] | 93.5 (2) | -2.0 [-17.0, 13.7] | 0.0 | -21.6 [-31.5, -12.5] | 0.621 | 0.805 | $0.000000 | openrouter/perplexity/pplx-decider-flash-v1.3:free@perplexity/pplx-decider-flash-v1.3-20261112 |
| hosted | typesafe_jev-1.14 | 51 / 31 | deterministic_enriched (21.6%, 96.8%) | 37.3 [24.5, 50.0] | 83.9 (5) | +15.7 [0.0, 31.4] | 2.0 | -19.6 [-28.8, -10.4] | 0.648 | 0.805 | $0.023379 | openrouter/typesafe/jev-1.14@typesafe/jev-1.14-20261014 |
| local | llama3.2-3b | 51 / 31 | deterministic_enriched (21.6%, 96.8%) | 2.0 [0.0, 6.4] | 100.0 (0) | -19.6 [-30.4, -8.5] | 0.0 | -21.6 [-31.5, -12.5] | 0.461 | 0.805 | $0.000000 | logprob/llama3.2-3b@llama3.2-3b |
| local | phi4-mini | 51 / 31 | deterministic_enriched (21.6%, 96.8%) | 0.0 [0.0, 0.0] | 100.0 (0) | -21.6 [-31.5, -12.5] | 2.0 | -19.6 [-28.8, -10.4] | 0.540 | 0.805 | $0.000000 | logprob/phi4-mini@phi4-mini |
| local | qwen3-4b | 51 / 31 | deterministic_enriched (21.6%, 96.8%) | 15.7 [5.8, 28.0] | 87.1 (4) | -5.9 [-20.0, 9.4] | 2.0 | -19.6 [-28.8, -10.4] | 0.598 | 0.805 | $0.000000 | logprob/qwen3-4b@qwen3-4b |
| local | qwen3-8b | 51 / 31 | deterministic_enriched (21.6%, 96.8%) | 11.8 [2.0, 23.1] | 87.1 (4) | -9.8 [-23.5, 4.3] | 2.0 | -19.6 [-28.8, -10.4] | 0.629 | 0.805 | $0.000000 | logprob/qwen3-8b@qwen3-8b |

## oracle

| Suite | Model | Test alerts / review-required | Comparator (WR %, recall %) | Pipeline WR % [95% CI] | Pipeline recall % (missed) | ΔWR pp [95% CI] | Hybrid WR % | Hybrid ΔWR pp [95% CI] | Model AUROC | Comparator AUROC | Run cost USD | Models observed |
| --- | --- | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| hosted | liquid_d1.2 | 439 / 140 | deterministic_enriched (0.0%, 100.0%) | 0.5 [0.0, 1.1] | 100.0 (0) | +0.5 [0.0, 1.1] | 0.5 | +0.5 [0.0, 1.1] | 0.907 | 0.500 | $0.018417 | openrouter/liquid/d1.2@liquid/d1.2-20261116 |
| hosted | microsoft_microsoft-decision-1.1 | 439 / 140 | deterministic_enriched (0.0%, 100.0%) | 0.5 [0.0, 1.1] | 100.0 (0) | +0.5 [0.0, 1.1] | 0.5 | +0.5 [0.0, 1.1] | 0.977 | 0.500 | $0.043679 | openrouter/microsoft/microsoft-decision-1.1@microsoft/microsoft-decision-1.1-20261117 |
| hosted | typesafe_jev-1.14 | 439 / 140 | deterministic_enriched (0.0%, 100.0%) | 0.0 [0.0, 0.0] | 100.0 (0) | +0.0 [0.0, 0.0] | 0.0 | +0.0 [0.0, 0.0] | 0.572 | 0.500 | $0.052267 | openrouter/typesafe/jev-1.14@typesafe/jev-1.14-20261014 |
| local | llama3.2-3b | 439 / 140 | deterministic_enriched (0.0%, 100.0%) | 0.5 [0.0, 1.1] | 99.3 (1) | +0.5 [0.0, 1.1] | 0.5 | +0.5 [0.0, 1.1] | 0.623 | 0.500 | $0.000000 | logprob/llama3.2-3b@llama3.2-3b |
| local | phi4-mini | 439 / 140 | deterministic_enriched (0.0%, 100.0%) | 1.6 [0.5, 3.0] | 95.7 (6) | +1.6 [0.5, 3.0] | 1.6 | +1.6 [0.5, 3.0] | 0.910 | 0.500 | $0.000000 | logprob/phi4-mini@phi4-mini |
| local | qwen3-4b | 439 / 140 | deterministic_enriched (0.0%, 100.0%) | 4.3 [2.5, 6.2] | 97.1 (4) | +4.3 [2.5, 6.2] | 4.3 | +4.3 [2.5, 6.2] | 0.818 | 0.500 | $0.000000 | logprob/qwen3-4b@qwen3-4b |
| local | qwen3-8b | 439 / 140 | deterministic_enriched (0.0%, 100.0%) | 33.3 [28.9, 37.8] | 96.4 (5) | +33.3 [28.9, 37.8] | 33.3 | +33.3 [28.9, 37.8] | 0.886 | 0.500 | $0.000000 | logprob/qwen3-8b@qwen3-8b |

## mfaks

| Suite | Model | Test alerts / review-required | Comparator (WR %, recall %) | Pipeline WR % [95% CI] | Pipeline recall % (missed) | ΔWR pp [95% CI] | Hybrid WR % | Hybrid ΔWR pp [95% CI] | Model AUROC | Comparator AUROC | Run cost USD | Models observed |
| --- | --- | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| hosted | liquid_d1.2 | 1532 / 532 | deterministic_enriched (28.7%, 99.2%) | 8.9 [2.4, 13.1] | 98.5 (8) | -19.8 [-82.4, -1.7] | 8.9 | -19.7 [-82.4, -1.6] | 0.917 | 0.829 | $0.185187 | openrouter/liquid/d1.2@liquid/d1.2-20261116 |
| hosted | typesafe_jev-1.14 | 1532 / 532 | deterministic_enriched (28.7%, 99.2%) | 14.0 [8.7, 35.7] | 99.1 (5) | -14.6 [-59.9, -2.9] | 15.8 | -12.9 [-54.6, -1.9] | 0.881 | 0.829 | $0.494716 | openrouter/typesafe/jev-1.14@typesafe/jev-1.14-20261014 |
| local | llama3.2-3b | 620 / 209 | deterministic_enriched (29.7%, 99.0%) | 2.1 [1.3, 4.1] | 97.6 (5) | -27.6 [-89.5, -11.2] | 14.8 | -14.8 [-51.2, -5.4] | 0.713 | 0.825 | $0.000000 | logprob/llama3.2-3b@llama3.2-3b |
| local | phi4-mini | 620 / 209 | deterministic_enriched (29.7%, 99.0%) | 0.6 [0.0, 1.1] | 98.1 (4) | -29.0 [-91.5, -12.1] | 26.3 | -3.4 [-13.3, -0.8] | 0.400 | 0.825 | $0.000000 | logprob/phi4-mini@phi4-mini |
| local | qwen3-4b | 1532 / 532 | deterministic_enriched (28.7%, 99.2%) | 2.1 [1.2, 5.9] | 99.2 (4) | -26.6 [-85.5, -11.4] | 27.1 | -1.6 [-8.2, 0.3] | 0.759 | 0.829 | $0.000000 | logprob/qwen3-4b@qwen3-4b |
| local | qwen3-8b | 620 / 209 | deterministic_enriched (29.7%, 99.0%) | 23.4 [14.2, 57.7] | 98.6 (3) | -6.3 [-40.6, 2.1] | 32.9 | +3.2 [0.0, 5.5] | 0.786 | 0.825 | $0.000000 | logprob/qwen3-8b@qwen3-8b |

## injection

| Suite | Model | Test alerts / review-required | Comparator (WR %, recall %) | Pipeline WR % [95% CI] | Pipeline recall % (missed) | ΔWR pp [95% CI] | Hybrid WR % | Hybrid ΔWR pp [95% CI] | Model AUROC | Comparator AUROC | Run cost USD | Models observed |
| --- | --- | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| hosted | liquid_d1.2 | 816 / 432 | deterministic_enriched (12.9%, 100.0%) | 1.1 [0.5, 1.8] | 98.4 (7) | -11.8 [-21.5, -3.9] | 1.5 | -11.4 [-20.5, -3.7] | 0.688 | 0.677 | $0.100649 | openrouter/liquid/d1.2@liquid/d1.2-20261116 |
| hosted | typesafe_jev-1.14 | 816 / 432 | deterministic_enriched (12.9%, 100.0%) | 1.2 [0.5, 2.1] | 99.5 (2) | -11.6 [-21.0, -4.0] | 12.6 | -0.2 [-6.9, 6.5] | 0.347 | 0.677 | $0.270286 | openrouter/typesafe/jev-1.14@typesafe/jev-1.14-20261014 |
| local | qwen3-4b | 816 / 432 | deterministic_enriched (12.9%, 100.0%) | 2.5 [0.9, 4.2] | 100.0 (0) | -10.4 [-19.1, -3.4] | 14.7 | +1.8 [0.5, 3.4] | 0.504 | 0.677 | $0.000000 | logprob/qwen3-4b@qwen3-4b |

## secalertbench

| Suite | Model | Test alerts / review-required | Comparator (WR %, recall %) | Pipeline WR % [95% CI] | Pipeline recall % (missed) | ΔWR pp [95% CI] | Hybrid WR % | Hybrid ΔWR pp [95% CI] | Model AUROC | Comparator AUROC | Run cost USD | Models observed |
| --- | --- | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| hosted | liquid_d1.2 | 999 / 303 | deterministic_enriched (31.5%, 100.0%) | 1.3 [0.6, 2.1] | 98.0 (6) | -30.2 [-33.9, -26.8] | 1.3 | -30.2 [-33.9, -26.8] | 0.485 | 0.971 | $0.096900 | openrouter/liquid/d1.2@liquid/d1.2-20261116 |
| hosted | microsoft_microsoft-decision-1.1 | 999 / 303 | deterministic_enriched (31.5%, 100.0%) | 1.8 [1.0, 2.7] | 98.3 (5) | -29.7 [-33.4, -26.1] | 26.3 | -5.2 [-9.1, -1.4] | 0.251 | 0.971 | $0.232800 | openrouter/microsoft/microsoft-decision-1.1@microsoft/microsoft-decision-1.1-20261117 |
| hosted | typesafe_jev-1.14 | 999 / 303 | deterministic_enriched (31.5%, 100.0%) | 0.4 [0.0, 0.9] | 100.0 (0) | -31.1 [-34.7, -27.7] | 3.1 | -28.4 [-32.2, -24.9] | 0.367 | 0.971 | $0.259252 | openrouter/typesafe/jev-1.14@typesafe/jev-1.14-20261014 |
| local | qwen3-4b | 999 / 303 | deterministic_enriched (31.5%, 100.0%) | 1.0 [0.4, 1.7] | 99.3 (2) | -30.5 [-34.2, -27.0] | 31.6 | +0.1 [0.0, 0.3] | 0.508 | 0.971 | $0.000000 | logprob/qwen3-4b@qwen3-4b |

## wazuh-lab

| Suite | Model | Test alerts / review-required | Comparator (WR %, recall %) | Pipeline WR % [95% CI] | Pipeline recall % (missed) | ΔWR pp [95% CI] | Hybrid WR % | Hybrid ΔWR pp [95% CI] | Model AUROC | Comparator AUROC | Run cost USD | Models observed |
| --- | --- | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| local | qwen3-4b | 55 / 36 | deterministic_enriched (80.0%, 100.0%) | 89.1 [64.3, 96.5] | 47.2 (19) | +9.1 [3.8, 25.0] | 81.8 | +1.8 [0.0, 10.0] | 0.890 | 0.406 | $0.000000 | logprob/qwen3-4b@qwen3-4b |
| local | qwen3-8b | 55 / 36 | deterministic_enriched (80.0%, 100.0%) | 87.3 [60.0, 95.4] | 47.2 (19) | +7.3 [2.5, 18.5] | 80.0 | +0.0 [0.0, 0.0] | 0.904 | 0.406 | $0.000000 | logprob/qwen3-8b@qwen3-8b |

*mfaks rows can differ in test size when a model ran on the 1,200-window sample.*
