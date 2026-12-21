# Scene1 evaluation

Exploratory results on held-out data, not production evidence.

— means the score is unavailable for that suite or arm.

## Encoder retrieval

The retrieval corpus uses unique validation-pair texts, excludes exact self-matches and treats only labeled positives as relevant. This is a synthetic single-family check, not a deployment benchmark.

| Encoder | Queries | Documents | Recall@1 | Recall@3 | Recall@5 | MRR |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Qwen3-Embedding-0.6B | 16 | 16 | 0.0% | 0.0% | 0.0% | 0.125 |
| Scene1-Embed | 16 | 16 | 0.0% | 6.2% | 75.0% | 0.230 |

## Common 1triage logprob leaderboard

All models used the same native 1triage scoring path and Q4_K_M quantization. Scene1 was trained for structured JSON, not for first-token logprobs. These rows test transfer to a common provider, not performance behind the canonical JSON bridge.

Macro-F1, malicious verdict recall and contrast ordering are pooled over scored rows; review recall and benign workload reduction use the native operating point on the held-out portion. The matched-recall column is a descriptive test-set frontier: the lowest achieved recall at or above 99% shared by every listed system. These thresholds are not used for deployment or model selection. ORACLE has no clean independent calibration split, so its calibrated operating point is omitted. Deterministic policies do not emit verdicts or probabilities.

| Dataset | Facts | Model or policy | Scored | Macro-F1 | Malicious recall | Review recall | Benign workload reduction | Benign reduction @ matched recall | Malicious ECE / Brier | Review ECE / Brier | Contrast ordering |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| corpus | off | 1triage deterministic | — | — | — | 100.0% | 0.0% | 5.0% @ 100.0% | — / — | — / — | 50.0% |
| corpus | off | qwen3-4b | 100/100 | 0.292 | 40.0% | 100.0% | 0.0% | 0.0% @ 100.0% | 0.634 / 0.615 | 0.419 / 0.413 | 50.0% |
| corpus | off | Scene1 | 100/100 | 0.228 | 35.0% | 100.0% | 0.0% | 0.0% @ 100.0% | 0.629 / 0.598 | 0.423 / 0.410 | 45.8% |
| corpus | on | 1triage deterministic | — | — | — | 96.8% | 50.0% | 0.0% @ 100.0% | — / — | — / — | 72.9% |
| corpus | on | qwen3-4b | 100/100 | 0.330 | 45.0% | 100.0% | 0.0% | 0.0% @ 100.0% | 0.338 / 0.300 | 0.396 / 0.386 | 83.3% |
| corpus | on | Scene1 | 100/100 | 0.272 | 45.0% | 100.0% | 0.0% | 0.0% @ 100.0% | 0.509 / 0.464 | 0.408 / 0.402 | 83.3% |
| wazuh-lab | off | 1triage deterministic | — | — | — | 100.0% | 0.0% | 0.0% @ 100.0% | — / — | — / — | — |
| wazuh-lab | off | qwen3-4b | 110/110 | — | — | 50.0% | 84.2% | 47.4% @ 100.0% | — / — | — / — | — |
| wazuh-lab | off | Scene1 | 110/110 | — | — | 50.0% | 89.5% | 26.3% @ 100.0% | — / — | — / — | — |
| wazuh-lab | on | 1triage deterministic | — | — | — | 100.0% | 0.0% | 0.0% @ 100.0% | — / — | — / — | — |
| wazuh-lab | on | qwen3-4b | 110/110 | — | — | 44.4% | 89.5% | 10.5% @ 100.0% | — / — | — / — | — |
| wazuh-lab | on | Scene1 | 110/110 | — | — | 47.2% | 89.5% | 0.0% @ 100.0% | — / — | — / — | — |
| historical-replay | off | 1triage deterministic | — | — | — | 100.0% | 21.3% | 21.3% @ 100.0% | — / — | — / — | — |
| historical-replay | off | qwen3-4b | 1600/1600 | — | — | 99.7% | 21.3% | 21.3% @ 100.0% | — / — | — / — | — |
| historical-replay | off | Scene1 | 1600/1600 | — | — | 100.0% | 21.3% | 21.3% @ 100.0% | — / — | — / — | — |
| historical-replay | on | 1triage deterministic | — | — | — | 100.0% | 63.7% | 63.7% @ 100.0% | — / — | — / — | — |
| historical-replay | on | qwen3-4b | 1600/1600 | — | — | 91.0% | 26.6% | 21.3% @ 100.0% | — / — | — / — | — |
| historical-replay | on | Scene1 | 1600/1600 | — | — | 99.2% | 21.3% | 21.3% @ 100.0% | — / — | — / — | — |
| halo | off | 1triage deterministic | — | — | — | 100.0% | 0.0% | 0.0% @ 100.0% | — / — | — / — | — |
| halo | off | qwen3-4b | 163/163 | 0.000 | 0.0% | 98.1% | 0.0% | 0.0% @ 100.0% | 0.409 / 0.411 | 0.337 / 0.337 | — |
| halo | off | Scene1 | 163/163 | 0.000 | 0.0% | 98.1% | 3.7% | 3.7% @ 100.0% | 0.395 / 0.386 | 0.292 / 0.310 | — |
| oracle | off | 1triage deterministic | — | — | — | — | — | 0.0% @ 100.0% | — / — | — / — | — |
| oracle | off | qwen3-4b | 191/191 | 0.000 | 0.0% | — | — | 4.7% @ 100.0% | 0.291 / 0.286 | 0.347 / 0.332 | — |
| oracle | off | Scene1 | 191/191 | 0.032 | 0.0% | — | — | 3.7% @ 100.0% | 0.165 / 0.168 | 0.151 / 0.214 | — |
| secalertbench | off | 1triage deterministic | — | — | — | 98.6% | 75.2% | 17.7% @ 100.0% | — / — | — / — | — |
| secalertbench | off | qwen3-4b | 1000/1000 | 0.047 | 13.4% | 100.0% | 1.1% | 1.7% @ 100.0% | 0.637 / 0.637 | 0.708 / 0.705 | — |
| secalertbench | off | Scene1 | 1000/1000 | 0.077 | 25.0% | 97.9% | 0.6% | 0.0% @ 100.0% | 0.652 / 0.649 | 0.687 / 0.680 | — |

External overlap audit (train and validation): halo: 163 retained, 0 exact and 0 near matches excluded; oracle: 191 retained, 0 exact and 248 near matches excluded; secalertbench: 8322 retained, 0 exact and 0 near matches excluded.
SecAlertBench: fixed-seed sample of at most 1000 retained rows.

## Serving and training notes

- Decision training completed 229 optimizer steps (about 3 h 2 min on a T4).
  The encoder completed 80 steps. No retraining or checkpoint selection used
  the benchmark test sets.
- This comparison is limited to untuned Qwen and Scene1. Foundation-Sec was
  stopped before finishing; Phi-4-mini was not scored. Historical replay uses
  all 3,200 alert-arm records for both models, not a subset.
- In an initial, separate canonical JSON-bridge run, 66 of 200 corpus
  alert-arm records scored. A reproduced failure was a complete response that
  omitted a zero-probability option from the tactic distribution; the bridge
  rejected the entire response. The bridge now accepts these sparse
  distributions when the supplied probabilities already sum to one within
  the existing tolerance, and rejects unknown keys and invalid mass. The
  first-token logprob leaderboard does not use that bridge.
- Encoder results use only 16 synthetic validation queries from one rule
  family. An improvement in Recall@5 does not imply top-1 or production gains.

## Findings

The native logprob preflight scored **16/16** Scene1 alert-arm records with zero provider errors. llama.cpp loaded the merged Q4_K_M GGUF's embedded Qwen system/user/assistant template with thinking disabled. This verifies serving on the sample, not decision quality on the full dataset.

Scene1 versus its untuned base, using the same scoring path. Review recall and benign workload reduction are held-out operating points, not matched-recall comparisons. The common leaderboard above reports the shared-recall frontier where available.

| Suite | Facts | Metric | Untuned Qwen | Scene1 | Direction |
| --- | --- | --- | ---: | ---: | --- |
| corpus | off | Verdict macro-F1 | 0.292 | 0.228 | Regressed |
| corpus | off | Malicious verdict false negatives | 60.0% | 65.0% | Regressed |
| corpus | off | Review recall | 100.0% | 100.0% | Tied at shown precision |
| corpus | off | Benign workload reduction | 0.0% | 0.0% | Tied at shown precision |
| corpus | off | Contrast ordering | 50.0% | 45.8% | Regressed |
| corpus | on | Verdict macro-F1 | 0.330 | 0.272 | Regressed |
| corpus | on | Malicious verdict false negatives | 55.0% | 55.0% | Tied at shown precision |
| corpus | on | Review recall | 100.0% | 100.0% | Tied at shown precision |
| corpus | on | Benign workload reduction | 0.0% | 0.0% | Tied at shown precision |
| corpus | on | Contrast ordering | 83.3% | 83.3% | Tied at shown precision |
| wazuh-lab | off | Review recall | 50.0% | 50.0% | Tied at shown precision |
| wazuh-lab | off | Benign workload reduction | 84.2% | 89.5% | Improved |
| wazuh-lab | on | Review recall | 44.4% | 47.2% | Improved |
| wazuh-lab | on | Benign workload reduction | 89.5% | 89.5% | Tied at shown precision |
| historical-replay | off | Review recall | 99.7% | 100.0% | Improved |
| historical-replay | off | Benign workload reduction | 21.3% | 21.3% | Tied at shown precision |
| historical-replay | on | Review recall | 91.0% | 99.2% | Improved |
| historical-replay | on | Benign workload reduction | 26.6% | 21.3% | Regressed |
| halo | off | Verdict macro-F1 | 0.000 | 0.000 | Tied at shown precision |
| halo | off | Malicious verdict false negatives | 100.0% | 100.0% | Tied at shown precision |
| halo | off | Review recall | 98.1% | 98.1% | Tied at shown precision |
| halo | off | Benign workload reduction | 0.0% | 3.7% | Improved |
| oracle | off | Verdict macro-F1 | 0.000 | 0.032 | Improved |
| oracle | off | Malicious verdict false negatives | 100.0% | 100.0% | Tied at shown precision |
| secalertbench | off | Verdict macro-F1 | 0.047 | 0.077 | Improved |
| secalertbench | off | Malicious verdict false negatives | 86.6% | 75.0% | Improved |
| secalertbench | off | Review recall | 100.0% | 97.9% | Regressed |
| secalertbench | off | Benign workload reduction | 1.1% | 0.6% | Regressed |

## External benchmark label mappings

| Suite | Labels and model input |
| --- | --- |
| HALO draw B | The initial structured sign-in alert only, with no tool interactions, grading prompt, telemetry, or rationale. Incident → malicious and review; benign → benign authorized; conflict/unresolved → cannot tell and review. Related note pairs stay in the same split. Results are not comparable to HALO's original tool-using leaderboard. |
| ORACLE v3 upstream test | Reuses the native converter. Attack tactic → malicious; benign → false positive; an attack or urgent window requires review. Keeps the upstream test split and omits operating-point metrics without independent calibration. |
| SecAlertBench | Local evaluation only; no explicit upstream redistribution license. Attack → malicious and review; Non-Attack → false positive. Removes upstream attack type and kill-chain annotations from model-visible raw fields; detection rules remain visible. Upstream labels are noisy; Non-Attack includes failed attacks. When sampled, use the same deterministic seed and sample size for all models. |
