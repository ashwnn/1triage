---
license: cc-by-nc-sa-4.0
---

# Scene1 model card

Scene1 is an experimental **shadow-mode** system for defensive SIEM triage.
It does not authorize actions: keep deterministic policy and human review in
charge. **Do not use Scene1 to auto-drop alerts or close cases.**

See [RESULTS.md](RESULTS.md) for the native 1triage leaderboard, encoder
retrieval results, and serving limitations.

| Artifact | Base | Method and output |
| --- | --- | --- |
| Scene1-4B | [Qwen3-4B-Instruct-2507](https://huggingface.co/Qwen/Qwen3-4B-Instruct-2507) (Apache-2.0) | Completion-only QLoRA; answers the default 1triage SOC question pack using normalized alert state and point-in-time enrichment. |
| Scene1-4B-GGUF | Scene1-4B | Merged adapter exported as Q4_K_M for local llama.cpp inference. |
| Scene1-Embed | [Qwen3-Embedding-0.6B](https://huggingface.co/Qwen/Qwen3-Embedding-0.6B) (Apache-2.0) | Cosine-similarity fine-tuning on synthetic cross-SIEM pairs; retrieves candidates for human review. |

## Data and terms

| Source | Decision train / validation | Source terms |
| --- | ---: | --- |
| [SOC Analytics Alerts](https://huggingface.co/datasets/alirezaaminzadeh/soc-analytics-alerts-synthetic) | 2,849 / 249 | MIT |
| [SIEM Log Triage Synthetic](https://huggingface.co/datasets/infosec4tc/siem-log-triage-synthetic) | 1,643 / 357 | CC BY 4.0 |
| [mfaks Decision Model Log Triage](https://huggingface.co/datasets/mfaks/decision-model-log-triage) | 1,035 / 364 | CC BY-NC-SA 4.0 |
| [ORACLE v3](https://github.com/Reilover/Oracle-PDMSecAgent) (excluding upstream test) | 75 / 14 | Labels: CC BY-SA 4.0 |
| Synthetic Splunk/Sentinel enrichment contrasts | 600 / 120 | Project-generated; template-title provenance from [Microsoft Sentinel](https://github.com/Azure/Azure-Sentinel) (MIT) and [Sigma](https://github.com/SigmaHQ/sigma) (DRL 1.1); no query bodies copied |

Scene1-Embed uses only the generated contrasts: 160 training pairs and
32 held-out pairs. The training manifest records data hashes and split
details. No dataset rows are included in the model artifacts. The listed
licenses are the source terms, not a declaration that the resulting weights
may be freely redistributed. Scene1 artifacts are released under
[CC BY-NC-SA 4.0](https://creativecommons.org/licenses/by-nc-sa/4.0/).
The Apache-2.0 terms still apply to the underlying Qwen models. Review
the source attribution and share-alike obligations before redistribution.

## Limitations

- The labels are synthetic or weak, not independent analyst adjudications.
  The decision validation does not contain a benign-authorized example; the
  encoder validation represents a single synthetic rule family.
- The repository fixtures, Wazuh lab alerts, and synthetic historical replay
  do not establish production performance, live Splunk/Sentinel
  generalization, or resilience against unseen prompt injection.
- A probability in the JSON output is not a calibrated confidence estimate.
  Refusals, malformed outputs, and missed review-required cases must be
  measured separately from the model’s quality on scored rows.
- The decision training budget compacts long raw state. Do not assume
  performance transfers to cases where decisive context is omitted.
