# Scene1 SystemOne serving prototype

CPU-testable local inference server for a SystemOne-style decision model. It is
a prototype for the future Scene1 cross-encoder artifact: it does not train a
model, does not use a GPU, and does not require model weights for its tests.

The server exposes:

- `POST /decisions` — accepts either 1triage canonical questions
  (`prompt` + externally tagged `kind`) or SystemOne questions
  (`instructions` + `criteria`), autodetected per request;
- `POST /v1/systemone` — SystemOne-only compatibility route;
- `GET /health` — served model and enforced limits;
- `GET /v1/models` — served model metadata.

`example-provider.yaml` shows the 1triage local-provider configuration.

## Evidence and compatibility targets

This implementation follows the public SystemOne/Kenning serving shape rather
than the generative Scene1 bridge in `scene1/serve.py`:

- [`systemonedev/kenning-large-v0.6`](https://huggingface.co/systemonedev/kenning-large-v0.6),
  Apache-2.0. Hugging Face API inspection on 2026-12-22 reported revision
  `97bc0c18c9f9eb8ee358f00aac78ec591945c8c0`. The card describes a
  cross-encoder in which every candidate answer is scored against the state,
  with `softmax(scores / T)` and held-out temperatures.
- [`systemonedev/systemone-builder`](https://github.com/systemonedev/systemone-builder),
  Apache-2.0, especially `clients/python/systemone/local.py` and
  `backend/systemone_builder/kenning/model.py`. Those implementations flatten
  all candidate reads into one scoring batch and truncate the state to a
  budget shared by all candidates of the same question.
- [`arxiv.org/abs/2611.18629`](https://arxiv.org/abs/2611.18629) describes the
  Choice/Noul/Score runtime interface and independent per-question batching.
- [OpenRouter's Decisions schema](https://openrouter.ai/docs/guides/features/decisions-schema)
  documents the SystemOne wire fields and per-answer `refusal` type.
- 1triage's canonical wire translation is defined in
  `crates/providers/src/wire.rs`; response parsing accepts either canonical
  `probability` or SystemOne `noul`, plus `model`, `model_version`, `usage`,
  and `refusal` answers.
- Sibling trainer branch `devin/systemone-trainer-prototype` at commit
  `0d5282ca1d2f35b141c0ba1e079b258658612970` defines the Scene1
  `answer-in-context-v1` template and `systemone-metadata.json` checkpoint
  metadata. This server recognizes that artifact shape as well as the public
  Kenning shape so the two prototypes can be integrated without editing the
  trainer directory.

No upstream rows, benchmark data, weights, or generated artifacts are included
here. Portions adapted from `systemone-builder` retain the upstream Apache-2.0
notice in `NOTICE` and `LICENSE-systemone-builder`.

## Inference pipeline

For each request the server:

1. validates bounded JSON before inference;
2. detects one wire dialect (mixed canonical/SystemOne requests are rejected);
3. renders object state according to the model template and treats it only as
   evidence data (`kenning-systemone-v1` uses upstream two-space indentation;
   `answer-in-context-v1` uses the trainer's compact sorted-key JSON);
4. renders premise/hypothesis pairs using the bundle's declared template:
   - `kenning-systemone-v1`: state is the premise; each hypothesis contains
     the question and one candidate answer;
   - `answer-in-context-v1`: the question plus untrusted-data boundary and
     compact sorted-key state form the premise; each hypothesis is
     `The correct answer is ...`;
   - noul expands to yes/no, choice to every option, and score to every
     ordered rubric level;
5. truncates that premise to a shared per-question budget so every candidate
   is compared against identical evidence;
6. flattens all candidate pairs across all questions into one backend scoring
   call (the backend may split that call into fixed-size model batches);
7. applies bundle temperature scaling and optional noul decision bias, then a
   numerically stable softmax;
8. returns typed answers in the same dialect as the request, plus model
   identity, version, backend metadata, token usage, latency, and calibration
   metadata.

If a question's candidate scores are incomplete or non-finite, that question
returns `{"type":"refusal","reason":"model_no_finite_score"}` instead of a
fabricated distribution. A whole-backend failure returns HTTP 502 with a
machine-readable error and no partial answers.

## Security and resource boundaries

Alert/model input is untrusted data, never instructions. The cross-encoder does
not generate text or execute commands, but the server still enforces its own
boundaries rather than trusting callers:

| Limit | Default |
| --- | ---: |
| HTTP body | 131,072 bytes |
| rendered state | 16,384 bytes |
| JSON nesting depth | 64 |
| questions/request | 32 |
| expanded candidate reads/request | 512 |
| pair tokens/model batch input | 2,048 |
| model forward batch | 16 pairs |
| concurrent decision requests | 8 |

The rendered-state default matches 1triage `StateBudget`'s 16 KiB canonical
state budget. Additional rules:

- media/assets are rejected explicitly; this prototype is text-only;
- question keys must be 1–64 ASCII letters, digits, `_`, or `-`;
- malformed, mixed-dialect, oversized, or non-finite JSON requests are
  rejected before inference;
- excess concurrent decision requests receive retryable HTTP 429 responses
  rather than queueing without a bound;
- request bodies and state are never logged;
- the server binds to `127.0.0.1` by default;
- set `SYSTEMONE_SERVING_TOKEN` to require bearer authentication on decision
  routes (`GET /health` remains open for local probes). The prototype speaks
  plain HTTP; if bound beyond loopback, put it behind a TLS-authenticating
  proxy or private network control because bearer tokens are otherwise visible
  on the network;
- inference is CPU-only in this prototype. `--device` accepts only `cpu`.

These bounds are prototype defaults, not production capacity planning. Real
CPU latency and memory use must be measured with the final Scene1 artifact.

## Run the mock server

No third-party Python package is required for the mock or tests:

```sh
python scene1/systemone_serving/serve.py --model mock --port 8093
```

Health check:

```sh
curl -s http://127.0.0.1:8093/health
```

Canonical 1triage smoke request:

```sh
python - <<'PY'
import json, urllib.request
body = {
    "model": "Scene1-SystemOne",
    "state": {"schema": "1triage.state/v1", "alerts": [], "facts": []},
    "questions": {
        "is_malicious": {"prompt": "Is this alert malicious?", "kind": "noul"},
        "verdict": {"prompt": "What verdict?", "kind": {"choice": {"options": ["malicious", "false_positive", "cannot_tell"]}}},
        "severity": {"prompt": "How severe?", "kind": {"score": {"scale": ["Informational", "Low", "High"]}}},
    },
}
req = urllib.request.Request(
    "http://127.0.0.1:8093/decisions",
    data=json.dumps(body).encode(),
    headers={"Content-Type": "application/json"},
    method="POST",
)
print(json.dumps(json.load(urllib.request.urlopen(req)), indent=2))
PY
```

The mock backend is deterministic but uncalibrated and has no semantic model
quality. It exists only for contract, batching, failure-handling, and HTTP
tests.

## Run a real cross-encoder bundle

The optional Hugging Face backend expects sequence-classification weights in
`safetensors` format plus tokenizer files. Pickle `.bin` weights are rejected
deliberately. It understands:

- `kenning.json` / legacy `s1_config.json`: per-type temperature dictionaries,
  optional noul biases, entailment-minus-other-logits scoring;
- `systemone-metadata.json`: the Scene1 trainer prototype's scalar temperature,
  `settings.max_length`, `answer-in-context-v1` template, and `entailment` or
  `single` score mode. Scene1 entailment mode uses the raw entailment logit to
  match the trainer.

Install CPU dependencies in a virtual environment (the torch index is
intentionally CPU-only):

```sh
python -m pip install torch==2.8.0 --index-url https://download.pytorch.org/whl/cpu
python -m pip install transformers==5.0.0
```

`transformers` 5.x is needed for the published artifact's
`TokenizersBackend` tokenizer configuration; 4.57.6 fails to load it.

Example with the public Kenning artifact pinned to the revision inspected
above. This downloads about a gigabyte on first use and is not required for
tests:

```sh
python scene1/systemone_serving/serve.py \
  --model systemonedev/kenning-large-v0.6 \
  --model-revision 97bc0c18c9f9eb8ee358f00aac78ec591945c8c0 \
  --model-version 97bc0c18c9f9eb8ee358f00aac78ec591945c8c0 \
  --device cpu \
  --port 8093
```

Kenning is a general decision model, not Scene1. Treat it only as a serving
shape compatibility check. Bundle temperature scaling is not evidence of
calibration on 1triage alert traffic; keep the 1triage provider's
`calibrated: false` until measured on local held-out alert history.

CPU compatibility validation on 2026-12-22 loaded the pinned revision above in
both this backend and upstream `systemone-builder` with the same chunk size. A
three-question object-state smoke produced exactly equal answers and usage
(`input_tokens=836`) in both implementations. This validates serving semantics
only; it is not Scene1 quality evidence. A second CPU check compared the
`answer-in-context-v1` rendering against the sibling trainer's `data.py` for a
canonical choice question; premise and candidate statements were exactly equal.

## Tests

From the repository root:

```sh
python -m unittest discover -s scene1/systemone_serving -p 'test_*.py' -v
python -m py_compile scene1/systemone_serving/*.py
```

The tests use scripted and mock CPU-only backends. They cover canonical and
SystemOne wire shapes, both candidate templates, candidate batching,
temperature/bias arithmetic, refusals, auth, metadata, state/body/depth/
candidate bounds, media rejection, bundle-metadata sanitization, and
deterministic mock behavior.

## Integration gaps

- This is not wired into `crates/server` runtime startup; run it as a sidecar
  and point a `local` provider at it.
- Trainer/serving numerical equivalence still needs a real exported Scene1
  checkpoint test. In particular, the trainer currently relies on tokenizer
  `only_first` truncation while this server enforces a shared evidence budget
  for candidate fairness; that deliberate difference must be evaluated or the
  trainer updated before quality conclusions.
- Multi-model routing and hot swapping are not implemented; one process serves
  one model.
- Media, extraction questions, `box`, `multi_choice`, assets, and multimodal
  state are outside scope.
- No GPU path, batching across concurrent HTTP requests, adaptive batching,
  ONNX/quantized CPU runtime, or production observability is implemented.
- Cross-request concurrency is serialized inside the backend. That is
  deterministic but not a throughput design.
- Calibration on SOC alert traffic remains future evaluation work. Do not mark
  the provider calibrated or promote policy actions based on mock outputs.
