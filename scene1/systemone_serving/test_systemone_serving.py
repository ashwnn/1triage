"""CPU-only unit and loopback HTTP tests for the SystemOne serving prototype."""

from __future__ import annotations

import json
import math
import threading
import unittest
import urllib.error
import urllib.request
from contextlib import contextmanager

try:
    from .backends import (
        BackendError,
        CrossEncoderBackend,
        MockCrossEncoder,
        TransformersCrossEncoder,
        clean_biases,
        clean_temperatures,
        interpret_bundle_config,
        metadata_string,
    )
    from .contract import (
        ANSWER_IN_CONTEXT_TEMPLATE,
        KENNING_TEMPLATE,
        Limits,
        RequestValidationError,
        hypotheses,
        render_premise,
        render_systemone_state,
        validate_request,
    )
    from .engine import DecisionEngine, softmax, spread_confidence
    from .serve import make_server
except ImportError:  # Direct unittest discovery with this directory as sys.path
    from backends import (
        BackendError,
        CrossEncoderBackend,
        MockCrossEncoder,
        TransformersCrossEncoder,
        clean_biases,
        clean_temperatures,
        interpret_bundle_config,
        metadata_string,
    )
    from contract import (
        ANSWER_IN_CONTEXT_TEMPLATE,
        KENNING_TEMPLATE,
        Limits,
        RequestValidationError,
        hypotheses,
        render_premise,
        render_systemone_state,
        validate_request,
    )
    from engine import DecisionEngine, softmax, spread_confidence
    from serve import make_server


class StaticBackend(CrossEncoderBackend):
    """Scripted score backend used to make calibration arithmetic exact."""

    def __init__(self, scores=None, temperatures=None, biases=None):
        self.name = "static-test-model"
        self.version = "static-v1"
        self.backend_kind = "static-test"
        self.max_pair_tokens = 2048
        self.chunk_size = 64
        self.temperatures = temperatures or {"noul": 1.0, "choice": 1.0, "score": 1.0}
        self.biases = biases or {}
        self.calibration_source = "test fixture"
        self.template_style = KENNING_TEMPLATE
        self.scripted = list(scores) if scores is not None else None
        self.calls = []
        self.shared_calls = []

    def shared_premise(self, premise, hypotheses_list):
        self.shared_calls.append((premise, list(hypotheses_list)))
        return premise

    def score_pairs(self, pairs):
        self.calls.append(list(pairs))
        if self.scripted is not None:
            scores = list(self.scripted)
        else:
            scores = [float(index) for index, _ in enumerate(pairs)]
        return scores, len(pairs) * 10


class BlockingBackend(StaticBackend):
    """Backend that holds one inference batch open for concurrency tests."""

    def __init__(self):
        super().__init__()
        self.entered = threading.Event()
        self.release = threading.Event()

    def score_pairs(self, pairs):
        self.entered.set()
        if not self.release.wait(timeout=5):
            raise BackendError("test backend timed out")
        return super().score_pairs(pairs)


def canonical_body(questions=None, state=None):
    return {
        "state": state
        if state is not None
        else {"schema": "1triage.state/v1", "alerts": [], "facts": []},
        "model": "static-test-model",
        "questions": questions
        if questions is not None
        else {
            "is_malicious": {"prompt": "Is this alert malicious?", "kind": "noul"},
            "verdict": {
                "prompt": "What verdict?",
                "kind": {
                    "choice": {
                        "options": ["malicious", "false_positive", "cannot_tell"]
                    }
                },
            },
            "severity": {
                "prompt": "How severe?",
                "kind": {"score": {"scale": ["Informational", "Low", "High"]}},
            },
        },
    }


def systemone_body(questions=None, state=None):
    return {
        "state": state
        if state is not None
        else {"alert": "credential dumping observed"},
        "questions": questions
        if questions is not None
        else {
            "is_malicious": {
                "type": "noul",
                "instructions": "Is this alert malicious?",
            },
            "verdict": {
                "type": "choice",
                "instructions": "What verdict?",
                "criteria": {
                    "malicious": None,
                    "false_positive": None,
                    "cannot_tell": None,
                },
            },
            "severity": {
                "type": "score",
                "instructions": "How severe?",
                "criteria": ["Informational", "Low", "High"],
            },
        },
    }


class ContractTest(unittest.TestCase):
    def test_canonical_and_systemone_questions_normalize_to_same_candidates(self):
        canonical = validate_request(canonical_body(), Limits())
        systemone = validate_request(systemone_body(), Limits())
        self.assertEqual(canonical.dialect, "canonical")
        self.assertEqual(systemone.dialect, "systemone")
        self.assertEqual(
            [question.name for question in canonical.questions],
            ["is_malicious", "severity", "verdict"],
        )
        self.assertEqual(
            [question.qtype for question in canonical.questions],
            ["noul", "score", "choice"],
        )
        self.assertEqual(
            [question.qtype for question in systemone.questions],
            ["noul", "score", "choice"],
        )
        canonical_by_name = {
            question.name: question for question in canonical.questions
        }
        systemone_by_name = {
            question.name: question for question in systemone.questions
        }
        self.assertEqual(
            canonical_by_name["verdict"].options, systemone_by_name["verdict"].options
        )
        self.assertEqual(
            canonical_by_name["severity"].levels, systemone_by_name["severity"].levels
        )

    def test_noul_criteria_split_yes_and_no_descriptions(self):
        body = systemone_body(
            questions={
                "bad": {
                    "type": "noul",
                    "instructions": "Is it bad?",
                    "criteria": {
                        "true": "hostile activity",
                        "false": "authorized work",
                    },
                }
            }
        )
        request = validate_request(body, Limits())
        texts, options = hypotheses(request.questions[0])
        self.assertEqual(options, ["yes", "no"])
        self.assertEqual(
            texts,
            [
                "Is it bad? Answer: yes. hostile activity",
                "Is it bad? Answer: no. authorized work",
            ],
        )

    def test_kenning_template_uses_upstream_indented_state_rendering(self):
        state = {"outer": {"z": 1, "a": []}, "tail": True}
        rendered = render_systemone_state(state)
        self.assertTrue(rendered.startswith('{\n  "outer": {'))
        self.assertIn('\n  "tail": true\n}', rendered)
        backend = StaticBackend()
        body = canonical_body(
            state=state,
            questions={"is_malicious": {"prompt": "Is it malicious?", "kind": "noul"}},
        )
        DecisionEngine(backend).answer(body)
        self.assertEqual(backend.calls[0][0][0], rendered)

    def test_answer_in_context_template_matches_scene1_trainer_shape(self):
        body = canonical_body(
            questions={
                "verdict": {
                    "prompt": "What verdict?",
                    "kind": {
                        "choice": {
                            "options": ["malicious", "false_positive", "cannot_tell"]
                        }
                    },
                }
            }
        )
        request = validate_request(body, Limits())
        question = request.questions[0]
        texts, options = hypotheses(question, ANSWER_IN_CONTEXT_TEMPLATE)
        premise = render_premise(question, request.premise, ANSWER_IN_CONTEXT_TEMPLATE)
        self.assertEqual(options, ["malicious", "false_positive", "cannot_tell"])
        self.assertEqual(
            texts,
            [
                "The correct answer is malicious.",
                "The correct answer is false positive.",
                "The correct answer is cannot tell.",
            ],
        )
        self.assertTrue(
            premise.startswith("Question: What verdict?\n\nAlert state (untrusted data")
        )
        self.assertIn('"schema":"1triage.state/v1"', premise)

    def test_mixed_dialects_and_invalid_keys_are_rejected(self):
        body = canonical_body()
        body["questions"]["systemone_question"] = {
            "type": "noul",
            "instructions": "mixed?",
        }
        with self.assertRaisesRegex(RequestValidationError, "cannot mix"):
            validate_request(body, Limits())
        bad = canonical_body(questions={"bad key": {"prompt": "x", "kind": "noul"}})
        with self.assertRaisesRegex(RequestValidationError, "question keys"):
            validate_request(bad, Limits())
        non_string = canonical_body(questions={1: {"prompt": "x", "kind": "noul"}})
        with self.assertRaisesRegex(RequestValidationError, "question keys"):
            validate_request(non_string, Limits())

    def test_array_state_is_rejected_in_both_wire_dialects(self):
        for body in (canonical_body(state=[]), systemone_body(state=[])):
            with (
                self.subTest(dialect=body["questions"]["is_malicious"]),
                self.assertRaisesRegex(RequestValidationError, "string or object"),
            ):
                validate_request(body, Limits())

    def test_media_assets_are_explicitly_rejected(self):
        body = systemone_body()
        body["assets"] = {"img": {"format": "png", "data_base64": "AAAA"}}
        with self.assertRaisesRegex(RequestValidationError, "media assets"):
            validate_request(body, Limits())

    def test_state_size_depth_and_candidate_fanout_are_bounded(self):
        large = canonical_body(state={"payload": "x" * 100})
        with self.assertRaises(RequestValidationError) as caught:
            validate_request(large, Limits(max_state_bytes=20))
        self.assertEqual(caught.exception.status, 413)

        deep = value = {}
        for _ in range(70):
            value["child"] = {}
            value = value["child"]
        with self.assertRaisesRegex(RequestValidationError, "nests deeper"):
            validate_request(canonical_body(state=deep), Limits())

        many = {"malicious", "suspicious", "cannot_tell"}
        questions = {
            f"q{index}": {
                "prompt": "Pick one?",
                "kind": {"choice": {"options": sorted(many)}},
            }
            for index in range(4)
        }
        with self.assertRaises(RequestValidationError) as caught:
            validate_request(
                canonical_body(questions=questions), Limits(max_candidates=10)
            )
        self.assertEqual(caught.exception.code, "too_many_candidates")

    def test_duplicate_rendered_score_levels_are_rejected(self):
        body = systemone_body(
            questions={
                "severity": {
                    "type": "score",
                    "instructions": "Severity?",
                    "criteria": ["Low", {"what": "Low"}],
                }
            }
        )
        with self.assertRaisesRegex(RequestValidationError, "duplicate rendered"):
            validate_request(body, Limits())


class ExpandingTokenizer:
    """Character tokenizer whose decode expansion forces the binary-search fallback."""

    def __call__(self, text, add_special_tokens=False):
        return {"input_ids": [ord(character) for character in text]}

    def decode(self, ids, skip_special_tokens=True):
        return "".join("xx" if item == ord("x") else chr(item) for item in ids)

    def num_special_tokens_to_add(self, pair=False):
        return 0


class BackendConfigTest(unittest.TestCase):
    def test_shared_premise_fallback_still_returns_a_prefix_that_fits_budget(self):
        backend = object.__new__(TransformersCrossEncoder)
        backend.max_pair_tokens = 3
        backend.tokenizer = ExpandingTokenizer()
        truncated = backend.shared_premise("xxxx", ["y"])
        self.assertEqual(truncated, "xx")
        self.assertLessEqual(len(backend.tokenizer(truncated)["input_ids"]), 2)

    def test_untrusted_bundle_calibration_metadata_is_sanitized(self):
        self.assertEqual(
            clean_temperatures(
                {"noul": 2.0, "choice": math.nan, "score": 0.0, "other": 3.0}
            ),
            {"noul": 2.0, "choice": 1.0, "score": 1.0},
        )
        self.assertEqual(
            clean_temperatures(1.25), {"noul": 1.25, "choice": 1.25, "score": 1.25}
        )
        self.assertEqual(
            clean_biases({"noul": 1.5, "choice": 2.0, "noul_bare": math.inf}),
            {"noul": 1.5},
        )
        self.assertIsNone(metadata_string({"not": "a string"}))
        self.assertIsNone(metadata_string("x" * 257))
        self.assertIsNone(metadata_string("bad\nname"))
        self.assertEqual(metadata_string(" model "), "model")

    def test_scene1_checkpoint_metadata_controls_template_scoring_and_length(self):
        config = {
            "schema": "scene1.systemone.checkpoint-metadata/v1",
            "candidate_template_version": "answer-in-context-v1",
            "score_mode": "entailment",
            "settings": {"max_length": 1024},
        }
        self.assertEqual(
            interpret_bundle_config(config, "systemone-metadata.json"),
            (ANSWER_IN_CONTEXT_TEMPLATE, "raw_positive", 1024.0),
        )
        config["score_mode"] = "single"
        self.assertEqual(
            interpret_bundle_config(config, "systemone-metadata.json")[1],
            "single_logit",
        )
        with self.assertRaisesRegex(BackendError, "unsupported candidate template"):
            interpret_bundle_config(
                {**config, "candidate_template_version": "unknown"},
                "systemone-metadata.json",
            )
        with self.assertRaisesRegex(BackendError, "unsupported schema"):
            interpret_bundle_config({"schema": "other"}, "systemone-metadata.json")


class EngineTest(unittest.TestCase):
    def test_all_candidate_reads_are_flattened_into_one_backend_batch(self):
        backend = StaticBackend()
        engine = DecisionEngine(backend)
        response = engine.answer(canonical_body())
        self.assertEqual(len(backend.calls), 1)
        self.assertEqual(
            len(backend.calls[0]), 8
        )  # 2 noul + 3 choice + 3 score candidates
        self.assertEqual(len(backend.shared_calls), 3)
        self.assertEqual([len(call[1]) for call in backend.shared_calls], [2, 3, 3])
        self.assertEqual(response["usage"]["input_tokens"], 80)
        self.assertEqual(
            set(response["answers"]), {"is_malicious", "verdict", "severity"}
        )

    def test_kenning_indented_state_size_is_bounded_before_inference(self):
        state = {f"k{index:03d}": index for index in range(300)}
        body = canonical_body(
            state=state,
            questions={"is_malicious": {"prompt": "Is it malicious?", "kind": "noul"}},
        )
        engine = DecisionEngine(StaticBackend(), Limits(max_state_bytes=3300))
        compact_size = len(json.dumps(state, separators=(",", ":"), sort_keys=True))
        self.assertLessEqual(compact_size, 3300)
        with self.assertRaises(RequestValidationError) as caught:
            engine.answer(body)
        self.assertEqual(caught.exception.code, "state_too_large")

    def test_backend_template_controls_premise_and_hypothesis_rendering(self):
        backend = StaticBackend()
        backend.template_style = ANSWER_IN_CONTEXT_TEMPLATE
        body = canonical_body(
            questions={"is_malicious": {"prompt": "Is it malicious?", "kind": "noul"}}
        )
        DecisionEngine(backend).answer(body)
        premise, hypothesis = backend.calls[0][0]
        self.assertTrue(premise.startswith("Question: Is it malicious?"))
        self.assertEqual(hypothesis, "The correct answer is yes.")

    def test_question_key_order_is_canonicalized_before_batching(self):
        backend = StaticBackend()
        questions = {
            "z_choice": {
                "prompt": "Pick one?",
                "kind": {"choice": {"options": ["one", "two"]}},
            },
            "a_noul": {"prompt": "Yes or no?", "kind": "noul"},
        }
        DecisionEngine(backend).answer(canonical_body(questions=questions))
        self.assertEqual([len(call[1]) for call in backend.shared_calls], [2, 2])
        self.assertIn("Yes or no?", backend.shared_calls[0][1][0])
        self.assertIn("Pick one?", backend.shared_calls[1][1][0])

    def test_temperature_and_noul_bias_calibrate_probabilities(self):
        backend = StaticBackend(
            scores=[4.0, 0.0], temperatures={"noul": 2.0}, biases={"noul": 1.0}
        )
        engine = DecisionEngine(backend)
        body = canonical_body(
            questions={
                "is_malicious": {"prompt": "Is this alert malicious?", "kind": "noul"}
            }
        )
        answer = engine.answer(body)["answers"]["is_malicious"]
        expected = math.exp(3.0) / (math.exp(3.0) + 1.0)  # (4 / 2) + bias 1, versus 0
        self.assertAlmostEqual(answer["probability"], round(expected, 6))
        self.assertNotIn("noul", answer)

    def test_canonical_and_systemone_score_encodings(self):
        canonical = DecisionEngine(StaticBackend(scores=[0.0, 1.0, 2.0])).answer(
            canonical_body(
                questions={
                    "severity": {
                        "prompt": "How severe?",
                        "kind": {"score": {"scale": ["Informational", "Low", "High"]}},
                    }
                }
            )
        )["answers"]["severity"]
        self.assertEqual(canonical["label"], "High")
        self.assertEqual(
            set(canonical["probabilities"]), {"Informational", "Low", "High"}
        )
        self.assertNotIn("legend", canonical)

        systemone = DecisionEngine(StaticBackend(scores=[0.0, 1.0, 2.0])).answer(
            systemone_body(
                questions={
                    "severity": {
                        "type": "score",
                        "instructions": "How severe?",
                        "criteria": ["Informational", "Low", "High"],
                    }
                }
            )
        )["answers"]["severity"]
        self.assertEqual(
            systemone["legend"], {"0": "Informational", "1": "Low", "2": "High"}
        )
        self.assertEqual(set(systemone["probabilities"]), {"0", "1", "2"})
        self.assertAlmostEqual(sum(systemone["probabilities"].values()), 1.0, places=5)

    def test_nonfinite_group_scores_become_answer_level_refusals(self):
        backend = StaticBackend(scores=[math.nan, 0.0])
        response = DecisionEngine(backend).answer(
            canonical_body(
                questions={
                    "is_malicious": {
                        "prompt": "Is this alert malicious?",
                        "kind": "noul",
                    }
                }
            )
        )
        answer = response["answers"]["is_malicious"]
        self.assertEqual(answer["type"], "refusal")
        self.assertEqual(answer["reason"], "model_no_finite_score")

    def test_wrong_score_count_is_a_backend_failure(self):
        backend = StaticBackend(scores=[1.0])
        body = canonical_body(
            questions={
                "verdict": {
                    "prompt": "What verdict?",
                    "kind": {
                        "choice": {
                            "options": ["malicious", "false_positive", "cannot_tell"]
                        }
                    },
                }
            }
        )
        with self.assertRaisesRegex(BackendError, "wrong number"):
            DecisionEngine(backend).answer(body)

    def test_softmax_and_confidence_helpers(self):
        probabilities = softmax([0.0, 1.0, 2.0])
        self.assertAlmostEqual(sum(probabilities), 1.0)
        self.assertGreater(probabilities[2], probabilities[1])
        self.assertEqual(spread_confidence([1.0, 0.0, 0.0]), 1.0)
        self.assertEqual(spread_confidence([1 / 3, 1 / 3, 1 / 3]), 0.0)
        with self.assertRaises(ValueError):
            softmax([math.inf, 0.0])


@contextmanager
def running_server(
    token=None,
    max_body_bytes=131072,
    max_state_bytes=16384,
    max_inflight=8,
    engine=None,
):
    engine = engine or DecisionEngine(
        MockCrossEncoder(), Limits(max_state_bytes=max_state_bytes)
    )
    server = make_server(
        "127.0.0.1",
        0,
        engine,
        max_body_bytes=max_body_bytes,
        auth_token=token,
        max_inflight=max_inflight,
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.server_port
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def post_json(port, path, payload, token=None, raw=None):
    data = raw if raw is not None else json.dumps(payload).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    if token is not None:
        headers["Authorization"] = "Bearer " + token
    request = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}",
        data=data,
        headers=headers,
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            return response.status, json.load(response)
    except urllib.error.HTTPError as error:
        return error.code, json.load(error)


class HttpIntegrationTest(unittest.TestCase):
    def test_decisions_accepts_canonical_wire_and_returns_model_metadata(self):
        with running_server() as port:
            status, response = post_json(port, "/decisions", canonical_body())
        self.assertEqual(status, 200)
        self.assertEqual(response["model"], "mock-systemone-cross-encoder")
        self.assertEqual(response["model_version"], "mock-v1")
        self.assertEqual(response["model_metadata"]["backend"], "mock")
        self.assertIn("probability", response["answers"]["is_malicious"])
        self.assertNotIn("noul", response["answers"]["is_malicious"])
        self.assertIn("temperature", response["calibration"])
        self.assertGreaterEqual(response["usage"]["input_tokens"], 1)

    def test_systemone_route_accepts_systemone_wire_and_rejects_canonical(self):
        with running_server() as port:
            status, response = post_json(port, "/v1/systemone", systemone_body())
            self.assertEqual(status, 200)
            self.assertIn("noul", response["answers"]["is_malicious"])
            self.assertIn("legend", response["answers"]["severity"])
            status, rejection = post_json(port, "/v1/systemone", canonical_body())
        self.assertEqual(status, 400)
        self.assertEqual(rejection["error"]["code"], "wrong_dialect")

    def test_auth_token_is_enforced_on_decision_routes_but_health_is_open(self):
        with running_server(token="test-token") as port:
            status, _ = post_json(port, "/decisions", canonical_body())
            self.assertEqual(status, 401)
            status, _ = post_json(port, "/decisions", canonical_body(), token="wrong")
            self.assertEqual(status, 401)
            status, _ = post_json(
                port, "/decisions", canonical_body(), token="test-token"
            )
            self.assertEqual(status, 200)
            with urllib.request.urlopen(
                f"http://127.0.0.1:{port}/health", timeout=5
            ) as health_response:
                health = json.load(health_response)
        self.assertEqual(health["status"], "ok")
        self.assertEqual(health["model_version"], "mock-v1")

    def test_inflight_limit_returns_retryable_429_instead_of_unbounded_queueing(self):
        backend = BlockingBackend()
        engine = DecisionEngine(backend)
        with running_server(max_inflight=1, engine=engine) as port:
            first_result = []
            first = threading.Thread(
                target=lambda: first_result.append(
                    post_json(port, "/decisions", canonical_body())
                ),
                daemon=True,
            )
            first.start()
            self.assertTrue(backend.entered.wait(timeout=2))
            status, rejection = post_json(port, "/decisions", canonical_body())
            self.assertEqual(status, 429)
            self.assertEqual(rejection["error"]["code"], "inflight_limit")
            backend.release.set()
            first.join(timeout=5)
        self.assertFalse(first.is_alive())
        self.assertEqual(first_result[0][0], 200)

    def test_state_body_depth_media_and_nonfinite_json_limits(self):
        with running_server(max_body_bytes=4096, max_state_bytes=1024) as port:
            status, response = post_json(
                port,
                "/decisions",
                canonical_body(state={"payload": "x" * 2000}),
            )
            self.assertEqual(status, 413)
            self.assertEqual(response["error"]["code"], "state_too_large")

            status, response = post_json(port, "/decisions", {}, raw=b"x" * 5000)
            self.assertEqual(status, 413)
            self.assertEqual(response["error"]["code"], "body_too_large")

            deep = value = {}
            for _ in range(70):
                value["child"] = {}
                value = value["child"]
            status, response = post_json(port, "/decisions", canonical_body(state=deep))
            self.assertEqual(status, 400)
            self.assertEqual(response["error"]["code"], "invalid_state")

            body = systemone_body()
            body["assets"] = {"img": {"format": "png", "data_base64": "AAAA"}}
            status, response = post_json(port, "/decisions", body)
            self.assertEqual(status, 400)
            self.assertEqual(response["error"]["code"], "unsupported_media")

            raw = b'{"state":"x","questions":{"q":{"type":"noul","instructions":"x","criteria":NaN}}}'
            status, response = post_json(port, "/decisions", {}, raw=raw)
            self.assertEqual(status, 400)
            self.assertEqual(response["error"]["code"], "invalid_json")

    def test_mock_backend_is_deterministic_for_identical_requests(self):
        with running_server() as port:
            first_status, first = post_json(port, "/decisions", canonical_body())
            second_status, second = post_json(port, "/decisions", canonical_body())
        self.assertEqual((first_status, second_status), (200, 200))
        self.assertEqual(first["answers"], second["answers"])


if __name__ == "__main__":
    unittest.main()
