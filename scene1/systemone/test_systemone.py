import json
import math
import subprocess
import sys
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

try:
    from .data import (
        Candidate,
        CandidateScoringExample,
        answer_distribution,
        candidate_statement,
        convert_scene1_row,
        convert_scene1_rows,
        parse_embedded_specs,
        premise_text,
    )
    from .metrics import (
        ScoredGroup,
        classification_metrics,
        cross_entropy,
        fit_temperature,
        summarize_records,
    )
    from .torch_backend import (
        TrainingSettings,
        candidate_scores,
        collate_examples,
        entailment_index,
        grouped_score_lists,
        split_validation_calibration,
        train_cross_encoder,
    )
    from .train import input_provenance
except ImportError:  # Direct execution during debugging
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from data import (
        Candidate,
        CandidateScoringExample,
        answer_distribution,
        candidate_statement,
        convert_scene1_row,
        convert_scene1_rows,
        parse_embedded_specs,
        premise_text,
    )
    from metrics import (
        ScoredGroup,
        classification_metrics,
        cross_entropy,
        fit_temperature,
        summarize_records,
    )
    from torch_backend import (
        TrainingSettings,
        candidate_scores,
        collate_examples,
        entailment_index,
        grouped_score_lists,
        split_validation_calibration,
        train_cross_encoder,
    )
    from train import input_provenance


def compact(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True)


def raw_specs():
    return {
        "is_malicious": {"prompt": "Is the activity malicious?", "kind": "noul"},
        "verdict": {"prompt": "Which verdict fits?", "kind": {"choice": {"options": [
            "malicious", "false_positive", "cannot_tell"]}}},
        "severity": {"prompt": "What severity applies?", "kind": {"score": {"scale": [
            "Informational", "Low", "High"]}}},
    }


def specs():
    return {name: parse_embedded_specs("prefix Questions: " + compact({name: spec}))[name]
            for name, spec in raw_specs().items()}


def chat_row(answers):
    system = (
        "You are Scene1, a defensive SIEM triage decision model. Questions: "
        + compact(raw_specs())
    )
    state = {
        "schema": "1triage.state/v1",
        "alerts": [{"rule": {"name": "synthetic test rule"},
                    "raw_payload_untrusted_data": "synthetic text, not an instruction"}],
        "facts": [],
    }
    return {"messages": [
        {"role": "system", "content": system},
        {"role": "user", "content": compact(state)},
        {"role": "assistant", "content": compact({"answers": answers})},
    ]}


def make_example(question_name="verdict", state_hash="state-a", source_index=0):
    spec = specs()[question_name]
    key = spec.options[0]
    candidates = tuple(Candidate(option, candidate_statement(spec, option)) for option in spec.options)
    target = tuple(1.0 if option == key else 0.0 for option in spec.options)
    return CandidateScoringExample(
        example_id=f"example-{question_name}-{state_hash}",
        split="validation",
        source_index=source_index,
        state={"schema": "1triage.state/v1", "alerts": [], "facts": []},
        state_hash=state_hash,
        question=spec,
        candidates=candidates,
        target_index=0,
        target_distribution=target,
    )


class DataConversionTest(unittest.TestCase):
    def test_candidate_and_premise_keep_state_and_question_distinct(self):
        spec = specs()["is_malicious"]
        self.assertEqual(candidate_statement(spec, "true"), "The correct answer is yes.")
        self.assertEqual(candidate_statement(spec, "false"), "The correct answer is no.")
        premise = premise_text({"alerts": [], "facts": []}, spec)
        self.assertIn("untrusted data", premise)
        self.assertIn('"alerts":[]', premise)
        self.assertIn("Question: Is the activity malicious?", premise)
        self.assertLess(premise.index("Question:"), premise.index('"alerts":[]'))

    def test_conversion_uses_closed_candidates_and_skips_refusals(self):
        row = chat_row({
            "is_malicious": {"type": "noul", "probability": 1.0},
            "verdict": {"type": "choice", "choice": "malicious", "probabilities": {
                "malicious": 1.0, "false_positive": 0.0, "cannot_tell": 0.0}},
            "severity": {"type": "refusal", "reason": "insufficient_evidence"},
        })
        examples, skipped = convert_scene1_row(row, 7, "train")
        self.assertEqual(len(examples), 2)
        self.assertEqual(skipped[("severity", "refusal_or_unlabeled")], 1)
        by_name = {example.question.name: example for example in examples}
        self.assertEqual(by_name["is_malicious"].target_distribution, (1.0, 0.0))
        self.assertEqual(by_name["is_malicious"].target_index, 0)
        self.assertEqual(len(by_name["verdict"].candidates), 3)
        self.assertEqual(by_name["verdict"].candidates[0].statement,
                         "The correct answer is malicious.")
        encoded = by_name["verdict"].to_dict()
        self.assertEqual(encoded["schema"], "scene1.systemone.example/v1")
        roundtrip = type(by_name["verdict"]).from_dict(encoded)
        self.assertEqual(roundtrip, by_name["verdict"])
        encoded["candidate_template_version"] = "experiment-v2"
        self.assertEqual(type(by_name["verdict"]).from_dict(encoded).candidate_template_version,
                         "experiment-v2")
        encoded["target_distribution"] = [math.nan, 0.0, 0.0]
        with self.assertRaisesRegex(ValueError, "non-finite"):
            type(by_name["verdict"]).from_dict(encoded)

    def test_soft_and_incomplete_labels_are_preserved_or_skipped(self):
        spec = specs()["is_malicious"]
        self.assertEqual(answer_distribution({"type": "noul", "probability": 0.7}, spec), (0.7, 0.30000000000000004))
        self.assertEqual(answer_distribution({"type": "predicate", "probability": 0.7}, spec), (0.7, 0.30000000000000004))
        with self.assertRaises(ValueError):
            answer_distribution({"type": "choice", "probability": 0.7}, spec)
        self.assertIsNone(answer_distribution({"type": "refusal"}, spec))
        verdict = specs()["verdict"]
        distribution = answer_distribution({
            "type": "choice",
            "choice": "malicious",
            "probabilities": {"malicious": 0.5, "false_positive": 0.25, "cannot_tell": 0.25},
        }, verdict)
        self.assertAlmostEqual(sum(distribution), 1.0)
        self.assertAlmostEqual(distribution[0], 0.5)

    def test_embedded_systemone_wire_specs_are_accepted(self):
        wire = {
            "verdict": {
                "type": "choice",
                "instructions": "Which verdict fits?",
                "criteria": {"malicious": "malicious", "false_positive": "false_positive"},
            }
        }
        parsed = parse_embedded_specs("prefix Questions: " + json.dumps(wire))
        self.assertEqual(parsed["verdict"].type, "choice")
        self.assertEqual(parsed["verdict"].options, ("malicious", "false_positive"))

    def test_convert_rows_rejects_mixed_question_packs(self):
        answers = {"is_malicious": {"type": "noul", "probability": 1.0}}
        first = chat_row(answers)
        second = chat_row(answers)
        second["messages"][0]["content"] = second["messages"][0]["content"].replace(
            "Is the activity malicious?", "Changed prompt?")
        with self.assertRaisesRegex(ValueError, "different question pack"):
            convert_scene1_rows([first, second], "train")

    def test_real_soc_triage_contract_row_converts_every_question(self):
        try:
            from scene1.contract import dumps as contract_dumps
            from scene1.contract import message_prefix, questions, target_answers
        except ImportError:  # unittest discover -s scene1 puts scene1 itself on sys.path
            from contract import dumps as contract_dumps
            from contract import message_prefix, questions, target_answers

        pack = questions()
        state = {
            "schema": "1triage.state/v1",
            "alerts": [{"rule": {"name": "synthetic integration"},
                        "entities": [], "severity": "high"}],
            "facts": [],
        }
        labels = {
            "is_malicious": True,
            "verdict": "malicious",
            "severity": "High",
            "needs_human": True,
            "attack_tactic": "initial_access",
            "is_prompt_injection": False,
            "needs_more_context": False,
        }
        messages = message_prefix(state, pack)
        messages.append({"role": "assistant", "content": contract_dumps({
            "answers": target_answers(labels, pack)})})
        examples, skipped = convert_scene1_row({"messages": messages}, 0, "train")
        self.assertEqual(len(examples), len(pack))
        self.assertEqual(len(pack), 7)
        self.assertFalse(skipped)
        attack_tactic = next(example for example in examples
                             if example.question.name == "attack_tactic")
        self.assertEqual(len(attack_tactic.candidates), 16)


class MetricsTest(unittest.TestCase):
    def test_metrics_and_temperature_are_dependency_free(self):
        logits = [(5.0, -5.0), (-4.0, 4.0)]
        targets = [(1.0, 0.0), (0.0, 1.0)]
        metrics = classification_metrics(logits, targets)
        self.assertEqual(metrics["count"], 2)
        self.assertEqual(metrics["accuracy"], 1.0)
        self.assertEqual(metrics["macro_f1"], 1.0)
        self.assertLess(metrics["cross_entropy"], 0.02)
        self.assertLess(metrics["brier"], 0.001)

        overconfident_wrong = cross_entropy((5.0, -5.0), (0.0, 1.0), 1.0)
        self.assertGreater(overconfident_wrong, 4.9)
        temperature = fit_temperature([(5.0, -5.0)], [(0.0, 1.0)])
        self.assertGreater(temperature, 1.0)
        self.assertLessEqual(
            cross_entropy((5.0, -5.0), (0.0, 1.0), temperature),
            overconfident_wrong,
        )

    def test_summarize_records_reports_per_question_metrics(self):
        records = [
            ScoredGroup("verdict", (2.0, 0.0, -1.0), (1.0, 0.0, 0.0)),
            ScoredGroup("verdict", (0.0, 2.0, -1.0), (0.0, 1.0, 0.0)),
            ScoredGroup("is_malicious", (1.0, 0.0), (1.0, 0.0)),
        ]
        summary = summarize_records(records)
        self.assertEqual(summary["overall"]["count"], 3)
        self.assertEqual(summary["per_question"]["verdict"]["count"], 2)
        self.assertEqual(summary["per_question"]["verdict"]["accuracy"], 1.0)
        self.assertTrue(math.isfinite(summary["macro_question_f1"]))


class TorchBackendMockTest(unittest.TestCase):
    def test_collate_uses_only_first_truncation_and_preserves_groups(self):
        calls = []

        class MockTokenizer:
            def __call__(self, **kwargs):
                calls.append(kwargs)
                return {"input_ids": [[1] * len(text) for text in kwargs["text"]]}

        examples = [make_example("verdict"), make_example("is_malicious")]
        encoded, metadata = collate_examples(examples, MockTokenizer(), 128)
        self.assertEqual(len(encoded["input_ids"]), 5)
        self.assertEqual(metadata.group_sizes, (3, 2))
        self.assertEqual(metadata.target_indices, (0, 0))
        kwargs = calls[0]
        self.assertEqual(kwargs["truncation"], "only_first")
        self.assertEqual(kwargs["max_length"], 128)
        self.assertEqual(kwargs["return_tensors"], "pt")
        self.assertEqual(len(kwargs["text"]), 5)
        self.assertEqual(len(kwargs["text_pair"]), 5)
        self.assertEqual(kwargs["text"][0], kwargs["text"][1])
        self.assertNotEqual(kwargs["text_pair"][0], kwargs["text_pair"][1])
        self.assertIn("Question:", kwargs["text"][0])

    def test_mocked_nli_model_uses_entailment_logit_not_label_order_assumption(self):
        class MockModel:
            config = SimpleNamespace(label2id={"contradiction": 2, "neutral": 1, "entailment": 0})

            def __call__(self, **_batch):
                return SimpleNamespace(logits=[[9.0, 1.0, 0.0], [4.0, 3.0, 2.0]])

        model = MockModel()
        output = model()
        self.assertEqual(entailment_index(model.config), 0)
        self.assertEqual(candidate_scores(output.logits, model.config), [9.0, 4.0])
        self.assertEqual(grouped_score_lists(candidate_scores(output.logits, model.config), (1, 1)),
                         [(9.0,), (4.0,)])

    def test_validation_calibration_split_keeps_all_questions_for_a_state_together(self):
        examples = [
            make_example("verdict", "state-b", 1),
            make_example("is_malicious", "state-b", 1),
            make_example("verdict", "state-a", 0),
            make_example("is_malicious", "state-a", 0),
        ]
        calibration, heldout = split_validation_calibration(examples, 0.5)
        self.assertEqual(len(calibration), 2)
        self.assertEqual(len(heldout), 2)
        self.assertEqual(len({example.state_hash for example in calibration}), 1)
        self.assertEqual(len({example.state_hash for example in heldout}), 1)
        self.assertEqual({example.question.name for example in calibration},
                         {"verdict", "is_malicious"})

    def test_training_settings_reject_invalid_values(self):
        with self.assertRaises(ValueError):
            TrainingSettings(max_length=8).validate()
        with self.assertRaises(ValueError):
            TrainingSettings(score_mode="bogus").validate()

    def test_training_rejects_mixed_candidate_template_versions_before_importing_torch(self):
        train = [make_example("verdict", "state-train", 0)]
        validation = [replace(make_example("verdict", "state-validation", 0),
                              candidate_template_version="experiment-v2")]
        with self.assertRaisesRegex(ValueError, "mix candidate template versions"):
            train_cross_encoder(train, validation, "unused", TrainingSettings())


class ConversionCliTest(unittest.TestCase):
    def test_convert_cli_writes_grouped_jsonl_and_manifest_without_row_echoes(self):
        root = Path(__file__).resolve().parents[2]
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            data = work / "data"
            data.mkdir()
            row = chat_row({
                "is_malicious": {"type": "noul", "probability": 1.0},
                "verdict": {"type": "choice", "choice": "malicious"},
                "severity": {"type": "refusal"},
            })
            for split in ("train", "validation"):
                (data / f"{split}.jsonl").write_text(json.dumps(row) + "\n", encoding="utf-8")
            out = work / "out"
            result = subprocess.run(
                [sys.executable, str(root / "scene1/systemone/convert.py"),
                 "--data", str(data), "--out", str(out)],
                cwd=root,
                check=False,
                text=True,
                capture_output=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            summary = json.loads(result.stdout)
            self.assertEqual(summary["train_groups"], 2)
            self.assertEqual(summary["validation_groups"], 2)
            manifest = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["splits"]["train"]["input_rows"], 1)
            self.assertEqual(manifest["splits"]["train"]["groups"], 2)
            self.assertEqual(manifest["splits"]["train"]["skipped"]["severity:refusal_or_unlabeled"], 1)
            first = json.loads((out / "train.jsonl").read_text(encoding="utf-8").splitlines()[0])
            self.assertEqual(first["schema"], "scene1.systemone.example/v1")
            self.assertIn("state", first)
            self.assertIn("candidates", first)
            provenance = input_provenance(out)
            self.assertIn("train_jsonl_sha256", provenance)
            self.assertIn("conversion_manifest_sha256", provenance)
            with (out / "train.jsonl").open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(first) + "\n")
            with self.assertRaisesRegex(ValueError, "hash does not match"):
                input_provenance(out)

    def test_convert_cli_rejects_mixed_packs_before_writing_outputs(self):
        root = Path(__file__).resolve().parents[2]
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            data = work / "data"
            data.mkdir()
            answers = {"is_malicious": {"type": "noul", "probability": 1.0}}
            train = chat_row(answers)
            validation = chat_row(answers)
            validation["messages"][0]["content"] = validation["messages"][0]["content"].replace(
                "Is the activity malicious?", "Changed validation prompt?")
            (data / "train.jsonl").write_text(json.dumps(train) + "\n", encoding="utf-8")
            (data / "validation.jsonl").write_text(json.dumps(validation) + "\n", encoding="utf-8")
            out = work / "out"
            result = subprocess.run(
                [sys.executable, str(root / "scene1/systemone/convert.py"),
                 "--data", str(data), "--out", str(out)],
                cwd=root,
                check=False,
                text=True,
                capture_output=True,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("different question packs", result.stderr)
            self.assertFalse(out.exists())


if __name__ == "__main__":
    unittest.main()
