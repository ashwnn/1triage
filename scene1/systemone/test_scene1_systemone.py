"""Focused contract tests for Scene1 SystemOne data conversion and training helpers."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

SCENE1 = Path(__file__).resolve().parents[1]
if str(SCENE1) not in sys.path:
    sys.path.insert(0, str(SCENE1))

from systemone.common import Question, hypotheses, render_state
from systemone.train import load_groups, split_probability_calibration, target_vector
import systemone_data


class SystemOneContractTest(unittest.TestCase):
    def test_production_choice_criteria_match_wire_format(self):
        questions = systemone_data.systemone_questions()
        verdict = questions["verdict"]
        self.assertEqual(verdict["type"], "choice")
        self.assertTrue(verdict["criteria"])
        self.assertTrue(all(key == value for key, value in verdict["criteria"].items()))
        self.assertIn("cannot_tell", verdict["criteria"])

    def test_noul_hypothesis_order_is_yes_then_no(self):
        question = Question(type="noul", instructions="Is this malicious?", criteria="Malicious activity")
        texts, options = hypotheses(question)
        self.assertEqual(options, ["yes", "no"])
        self.assertIn("Answer: yes", texts[0])
        self.assertIn("Answer: no", texts[1])
        target = target_vector(question, options, 0.85)
        self.assertEqual(len(target), 2)
        self.assertAlmostEqual(target[0], 0.85)
        self.assertAlmostEqual(target[1], 0.15)

    def test_choice_soft_target_follows_criteria_order(self):
        question = Question(type="choice", instructions="Pick", criteria={"a": "a", "b": "b", "c": "c"})
        _, options = hypotheses(question)
        self.assertEqual(options, ["a", "b", "c"])
        self.assertEqual(target_vector(question, options, {"b": 0.2, "a": 0.8}), [0.8, 0.2, 0.0])

    def test_convert_answer_preserves_non_degenerate_choice_distribution(self):
        question = {"type": "choice", "criteria": {"x": "x", "y": "y"}}
        answer = {"type": "choice", "choice": "x", "probabilities": {"x": 0.8, "y": 0.2}}
        self.assertEqual(systemone_data.convert_answer(question, answer), {"x": 0.8, "y": 0.2})
        hard = {"type": "choice", "choice": "x", "probabilities": {"x": 1.0, "y": 0.0}}
        self.assertEqual(systemone_data.convert_answer(question, hard), "x")

    def test_render_state_is_compact_and_prioritised(self):
        rendered = render_state({"raw_payload_untrusted_data": {"x": 1}, "rule": {"id": "r"}, "facts": []})
        self.assertNotIn(" ", rendered)
        self.assertLess(rendered.index('"rule"'), rendered.index('"raw_payload_untrusted_data"'))


class KevExportTest(unittest.TestCase):
    def row(self, pair_id="pair", state_id="a"):
        return {
            "state": {"id": state_id, "raw_payload_untrusted_data": {"message": "synthetic"}},
            "questions": {
                "is_malicious": {"type": "noul", "instructions": "Is this malicious?"},
                "verdict": {"type": "choice", "instructions": "Verdict?", "criteria": {"malicious": "malicious", "false_positive": "false_positive"}},
            },
            "targets": {"is_malicious": 0.85, "verdict": {"malicious": 0.7, "false_positive": 0.3}},
            "pair_id": pair_id,
            "split": "train",
            "weight": 1.0,
            "provenance": {"dataset": "synthetic", "state_sha256": "abc123" * 10 + "ab"},
        }

    def test_kev_export_soft_targets_and_unique_ids(self):
        rows = [self.row(state_id="a"), self.row(state_id="b")]
        converted = systemone_data.systemone_to_kev_rows(rows)
        self.assertEqual(len(converted), 2)
        self.assertNotEqual(converted[0]["_meta"]["id"], converted[1]["_meta"]["id"])
        self.assertEqual(converted[0]["_meta"]["group_id"], "pair")
        self.assertEqual(converted[1]["_meta"]["group_id"], "pair")
        noul = converted[0]["questions"]["is_malicious"]
        self.assertEqual(noul["label"], True)
        self.assertAlmostEqual(noul["target"]["true"], 0.85)
        self.assertAlmostEqual(noul["target"]["false"], 0.15)
        choice = converted[0]["questions"]["verdict"]
        self.assertEqual(choice["label"], "malicious")
        self.assertAlmostEqual(choice["target"]["malicious"], 0.7)


class TrainingDataGuardTest(unittest.TestCase):
    def minimal_row(self, dataset="synthetic", leakage="group"):
        return {
            "state": {"id": "x"},
            "questions": {"is_malicious": {"type": "noul", "instructions": "Is this malicious?"}},
            "targets": {"is_malicious": 1.0},
            "pair_id": "pair",
            "split": "train",
            "provenance": {"dataset": dataset, "leakage_group": leakage},
        }

    def test_benchmark_rows_are_hard_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "rows.jsonl"
            row = self.minimal_row(dataset="mfaks", leakage="mfaks:x")
            path.write_text(json.dumps(row) + "\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "benchmark row"):
                load_groups(path)

    def test_probability_calibration_split_is_group_disjoint(self):
        groups = []
        for index in range(20):
            key = f"group-{index % 5}"
            groups.append({"split_key": key, "qid": f"q{index}", "type": "noul"})
        evaluation, calibration = split_probability_calibration(groups, seed=13, fraction=0.5)
        self.assertTrue(evaluation)
        self.assertTrue(calibration)
        self.assertFalse({g["split_key"] for g in evaluation} & {g["split_key"] for g in calibration})


if __name__ == "__main__":
    unittest.main()
