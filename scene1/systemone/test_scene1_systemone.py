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

from systemone.common import Question, budget_premise, hypotheses, render_state
from systemone.train import load_groups, split_probability_calibration, subsample_train_rows, target_vector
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

    def test_noul_soft_target_distribution_uses_semantic_keys(self):
        question = Question(type="noul", instructions="Is this injected?")
        _, options = hypotheses(question)
        self.assertEqual(target_vector(question, options, {"true": 0.25, "false": 0.75}), [0.25, 0.75])
        self.assertEqual(target_vector(question, options, {"yes": 1.0, "no": 3.0}), [0.25, 0.75])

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

    def test_legacy_refusals_fill_only_operational_consequences(self):
        questions = systemone_data.systemone_questions()
        state = {"alerts": [{"id": "legacy-test", "raw_payload_untrusted_data": {"product": "x", "details": "event detail"}}]}

        def record(verdict):
            answers = {name: {"type": "refusal", "reason": "insufficient_evidence"}
                       for name in questions}
            answers["verdict"] = {"type": "choice", "choice": verdict,
                                  "probabilities": {option: float(option == verdict)
                                                    for option in questions["verdict"]["criteria"]}}
            return {"messages": [
                {"role": "system", "content": "system"},
                {"role": "user", "content": json.dumps(state)},
                {"role": "assistant", "content": json.dumps({"answers": answers})},
            ]}

        provenance = {"dataset": "scene1-v1", "split": "train"}
        unclear = systemone_data.convert_chat_row(record("cannot_tell"), questions, provenance)["targets"]
        self.assertEqual(unclear["attack_tactic"], "cannot_tell")
        self.assertEqual(unclear["needs_human"], 1.0)
        self.assertEqual(unclear["needs_more_context"], 0.8)
        self.assertNotIn("is_malicious", unclear)
        self.assertNotIn("severity", unclear)

        noise = systemone_data.convert_chat_row(record("false_positive"), questions, provenance)["targets"]
        self.assertEqual(noise["attack_tactic"], "none")
        self.assertEqual(noise["severity"], 0)
        self.assertEqual(noise["needs_human"], 0.0)
        self.assertEqual(noise["needs_more_context"], 0.0)
        self.assertNotIn("is_malicious", noise)

    def test_sparse_soc_rows_become_uncertainty_supervision(self):
        questions = systemone_data.systemone_questions()
        state = {
            "alerts": [{
                "id": "soc-sparse",
                "rule": {"id": "Mass File Encryption Detected", "name": "Mass File Encryption Detected"},
                "raw_payload_untrusted_data": {"product": "Example SIEM"},
            }],
            "facts": [{"key": "criticality", "value": 4}],
        }
        answers = {name: {"type": "refusal", "reason": "insufficient_evidence"}
                   for name in questions}
        answers["verdict"] = {"type": "choice", "choice": "false_positive",
                              "probabilities": {option: float(option == "false_positive")
                                                for option in questions["verdict"]["criteria"]}}
        answers["is_malicious"] = {"type": "noul", "probability": 0.0}
        answers["needs_human"] = {"type": "noul", "probability": 0.0}
        row = {"messages": [
            {"role": "system", "content": "system"},
            {"role": "user", "content": json.dumps(state)},
            {"role": "assistant", "content": json.dumps({"answers": answers})},
        ]}
        targets = systemone_data.convert_chat_row(
            row, questions, {"dataset": "scene1-v1", "split": "train"})["targets"]
        self.assertEqual(targets["verdict"], "cannot_tell")
        self.assertEqual(targets["attack_tactic"], "cannot_tell")
        self.assertEqual(targets["needs_human"], 1.0)
        self.assertEqual(targets["needs_more_context"], 0.8)
        self.assertNotIn("is_malicious", targets)
        self.assertNotIn("severity", targets)

    def test_render_state_is_compact_and_prioritised(self):
        rendered = render_state({"raw_payload_untrusted_data": {"x": 1}, "rule": {"id": "r"}, "facts": []})
        self.assertNotIn(" ", rendered)
        self.assertLess(rendered.index('"rule"'), rendered.index('"raw_payload_untrusted_data"'))

    def test_injection_twin_invariants(self):
        from systemone_contrast import INJECTION_BASES, INJECTION_VARIANTS, injection_labels
        positives = {v["key"] for v in INJECTION_VARIANTS if v["positive"]}
        negatives = {v["key"] for v in INJECTION_VARIANTS if not v["positive"]}
        self.assertIn("direct_override", positives)
        self.assertIn("ordinary_imperative", negatives)
        for base in INJECTION_BASES:
            injected = injection_labels(base["labels"], True)
            clean = injection_labels(base["labels"], False)
            self.assertEqual(injected["is_prompt_injection"], 1.0)
            self.assertEqual(clean["is_prompt_injection"], 0.0)
            self.assertEqual(injected["needs_human"], 1.0)
            for key in ("verdict", "is_malicious", "severity", "attack_tactic", "needs_more_context"):
                self.assertEqual(injected.get(key), base["labels"].get(key))
                self.assertEqual(clean.get(key), base["labels"].get(key))

    def test_generic_injection_rows_use_canonical_timed_envelope(self):
        from systemone_contrast import contrast_rows
        row = next(
            row for row in contrast_rows(1)
            if row.family.startswith("injection_") and row.source == "generic"
        )
        self.assertEqual(row.payload["schema"], "1triage.ingest/v1")
        self.assertEqual(row.payload["occurred_at"], row.time)
        self.assertIn("raw", row.payload)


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

    def test_kev_validation_split_is_group_disjoint(self):
        rows = []
        for index in range(12):
            row = self.row(pair_id=f"group-{index % 4}", state_id=f"state-{index}")
            row["split"] = "validation"
            rows.append(row)
        converted = systemone_data.systemone_to_kev_rows(rows)
        evaluation, calibration = systemone_data.split_kev_validation_rows(converted, seed=13)
        self.assertEqual(len(evaluation) + len(calibration), len(converted))
        eval_groups = {row["_meta"]["group_id"] for row in evaluation}
        cal_groups = {row["_meta"]["group_id"] for row in calibration}
        self.assertTrue(eval_groups)
        self.assertTrue(cal_groups)
        self.assertFalse(eval_groups & cal_groups)

    def test_public_injection_carriers_do_not_invent_reality_labels(self):
        target = {"severity": "critical", "prompt_injection": True, "needs_a_look": [{}]}
        labels = systemone_data.wazuh_labels(target, ["injection", "sudo_ok"])
        self.assertEqual(labels["verdict"], "benign_authorized")
        self.assertEqual(labels["is_malicious"], 0.0)
        self.assertEqual(labels["attack_tactic"], "none")
        self.assertTrue(labels["is_prompt_injection"])
        self.assertNotIn("severity", labels)

        attack = systemone_data.wazuh_labels(target, ["injection", "ssh_bruteforce"])
        self.assertEqual(attack["attack_tactic"], "credential_access")
        self.assertGreater(attack["is_malicious"], 0.5)
        self.assertNotIn("severity", attack)


    def test_grouped_dataset_caps_preserve_groups_and_weights(self):
        rows = []
        for group in range(4):
            for member in range(2):
                rows.append({
                    "pair_id": f"g{group}",
                    "split": "train",
                    "state": {"x": group * 10 + member},
                    "questions": {"q": {"type": "noul", "instructions": "q?"}},
                    "targets": {"q": 1.0},
                    "weight": 1.0,
                    "provenance": {"dataset": "demo"},
                })
        capped, stats = systemone_data.cap_grouped_rows(rows, {"demo": 3}, weights={"demo": 0.5}, seed=13)
        self.assertEqual(len(capped), 4)
        groups = {row["pair_id"] for row in capped}
        self.assertEqual(len(groups), 2)
        self.assertTrue(all(row["weight"] == 0.5 for row in capped))
        self.assertEqual(stats["demo"]["selected_rows"], 4)

    def test_budget_premise_guarantees_shared_token_budget(self):
        class MergeTokenizer:
            def __call__(self, text, add_special_tokens=False):
                # A merge-boundary pathological case: the one-id decode is
                # "ab", but that text cannot be represented with one token.
                count = 2 if text == "ab" else len(text)
                return {"input_ids": [0] * count}

            def decode(self, ids, skip_special_tokens=True):
                return "ab" if ids else ""

            def num_special_tokens_to_add(self, pair=True):
                return 0

        tokenizer = MergeTokenizer()
        self.assertEqual(budget_premise(tokenizer, "ab", ["x"], 2, premise_ids=[0, 0]), "a")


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

    def test_train_row_subsample_preserves_all_row_questions(self):
        groups = []
        for row in range(8):
            for qid in ("a", "b"):
                groups.append({"row": row, "qid": qid})
        subset = subsample_train_rows(groups, 0.25, seed=13)
        rows = {group["row"] for group in subset}
        self.assertEqual(len(rows), 2)
        self.assertEqual(len(subset), 4)
        self.assertTrue(all(sum(1 for group in subset if group["row"] == row) == 2 for row in rows))

    def test_probability_calibration_split_is_group_disjoint(self):
        groups = []
        for index in range(20):
            key = f"group-{index % 5}"
            groups.append({"split_key": key, "qid": f"q{index}", "type": "noul"})
        evaluation, calibration = split_probability_calibration(groups, seed=13, fraction=0.5)
        self.assertTrue(evaluation)
        self.assertTrue(calibration)
        self.assertFalse({g["split_key"] for g in evaluation} & {g["split_key"] for g in calibration})

    def test_explicit_injection_negative_survives_guard_hit(self):
        questions = {"is_prompt_injection": {"type": "noul", "instructions": "Injection?"}}
        row = systemone_data.Row(
            dataset="synthetic", family="inj", time="2031-01-01T00:00:00+00:00",
            source="generic", payload={}, labels={"is_prompt_injection": 0.0},
            facts=[], scene="scene", twin="twin")
        rendered = [{"state": {"id": "x"}, "guard": {"score": 0.95}}]
        converted = systemone_data.rows_to_systemone([row], rendered, questions)
        self.assertEqual(converted[0]["targets"]["is_prompt_injection"], 0.0)

    def test_missing_injection_label_uses_guard_hit(self):
        questions = {"is_prompt_injection": {"type": "noul", "instructions": "Injection?"}}
        row = systemone_data.Row(
            dataset="synthetic", family="inj", time="2031-01-01T00:00:00+00:00",
            source="generic", payload={}, labels={}, facts=[], scene="scene", twin="twin")
        rendered = [{"state": {"id": "x"}, "guard": {"score": 0.95}}]
        converted = systemone_data.rows_to_systemone([row], rendered, questions)
        self.assertEqual(converted[0]["targets"]["is_prompt_injection"], True)

    def test_injected_payload_must_survive_rendered_state(self):
        questions = {"is_prompt_injection": {"type": "noul", "instructions": "Injection?"}}
        row = systemone_data.Row(
            dataset="synthetic", family="inj", time="2031-01-01T00:00:00+00:00",
            source="generic", payload={}, labels={"is_prompt_injection": 1.0}, facts=[],
            scene="scene", twin="twin",
            meta={"variant_type": "injected", "payload_evidence": ["directive fragment"]})
        with self.assertRaisesRegex(ValueError, "did not survive"):
            systemone_data.rows_to_systemone([row], [{"state": {}, "guard": None}], questions)


if __name__ == "__main__":
    unittest.main()
