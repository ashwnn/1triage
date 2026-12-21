import json
import tempfile
import unittest
from collections import defaultdict
from pathlib import Path
from unittest.mock import patch

from baseline import macro_f1, summarize
from benchmark import leaderboard, matched_reduction
from benchmark_data import Overlap, halo_row
from checkpoints import resolve_checkpoint
from build_data import UNTIMED, Row, hf_rows, similarity_rows, split_rows
from contract import message_prefix, questions, target_answers
from eval_similarity import retrieval_metrics
from serve import validated_answers
from train_decision import fit_row, tokenize_row


class Scene1Test(unittest.TestCase):
    def test_validation_restores_only_omitted_zero_mass_options(self):
        specs = {"verdict": questions()["verdict"]}
        response = {"verdict": {"type": "choice", "choice": "malicious",
                                "probabilities": {"malicious": 1.0}}}
        answer = validated_answers(response, specs)["verdict"]
        self.assertEqual(answer["probabilities"]["false_positive"], 0.0)
        response["verdict"]["probabilities"]["malicious"] = .5
        with self.assertRaisesRegex(ValueError, "sum to one"):
            validated_answers(response, specs)
        response["verdict"]["probabilities"]["not_an_option"] = .5
        with self.assertRaisesRegex(ValueError, "invalid distribution"):
            validated_answers(response, specs)

    def test_matched_reduction_excludes_unshared_recall(self):
        point = {"n_positive": 100, "n_alerts": 200}
        first = {"targets": [point], "test_set_oracle_curve": [
            {"recall": .99, "precision": .75}, {"recall": 1, "precision": .625}]}
        second = {"targets": [point], "test_set_oracle_curve": [{"recall": 1, "precision": .5}]}
        metrics = {"test_missed_review_required": 0}
        self.assertEqual(matched_reduction([(first, metrics), (second, metrics)]), (1, [.4, 0]))

    def test_leaderboard_includes_native_deterministic_baseline(self):
        point = {"target_recall": .99, "calibration_recall": 1, "n_alerts": 4,
                 "n_positive": 2, "recall": 1, "escalated_alerts": 3, "missed_count": 0}
        analysis = {"primary_target": .99,
                    "arms": {key: {"targets": [point]} for key in ("model", "deterministic")},
                    "classification": {"unenriched": {"verdict": {"confusion_matrix": {
                        "malicious": {"malicious": 2}, "false_positive": {"malicious": 1, "false_positive": 1}}}}},
                    "calibration": {}}
        with tempfile.TemporaryDirectory() as tmp, patch("benchmark.SUITES", {}), patch("benchmark.EXTERNAL", ("oracle",)):
            path = Path(tmp) / "Scene1" / "oracle"
            path.mkdir(parents=True)
            (path / "analysis.json").write_text(json.dumps(analysis))
            (path / "manifest.json").write_text('{"status":"completed"}')
            (path / "scored.jsonl").write_text(
                '{"arm":"unenriched","features":{"alert_id":"alert"},"status":"scored"}\n')
            report = leaderboard(Path(tmp), ["Scene1"])
        self.assertIn("| oracle | off | 1triage deterministic | — | — | — | — | — |", report)
        self.assertIn("| oracle | off | Scene1 | 1/1 | 0.733 | 100.0% | — | — |", report)

    def test_benchmark_overlap_ignores_volatile_log_fields(self):
        ref = {"log_window": "2026-10-04T15:15:18Z ssh login for admin from 192.0.2.1; "
                             "ssh connection closed by remote service after authentication failure"}
        candidate = {"log_window": ref["log_window"].replace("192.0.2.1", "203.0.113.7")
                     .replace("15:15:18", "10:41:22")}
        overlap = Overlap()
        overlap.add(ref)
        self.assertEqual(overlap.match(ref), "exact")
        self.assertEqual(overlap.match(candidate), "near")
        self.assertIsNone(overlap.match({"log_window": "privileged access approved during change"}))

    def test_halo_fixture_uses_only_initial_alert(self):
        answer = {"alert": {"timestamp_utc": "2026-11-10T12:34:00Z", "user_id": "test-user",
                            "device_id": None, "source_ip": "192.0.2.1",
                            "signals": ["unfamiliar_device"], "target_app": "crm", "geo_country": "NL"},
                  "variant": "unresolved", "note_pair_id": "test-pair", "group_id": "test-group",
                  "reference": {"gold_rationale": "answer key"}, "telemetry": {"private": True}}
        fixture, label = halo_row({"id": "test", "answer": json.dumps(answer)})
        self.assertEqual(fixture["raw"], {"signals": ["unfamiliar_device"], "target_app": "crm",
                                         "geo_country": "NL"})
        self.assertEqual(label["group"], "test-pair")
        self.assertEqual(label["verdict"], "cannot_tell")
        self.assertTrue(label["review_required"])

    def test_retrieval_ranks_positive_without_self_match(self):
        pairs = [{"sentence1": "a", "sentence2": "b", "label": 1},
                 {"sentence1": "a", "sentence2": "c", "label": 0}]
        scores = [[1.0, 0.5, 0.6], [0.5, 1.0, 0.1], [0.6, 0.1, 1.0]]
        self.assertEqual(retrieval_metrics(pairs, scores, ["a", "b", "c"], (1, 2)),
                         {"queries": 1, "documents": 3, "mrr": 0.5, "recall@1": 0, "recall@2": 1})

    def test_contract_and_supervision_boundary(self):
        specs = questions()
        state = {"schema": "1triage.state/v1", "alerts": [{"note": "data only"}], "facts": []}
        messages = message_prefix(state, specs)
        self.assertEqual(json.loads(messages[1]["content"]), state)
        target = target_answers({"verdict": "suspicious", "severity": "Medium", "needs_human": True}, specs)
        answers = validated_answers(target, specs)
        self.assertEqual(answers["attack_tactic"]["type"], "refusal")
        self.assertEqual(answers["severity"]["score"], 2)
        self.assertEqual(answers["verdict"]["confidence"], 1)
        target["verdict"]["probabilities"]["malicious"] = 1
        with self.assertRaises(ValueError):
            validated_answers(target, specs)

        class Tokenizer:
            def apply_chat_template(self, turns, tokenize, add_generation_prompt):
                return [1, 2, 3] if add_generation_prompt else [1, 2, 3, 4, 5]

        messages.append({"role": "assistant", "content": "{}"})
        self.assertEqual(tokenize_row({"messages": messages}, Tokenizer())["completion_mask"],
                         [0, 0, 0, 1, 1])

    def test_split_family_and_time(self):
        def row(family, date):
            return Row("soc", family, date, "generic", {}, {})
        data = [row("a", "2025-01-01"), row("a", "2025-02-01"), row("b", "2025-01-02"),
                row("b", "2025-03-01"), Row("siem", "foo", UNTIMED, "generic", {}, {})]
        splits, embargo = split_rows(data)
        self.assertEqual({r.family for r in splits["train"]}, {"a", "foo"})
        self.assertEqual({r.family for r in splits["validation"]}, {"b"})
        self.assertEqual(embargo["soc"], 1)
        self.assertLess(max(r.time for r in splits["train"]),
                        min(r.time for r in splits["validation"]))

    def test_hf_post_disposition_fields_are_not_state(self):
        soc = {"timestamp": "2025-01-01", "source": "Splunk", "rule_name": "New host",
               "asset": "newhost", "asset_criticality": 3, "severity": "low",
               "rule_category": "auth", "false_positive": False, "analyst": "SECRET_MARKER",
               "escalated": True, "time_to_close": "SECRET_MARKER"}
        siem = {"text": "named: record observed", "label": "benign", "attack_type": "SECRET_MARKER"}
        with tempfile.TemporaryDirectory() as directory, patch(
            "build_data.fetch", side_effect=[json.dumps(soc), json.dumps(siem)]
        ):
            rows = list(hf_rows(Path(directory)))
        self.assertEqual(rows[0].labels, {"verdict": "cannot_tell"})
        self.assertNotIn("SECRET_MARKER", json.dumps([r.native() for r in rows]))

    def test_similarity_pairs_and_missing_f1(self):
        members = {("splunk", f"case-{i}"): f"s{i}" for i in (0, 1)}
        members |= {("sentinel", f"case-{i}"): f"m{i}" for i in (0, 1)}
        pairs = list(similarity_rows({"case": members}))
        labels = defaultdict(set)
        for r in pairs:
            labels[r["sentence1"]].add(r["label"])
        self.assertEqual(len(pairs), 8)
        self.assertTrue(all(values == {0, 1} for values in labels.values()))
        self.assertAlmostEqual(macro_f1({"malicious": {"malicious": 1, "missing": 1}}), 2 / 3)

    def test_analysis_without_contrast_pairs(self):
        target = {"target_recall": 0.99, "n_alerts": 4, "n_positive": 2, "missed_count": 1,
                  "escalated_alerts": 2, "calibration_recall": 1, "recall": 0.5}
        analysis = {"arms": {"model": {"targets": [target]}}, "primary_target": 0.99,
                    "classification": {}, "calibration": {}, "contrast_pairs": None}
        result = summarize(analysis)["model"]
        self.assertEqual(result["test_benign_workload_reduction"], 0.5)
        self.assertIsNone(result["pooled_contrast_pair_ordering_accuracy"])

    def test_fit_preserves_completion_and_facts(self):
        class Tokenizer:
            def apply_chat_template(self, turns, tokenize, add_generation_prompt):
                return list("".join(turn["content"] for turn in turns))

        state = {"alerts": [{"raw_payload_untrusted_data": "t" * 4000, "metadata": {"extra": "x"}}],
                 "facts": [{"key": "known_good"}],
                 "meta": {"truncation": {"strings_truncated": 0, "raw_payloads_omitted": 0,
                                         "metadata_omitted": 0}}}
        row = {"messages": [{"role": "system", "content": "instructions"},
                            {"role": "user", "content": json.dumps(state)},
                            {"role": "assistant", "content": '{"answers":{}}'}]}
        original, encoded = fit_row(row, Tokenizer(), 900)
        self.assertGreater(original, 900)
        self.assertLessEqual(len(encoded["input_ids"]), 900)
        self.assertIn("known_good", "".join(encoded["input_ids"]))
        self.assertIn("tttt", "".join(encoded["input_ids"]))
        self.assertEqual("".join(t for t, use in zip(encoded["input_ids"], encoded["completion_mask"])
                                 if use), '{"answers":{}}')
        self.assertIsNone(fit_row(row, Tokenizer(), 5)[1])
        self.assertEqual(json.loads(row["messages"][1]["content"]), state)

    def test_checkpoint_selection_skips_incomplete_newest(self):
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory)
            older = out / "checkpoint-25"
            older.mkdir()
            (out / "checkpoint-50").mkdir()
            for name in ("optimizer.pt", "scheduler.pt", "rng_state.pth", "trainer_state.json",
                         "adapter_model.safetensors"):
                (older / name).write_text("{}")
            self.assertEqual(resolve_checkpoint(out, "latest"), str(older))
            self.assertEqual(resolve_checkpoint(out, str(older)), str(older))
            with self.assertRaises(ValueError):
                resolve_checkpoint(out, None)
            with self.assertRaises(ValueError):
                resolve_checkpoint(out, str(out / "checkpoint-50"))


if __name__ == "__main__":
    unittest.main()
