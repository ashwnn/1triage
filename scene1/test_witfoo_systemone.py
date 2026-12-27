"""Unit tests for the WitFoo SystemOne prototype using synthetic schema-shaped rows."""
from __future__ import annotations

import math
import sys
import tempfile
import unittest
from collections import Counter
from pathlib import Path

import pyarrow as pa
import pyarrow.parquet as pq

SCENE1 = Path(__file__).resolve().parent
if str(SCENE1) not in sys.path:
    sys.path.insert(0, str(SCENE1))

import witfoo_systemone as witfoo


def synthetic_signal(**overrides):
    row = {name: "" for name in witfoo.SIGNAL_COLUMNS}
    row.update({
        "timestamp": 1722000000.0,
        "event_time": math.nan,
        "timestamp_source": "artifact.timeuuid",
        "origin": "live",
        "org_id": "ORG-SYNTH",
        "artifact_id": "synthetic-artifact-1",
        "message_type": "synthetic_event",
        "stream_name": "synthetic_stream",
        "pipeline": "synthetic_pipeline",
        "src_ip": "192.0.2.10",
        "dst_ip": "198.51.100.20",
        "src_port": "10000",
        "dst_port": "443",
        "protocol": "6",
        "src_host": "synthetic-host.example",
        "username": "synthetic-user",
        "action": "observe",
        "severity": "warning",
        "vendor_code": "SYN-1",
        "message_sanitized": "synthetic telemetry message",
        "label_binary": "benign",
        "label_confidence": 0.5,
        "attack_techniques": "[]",
        "attack_tactics": "[]",
        "defense_techniques": "[]",
        "suspicion_score": 0.0,
        "lifecycle_stage": "none",
        "disposition": "Unprocessed",
        "disposition_category": "automated",
        "is_false_positive": False,
        "status_name": "Unprocessed",
        "incident_ids": "[]",
        "matched_rules": "[]",
        "set_roles": "[]",
        "product_name": "Synthetic Product",
        "vendor_name": "Synthetic Vendor",
    })
    row.update(overrides)
    return row


class WitFooEvidenceTest(unittest.TestCase):
    def test_evidence_omits_answer_bearing_upstream_fields(self):
        row = synthetic_signal(
            label_binary="malicious",
            attack_tactics='["TA0006"]',
            incident_ids='["synthetic-incident"]',
            matched_rules='["synthetic rule outcome"]',
        )
        evidence = witfoo.raw_evidence(row)
        self.assertFalse(witfoo.evidence_keys(evidence) & witfoo.ANSWER_LEAKING_FIELDS)
        self.assertEqual(evidence["message"], "synthetic telemetry message")
        self.assertEqual(evidence["network"]["src_ip"], "192.0.2.10")
        self.assertEqual(evidence["telemetry_source"]["product"], "Synthetic Product")
        self.assertNotIn("origin", evidence)
        self.assertNotIn("incident_ids", evidence)

    def test_payload_is_canonical_and_uses_parser_identity_not_rule_outcome(self):
        row = synthetic_signal(
            matched_rules='["do not expose"]',
            message_sanitized="synthetic \\tORG-0004 telemetry message",
        )
        payload = witfoo.witfoo_payload(row, row["timestamp"], 4096)
        self.assertEqual(payload["schema"], "1triage.ingest/v1")
        self.assertEqual(payload["source"], "witfoo")
        self.assertTrue(payload["rule"]["id"].startswith("witfoo.synthetic_stream."))
        self.assertNotIn("do not expose", str(payload["rule"]))
        self.assertNotIn(row["artifact_id"], payload["external_id"])
        self.assertNotIn(row["org_id"], str(payload))
        self.assertIn("<org> telemetry", str(payload))
        self.assertIn("hosts", payload["entities"])
        self.assertIn("users", payload["entities"])
        self.assertIn("ips", payload["entities"])

    def test_message_truncation_preserves_head_and_tail(self):
        message = "head" + "x" * 240 + "tail"
        truncated, did_truncate, original = witfoo.truncate_message(message, 160)
        self.assertTrue(did_truncate)
        self.assertEqual(original, len(message))
        self.assertTrue(truncated.startswith("head"))
        self.assertTrue(truncated.endswith("tail"))
        self.assertIn("truncated", truncated)


class WitFooLabelTest(unittest.TestCase):
    def test_malicious_live_label_is_soft_and_downweighted(self):
        row = synthetic_signal(label_binary="malicious", attack_tactics='["TA0006", "TA0007"]')
        labels, weight = witfoo.weak_labels(row)
        self.assertEqual(weight, 0.45)
        self.assertIsInstance(labels["verdict"], dict)
        self.assertAlmostEqual(sum(labels["verdict"].values()), 1.0)
        self.assertLess(labels["is_malicious"], 0.75)
        self.assertIn("credential_access", labels["attack_tactic"])
        self.assertIn("cannot_tell", labels["attack_tactic"])

    def test_benign_missing_tactic_and_severity_stay_missing(self):
        row = synthetic_signal(label_binary="benign", severity="", attack_tactics="[]")
        labels, weight = witfoo.weak_labels(row)
        self.assertEqual(weight, 0.15)
        self.assertNotIn("attack_tactic", labels)
        self.assertNotIn("severity", labels)
        self.assertLess(labels["is_malicious"], 0.1)

    def test_historical_incident_lead_is_lower_confidence_than_live_lead(self):
        live = synthetic_signal(label_binary="malicious")
        historical = synthetic_signal(origin="incident_lead", label_binary="malicious")
        live_labels, live_weight = witfoo.weak_labels(live)
        historical_labels, historical_weight = witfoo.weak_labels(historical)
        self.assertLess(historical_weight, live_weight)
        self.assertLess(historical_labels["is_malicious"], live_labels["is_malicious"])

    def test_analyst_false_positive_overrides_correlation_softly(self):
        row = synthetic_signal(
            label_binary="malicious",
            attack_tactics='["TA0006"]',
            disposition="False Positive",
            disposition_category="false-positive",
            is_false_positive=True,
        )
        labels, weight = witfoo.weak_labels(row)
        self.assertLessEqual(weight, 0.35)
        self.assertLess(labels["is_malicious"], 0.1)
        self.assertGreater(labels["verdict"]["false_positive"], 0.5)
        self.assertNotIn("attack_tactic", labels)


class WitFooGroupingAndSelectionTest(unittest.TestCase):
    def test_capped_proportional_allocation_respects_availability(self):
        counts = {("live", "benign", "org-a", "2024-01-01", "stream-a"): 100,
                  ("live", "benign", "org-b", "2024-01-02", "stream-b"): 20,
                  ("live", "benign", "org-c", "2024-01-03", "stream-c"): 20}
        allocation = witfoo.allocate_capped_strata(counts, 30, 1.0, 1.0, 1.0, "unit-test")
        self.assertEqual(sum(allocation.values()), 30)
        for key, count in counts.items():
            self.assertLessEqual(allocation[key], count)
        self.assertGreater(allocation[("live", "benign", "org-a", "2024-01-01", "stream-a")],
                           allocation[("live", "benign", "org-b", "2024-01-02", "stream-b")])

    def test_stream_cap_returns_shortfall_instead_of_relaxing_cap(self):
        counts = {
            ("live", "suspicious", "org-a", "2024-01-01", "dominant"): 1000,
            ("live", "suspicious", "org-a", "2024-01-01", "rare-a"): 20,
            ("live", "suspicious", "org-a", "2024-01-01", "rare-b"): 20,
        }
        allocation = witfoo.allocate_capped_strata(counts, 100, 0.35, 1.0, 1.0, "unit-test")
        by_stream = Counter()
        for key, count in allocation.items():
            by_stream[key[4]] += count
        self.assertLessEqual(by_stream["dominant"], 35)
        self.assertLessEqual(sum(allocation.values()), 75)
        self.assertGreater(sum(allocation.values()), 0)

    def test_org_cap_returns_shortfall_instead_of_relaxing_cap(self):
        counts = {
            ("live", "benign", "org-dominant", "2024-01-01", "stream-a"): 1000,
            ("live", "benign", "org-rare", "2024-01-02", "stream-b"): 30,
        }
        allocation = witfoo.allocate_capped_strata(counts, 100, 1.0, 0.40, 1.0, "unit-test")
        by_org = Counter()
        for key, count in allocation.items():
            by_org[key[2]] += count
        self.assertLessEqual(by_org["org-dominant"], 40)
        self.assertLessEqual(sum(allocation.values()), 70)

    def test_stratified_selection_is_deterministic_and_capped(self):
        rows = [synthetic_signal(artifact_id=f"artifact-{index}") for index in range(6)]
        key = witfoo.stratum_key(rows[0])
        with tempfile.TemporaryDirectory() as directory:
            live = Path(directory) / "live.parquet"
            incident = Path(directory) / "missing-incident.parquet"
            pq.write_table(pa.Table.from_pylist(rows), live)
            first = witfoo.select_stratified_records(live, incident, {key: 2}, "unit-test", batch_size=2)
            second = witfoo.select_stratified_records(live, incident, {key: 2}, "unit-test", batch_size=2)
        self.assertEqual(len(first), 2)
        self.assertEqual([item[2] for item in first], [item[2] for item in second])
        self.assertEqual(len({item[2] for item in first}), 2)

    def test_incident_leakage_groups_are_artifact_independent(self):
        first = synthetic_signal(artifact_id="a", incident_ids='["incident-one"]')
        second = synthetic_signal(artifact_id="b", incident_ids='["incident-one"]')
        first_group, first_method = witfoo.leakage_group(first)
        second_group, second_method = witfoo.leakage_group(second)
        self.assertEqual(first_group, second_group)
        self.assertEqual(first_method, second_method)
        self.assertEqual(first_method, "incident")

    def test_time_split_keeps_groups_together(self):
        items = []
        for index, epoch in enumerate((1000000000, 1000000100, 1000086400, 1000172800)):
            for artifact in range(2):
                record = synthetic_signal(artifact_id=f"{index}-{artifact}", timestamp=float(epoch))
                items.append({"record": record, "group": f"group-{index}", "epoch": float(epoch)})
        splits = witfoo.assign_time_splits(items, validation_percent=50)
        self.assertEqual(splits["group-3"], "validation")
        self.assertEqual(splits["group-0"], "train")
        self.assertIn(splits["group-1"], ("train", "validation"))
        self.assertEqual(len(set(splits.values())), 2)


class WitFooTimeTest(unittest.TestCase):
    def test_incident_lead_uses_embedded_iso_time_before_correlation_fallback(self):
        row = synthetic_signal(
            origin="incident_lead",
            timestamp=1722000000.0,
            message_sanitized='{"@timestamp":"2023-05-02T03:04:05Z","message":"synthetic"}',
        )
        epoch, method = witfoo.event_time(row)
        self.assertEqual(method, "embedded_iso")
        self.assertEqual(epoch, 1682996645.0)

    def test_incident_lead_uses_timeuuid_before_correlation_fallback(self):
        row = synthetic_signal(
            origin="incident_lead",
            timestamp=1722000000.0,
            artifact_id="7df2fc50-aa08-11ed-9234-010203040506",
            message_sanitized="synthetic message without an embedded date",
        )
        epoch, method = witfoo.event_time(row)
        self.assertEqual(method, "artifact_timeuuid_approx")
        self.assertEqual(epoch, 1676118896.789)

    def test_timeuuid_informs_incident_stratum_month(self):
        key = witfoo.stratum_key_values(
            1722000000.0, "incident_lead", "malicious", "org", "stream",
            None, "1e2affa0-f3d9-11ec-9234-010203040506")
        self.assertEqual(key[3], "2022-06")

    def test_live_row_uses_ingest_time_when_event_time_missing(self):
        row = synthetic_signal(origin="live", timestamp=1722000000.0)
        epoch, method = witfoo.event_time(row)
        self.assertEqual(epoch, 1722000000.0)
        self.assertEqual(method, "live_ingest_time")


if __name__ == "__main__":
    unittest.main()
