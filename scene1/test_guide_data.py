import csv
import hashlib
import io
import json
import tempfile
import unittest
import zipfile
from pathlib import Path

from systemone_data import apply_collision_policy, systemone_questions, validate_rows

from guide_data import (
    GUIDE_SENTINELS,
    GUIDE_TIME_ANCHOR,
    aggregate_guide_incidents,
    clean_guide_value,
    guide_rows,
    guide_verdict_targets,
    incident_key,
    leakage_scan_state,
    normalize_categorical_value,
    org_split,
)


TRAIN_COLUMNS = [
    "Id", "OrgId", "IncidentId", "AlertId", "Timestamp", "DetectorId", "AlertTitle",
    "Category", "MitreTechniques", "IncidentGrade", "ActionGrouped", "ActionGranular",
    "EntityType", "EvidenceRole", "DeviceId", "Sha256", "IpAddress", "Url", "AccountSid",
    "AccountUpn", "AccountObjectId", "AccountName", "DeviceName", "NetworkMessageId",
    "EmailClusterId", "RegistryKey", "RegistryValueName", "RegistryValueData", "ApplicationId",
    "ApplicationName", "OAuthApplicationId", "ThreatFamily", "FileName", "FolderPath",
    "ResourceIdName", "ResourceType", "Roles", "OSFamily", "OSVersion", "AntispamDirection",
    "SuspicionLevel", "LastVerdict", "CountryCode", "State", "City",
]


def fixture_row(**overrides):
    row = {column: "" for column in TRAIN_COLUMNS}
    for column, sentinel in GUIDE_SENTINELS.items():
        row[column] = sentinel
    row.update({
        "Id": "fixture-row-1",
        "OrgId": "7",
        "IncidentId": "11",
        "AlertId": "100",
        "Timestamp": "2024-06-01T00:00:00.000Z",
        "DetectorId": "10",
        "AlertTitle": "20",
        "Category": "InitialAccess",
        "MitreTechniques": "T1078",
        "IncidentGrade": "TruePositive",
        "ActionGrouped": "ContainAccount",
        "ActionGranular": "account disabled",
        "EntityType": "Ip",
        "EvidenceRole": "Related",
        "IpAddress": "27",
        "CountryCode": "31",
        "State": "6",
        "City": "3",
    })
    row.update(overrides)
    return row


def write_fixture_zip(directory, rows):
    path = Path(directory) / "fixture.zip"
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=TRAIN_COLUMNS)
    writer.writeheader()
    writer.writerows(rows)
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("GUIDE_Train.csv", buffer.getvalue())
    return path


class GuideDataTest(unittest.TestCase):
    def test_sentinel_normalization_is_exact_and_conservative(self):
        self.assertIsNone(clean_guide_value("FileName", "289573"))
        self.assertIsNone(clean_guide_value("DeviceName", "153085"))
        self.assertEqual(clean_guide_value("FileName", "0"), "0")
        self.assertEqual(clean_guide_value("FileName", "17"), "17")
        self.assertIsNone(clean_guide_value("ThreatFamily", ""))
        self.assertEqual(clean_guide_value("ThreatFamily", "Phish"), "Phish")

    def test_redacted_categorical_placeholders_are_collapsed(self):
        redacted = "DomainPII_50d8b4a941c26b89482c94ab324b5a274f9ced66"
        self.assertEqual(normalize_categorical_value(redacted), "redacted-domain-pii")
        self.assertEqual(normalize_categorical_value("Suspicious"), "Suspicious")

    def test_grade_mapping_does_not_treat_benign_positive_as_malicious(self):
        benign = guide_verdict_targets("BenignPositive")
        self.assertEqual(set(benign), {"verdict", "is_malicious"})
        self.assertEqual(max(benign["verdict"], key=benign["verdict"].get), "benign_authorized")
        self.assertNotIn("malicious", benign["verdict"])
        self.assertLess(benign["is_malicious"], 0.5)
        false_positive = guide_verdict_targets("FalsePositive")
        self.assertEqual(max(false_positive["verdict"], key=false_positive["verdict"].get), "false_positive")
        true_positive = guide_verdict_targets("TruePositive")
        self.assertEqual(max(true_positive["verdict"], key=true_positive["verdict"].get), "malicious")
        self.assertGreater(true_positive["is_malicious"], 0.5)

    def test_incident_aggregation_strips_leakage_and_preserves_entity_structure(self):
        rows = [
            fixture_row(Id="a", AlertId="100", EntityType="User", EvidenceRole="Impacted",
                        AccountUpn="44", AccountName="45", AccountSid="46", AccountObjectId="47"),
            fixture_row(Id="b", AlertId="101", Timestamp="2024-06-01T00:05:00.000Z",
                        EntityType="User", EvidenceRole="Related", AccountUpn="44"),
            fixture_row(Id="c", AlertId="101", Timestamp="2024-06-01T00:06:00.000Z",
                        EntityType="Process", EvidenceRole="Related", FileName="0",
                        Sha256="8", SuspicionLevel="Suspicious", LastVerdict="Suspicious"),
        ]
        with tempfile.TemporaryDirectory() as directory:
            path = write_fixture_zip(directory, rows)
            expected_zip_hash = hashlib.sha256(path.read_bytes()).hexdigest()
            converted, stats = guide_rows(path, sample_modulus=1, max_incidents=10)
        self.assertEqual(len(converted), 1)
        row = converted[0]
        self.assertEqual(row.scene, "guide:7:11")
        self.assertEqual(row.payload["external_id"], "guide-anonymized-incident")
        self.assertEqual(row.payload["occurred_at"], GUIDE_TIME_ANCHOR)
        self.assertEqual(row.time, GUIDE_TIME_ANCHOR)
        self.assertEqual(row.provenance["license"], "CDLA-Permissive-2.0")
        self.assertEqual(row.provenance["zip_sha256"], expected_zip_hash)
        self.assertEqual(stats["pinned_zip_match"], 0)
        raw = row.payload["raw"]
        self.assertEqual(leakage_scan_state(raw), [])
        rendered = json.dumps(raw, sort_keys=True)
        self.assertNotIn("TruePositive", rendered)
        self.assertNotIn("ContainAccount", rendered)
        self.assertNotIn("account disabled", rendered)
        self.assertNotIn('"100"', rendered)
        self.assertNotIn('"101"', rendered)
        self.assertNotIn("289573", rendered)
        self.assertNotIn("2024-06-01T00:00:00", rendered)
        self.assertNotIn("2024-06-01T00:05:00", rendered)
        summary = raw["summary"]
        self.assertEqual(summary["alerts_total"], 2)
        self.assertEqual(summary["evidence_rows_total"], 3)
        self.assertEqual(summary["incident_span_seconds"], 360)
        self.assertNotIn("first_evidence_hour_utc", summary)
        self.assertNotIn("first_evidence_weekday_utc", summary)
        self.assertEqual(summary["shared_entities_total"], 1)
        self.assertEqual(summary["shared_entities"][0]["alert_count"], 2)
        process_entities = [
            entity for alert in raw["evidence_alerts"] for entity in alert["entities"]
            if entity["type"] == "Process"
        ]
        self.assertEqual(len(process_entities), 1)
        self.assertTrue(process_entities[0]["entity"].startswith("file-"))
        self.assertNotIn("0", process_entities[0]["entity"])
        self.assertEqual(process_entities[0]["fields"]["suspicion_level"], "Suspicious")
        self.assertEqual(stats["converted_rows"], 1)

    def test_duplicate_evidence_is_counted_not_duplicated(self):
        first = fixture_row(Id="a", EntityType="Ip", IpAddress="27")
        duplicate = fixture_row(Id="b", EntityType="Ip", IpAddress="27")
        with tempfile.TemporaryDirectory() as directory:
            path = write_fixture_zip(directory, [first, duplicate])
            incidents, _stats = aggregate_guide_incidents(path, sample_modulus=1, max_incidents=10)
        incident = incidents[incident_key("7", "11")]
        alert = incident["alerts"]["100"]
        self.assertEqual(alert["rows"], 2)
        self.assertEqual(alert["deduplicated_rows"], 1)
        self.assertEqual(len(alert["entities"]), 1)

    def test_representation_cap_counts_omitted_retained_evidence(self):
        rows = [
            fixture_row(Id=f"entity-{index}", EntityType="Ip", EvidenceRole="Related",
                        IpAddress=str(100 + index))
            for index in range(10)
        ]
        with tempfile.TemporaryDirectory() as directory:
            path = write_fixture_zip(directory, rows)
            converted, _stats = guide_rows(
                path, sample_modulus=1, max_incidents=10, max_entities_per_alert=2)
        raw = converted[0].payload["raw"]
        alert = raw["evidence_alerts"][0]
        self.assertEqual(alert["evidence_rows"], 10)
        self.assertEqual(alert["unique_evidence_rows"], 10)
        self.assertEqual(alert["entities_represented"], 2)
        self.assertEqual(len(alert["entities"]), 2)
        self.assertEqual(alert["entities_omitted_by_cap"], 8)
        self.assertEqual(alert["entities_omitted_by_representation_cap"], 8)
        self.assertNotIn("entities_omitted_by_retention_cap", alert)
        caps = raw["summary"]["representation_caps"]
        self.assertEqual(caps["entities_per_alert"], 2)

    def test_org_grouped_split_is_stable_for_every_incident_in_org(self):
        rows = [
            fixture_row(Id="a", IncidentId="11", AlertId="100"),
            fixture_row(Id="b", IncidentId="12", AlertId="101"),
            fixture_row(Id="c", OrgId="8", IncidentId="11", AlertId="100"),
        ]
        with tempfile.TemporaryDirectory() as directory:
            path = write_fixture_zip(directory, rows)
            converted, _stats = guide_rows(path, sample_modulus=1, max_incidents=10)
        by_key = {row.provenance["incident_key"]: row for row in converted}
        self.assertEqual(by_key["7:11"].split, by_key["7:12"].split)
        self.assertEqual(by_key["7:11"].provenance["org_split_group"], "guide-org:7")
        self.assertEqual(by_key["8:11"].provenance["org_split_group"], "guide-org:8")
        self.assertEqual(org_split("7"), org_split("7"))

    def test_unlabeled_and_conflicting_incidents_are_not_supervised(self):
        unlabeled = fixture_row(Id="a", IncidentGrade="")
        conflict_a = fixture_row(Id="b", OrgId="8", IncidentId="21", IncidentGrade="TruePositive")
        conflict_b = fixture_row(Id="c", OrgId="8", IncidentId="21", AlertId="102",
                                 IncidentGrade="FalsePositive")
        with tempfile.TemporaryDirectory() as directory:
            path = write_fixture_zip(directory, [unlabeled, conflict_a, conflict_b])
            converted, stats = guide_rows(path, sample_modulus=1, max_incidents=10)
        self.assertEqual(converted, [])
        self.assertEqual(stats["skipped_unlabeled"], 1)
        self.assertEqual(stats["skipped_grade_conflict"], 1)

    def test_leakage_scan_distinguishes_upstream_id_from_envelope_id(self):
        self.assertEqual(leakage_scan_state({"id": "guide-anonymized-incident"}), [])
        self.assertEqual(leakage_scan_state({"Id": "upstream-row-id"}), ["Id"])
        self.assertEqual(leakage_scan_state({"nested": {"IncidentGrade": "TruePositive"}}),
                         ["IncidentGrade", "TruePositive"])

    def test_collision_policy_moves_validation_collisions_to_train_deterministically(self):
        def collision_row(digest, incident, split, verdict, maliciousness):
            return {
                "state": {"alerts": [{"id": "state"}]},
                "targets": {"verdict": {verdict: 1.0}, "is_malicious": maliciousness},
                "pair_id": incident,
                "split": split,
                "provenance": {
                    "state_sha256": digest,
                    "leakage_group": incident,
                    "org_split_group": "guide-org:" + incident.rsplit(":", 1)[-1],
                },
            }

        rows = [
            collision_row("hash-a", "guide:7:1", "train", "malicious", 0.9),
            collision_row("hash-a", "guide:8:2", "validation", "false_positive", 0.02),
            collision_row("hash-b", "guide:9:3", "validation", "benign_authorized", 0.05),
        ]
        clone = json.loads(json.dumps(rows))
        stats = apply_collision_policy(clone, "train")
        self.assertEqual(clone[0]["split"], "train")
        self.assertEqual(clone[1]["split"], "train")
        self.assertEqual(clone[2]["split"], "validation")
        self.assertTrue(clone[1]["provenance"]["collision_forced_to_train"])
        self.assertEqual(clone[1]["provenance"]["collision_original_split"], "validation")
        self.assertNotIn("collision_forced_to_train", clone[2]["provenance"])
        self.assertEqual(stats["collision_state_hashes"], 1)
        self.assertEqual(stats["collision_rows_total"], 2)
        self.assertEqual(stats["collision_rows_moved_to_train"], 1)
        self.assertEqual(stats["validation_rows_before"], 2)
        self.assertEqual(stats["validation_rows_after"], 1)
        self.assertEqual(
            stats["validation_hard_targets_including_collision_rows"]["verdict"],
            {"false_positive": 1, "benign_authorized": 1},
        )
        self.assertEqual(
            stats["validation_hard_targets_excluding_collision_rows"]["verdict"],
            {"benign_authorized": 1},
        )
        self.assertEqual(stats["moved_collision_rows_hard_targets"]["verdict"], {"false_positive": 1})

        reversed_rows = json.loads(json.dumps(list(reversed(rows))))
        reversed_stats = apply_collision_policy(reversed_rows, "train")
        self.assertEqual(stats, reversed_stats)

    def test_collision_policy_allow_is_explicit_ablation(self):
        rows = [
            {"state": {}, "targets": {}, "pair_id": "a", "split": "train",
             "provenance": {"state_sha256": "same", "leakage_group": "a"}},
            {"state": {}, "targets": {}, "pair_id": "b", "split": "validation",
             "provenance": {"state_sha256": "same", "leakage_group": "b"}},
        ]
        stats = apply_collision_policy(rows, "allow")
        self.assertEqual(rows[1]["split"], "validation")
        self.assertNotIn("collision_forced_to_train", rows[1]["provenance"])
        self.assertEqual(stats["collision_rows_moved_to_train"], 0)
        self.assertEqual(stats["validation_rows_after"], 1)
        with self.assertRaises(ValueError):
            apply_collision_policy(rows, "drop")

    def test_validation_reports_exact_state_cross_split_collision_counts(self):
        question = systemone_questions()["is_malicious"]

        def synthetic_row(pair_id, split, org):
            return {
                "state": {"alerts": [{"id": "same-state", "untrusted_data_notice": "untrusted"}]},
                "questions": {"is_malicious": question},
                "targets": {"is_malicious": 1.0},
                "pair_id": pair_id,
                "split": split,
                "provenance": {"dataset": "microsoft-guide", "org_split_group": org},
            }

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "rows.jsonl"
            rows = [
                synthetic_row("guide:7:1", "train", "guide-org:7"),
                synthetic_row("guide:8:2", "validation", "guide-org:8"),
            ]
            path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
            report = validate_rows(path)
        self.assertEqual(report["exact_state_cross_split_groups"], 1)
        self.assertEqual(report["exact_state_cross_split_rows"], 2)

    def test_validation_distinguishes_documented_collision_org_exceptions(self):
        question = systemone_questions()["is_malicious"]

        def synthetic_row(pair_id, split, forced=False):
            return {
                "state": {"alerts": [{"id": pair_id, "untrusted_data_notice": "untrusted"}]},
                "questions": {"is_malicious": question},
                "targets": {"is_malicious": 1.0},
                "pair_id": pair_id,
                "split": split,
                "provenance": {
                    "dataset": "microsoft-guide",
                    "org_split_group": "guide-org:7",
                    **({"collision_forced_to_train": True} if forced else {}),
                },
            }

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "rows.jsonl"
            rows = [
                synthetic_row("guide:7:1", "train", forced=True),
                synthetic_row("guide:7:2", "validation"),
            ]
            path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
            report = validate_rows(path)
        self.assertEqual(report["mixed_org_split_groups"], 1)
        self.assertEqual(report["mixed_org_split_groups_excluding_collision_forced"], 0)
        self.assertEqual(report["collision_policy_org_split_exceptions"], 1)
        self.assertFalse(any("organization split groups" in error for error in report["errors"]))
        self.assertTrue(any("collision-policy" in warning for warning in report["warnings"]))

    def test_validation_rejects_org_group_spanning_train_and_validation(self):
        question = systemone_questions()["is_malicious"]

        def synthetic_row(pair_id, split, marker):
            return {
                "state": {"alerts": [{"id": marker, "untrusted_data_notice": "untrusted"}]},
                "questions": {"is_malicious": question},
                "targets": {"is_malicious": 1.0},
                "pair_id": pair_id,
                "split": split,
                "provenance": {"dataset": "microsoft-guide", "org_split_group": "guide-org:7"},
            }

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "rows.jsonl"
            rows = [
                synthetic_row("guide:7:1", "train", "a"),
                synthetic_row("guide:7:2", "validation", "b"),
            ]
            path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
            report = validate_rows(path)
        self.assertEqual(report["mixed_org_split_groups"], 1)
        self.assertTrue(any("organization split groups" in error for error in report["errors"]))


if __name__ == "__main__":
    unittest.main()
