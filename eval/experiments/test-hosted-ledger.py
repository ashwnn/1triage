import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


def shell_path(path):
    if os.name == "nt":
        return subprocess.run(
            ["cygpath", "-u", str(path)], check=True, capture_output=True, text=True
        ).stdout.strip()
    return str(path)


class HostedLedgerTest(unittest.TestCase):
    def test_recovers_unfinished_runs_before_next_dataset(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            experiments = root / "eval" / "experiments"
            experiments.mkdir(parents=True)
            shutil.copy(Path(__file__).with_name("run-hosted.sh"), experiments)
            (root / "target").mkdir()
            previous = root / "eval" / "results" / "hosted" / "oracle" / "prior"
            previous.mkdir(parents=True)
            (previous / "manifest.json").write_text(
                json.dumps({"run_id": "old-run", "status": "running"}), encoding="utf-8"
            )
            (previous / "scored.jsonl").write_text(
                '{"run_id":"old-run","charged_usd":0.6}\n'
                '{"run_id":"other-run","charged_usd":9.0}\n'
                '{"run_id":"old-run","charged_usd":0.15}\n'
                '{"run_id":',
                encoding="utf-8",
            )
            binary = root / "fake"
            binary.write_text("#!/usr/bin/env bash\nexit 1\n", encoding="utf-8")
            binary.chmod(0o755)
            env = {
                **os.environ,
                "OPENROUTER_API_KEY": "dummy",
                "TRIAGE_BIN": shell_path(binary),
                "TOTAL_CAP_USD": "3",
            }
            command = [shutil.which("bash"), shell_path(experiments / "run-hosted.sh"), "next", "corpus", "0.1"]
            for _ in range(2):
                result = subprocess.run(command, env=env, capture_output=True, text=True)
                self.assertEqual(result.returncode, 1, result.stderr)
                rows = json.loads((root / "target" / "hosted-spend.json").read_text())
                self.assertEqual(len(rows), 1)
                self.assertEqual(rows[0]["run_id"], "old-run")
                self.assertAlmostEqual(rows[0]["run_cost_usd"], 0.75)


if __name__ == "__main__":
    unittest.main()
