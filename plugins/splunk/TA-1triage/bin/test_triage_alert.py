#!/usr/bin/env python3
"""Unit tests for triage_alert.py using fake stdin/network objects."""

import contextlib
import gzip
import io
import json
import os
import tempfile
import unittest
import urllib.error
from unittest import mock

import triage_alert


class FakeResponse:
    def __init__(self, status=200):
        self.status = status
        self.closed = False

    def close(self):
        self.closed = True


class TriageAlertTest(unittest.TestCase):
    def setUp(self):
        self.temp_paths = []

    def tearDown(self):
        for path in self.temp_paths:
            try:
                os.unlink(path)
            except OSError:
                pass

    def temp_file(self, content, gzip_compress=False):
        fd, path = tempfile.mkstemp(prefix="splunk-results-", suffix=".csv")
        self.temp_paths.append(path)
        os.close(fd)
        data = content.encode("utf-8") if isinstance(content, str) else content
        if gzip_compress:
            with gzip.open(path, "wb") as handle:
                handle.write(data)
        else:
            with open(path, "wb") as handle:
                handle.write(data)
        return path

    def make_payload(self, results_file=None, configuration=None):
        config = {
            "base_url": "https://triage.example.test",
            "tenant_token": "tenant-secret",
            "installation_id": "splunk-prod-01",
        }
        if configuration:
            config.update(configuration)
        return {
            "server_host": "splunk.example.test:8089",
            "server_uri": "https://splunk.example.test:8089",
            "session_key": "splunk-session-secret",
            "results_file": results_file,
            "results_link": "https://splunk.example.test/app/search/@go?sid=123.456",
            "sid": "123.456",
            "search_name": "Demo detection",
            "owner": "soc",
            "app": "search",
            "configuration": config,
        }

    def run_action(self, payload_text, argv=None, fake_urlopen=None):
        calls = []

        def default_fake(request, timeout):
            calls.append((request, timeout))
            return FakeResponse(200)

        opener = fake_urlopen or default_fake
        stderr_buffer = io.StringIO()
        stdin = io.StringIO(payload_text)
        argv = argv or ["triage_alert.py", "--execute"]
        with mock.patch.dict(os.environ, {}, clear=True):
            with contextlib.redirect_stderr(stderr_buffer):
                rc = triage_alert.main(argv, stdin=stdin, urlopen_func=opener)
        return rc, stderr_buffer.getvalue(), calls

    def test_requires_execute_argument(self):
        err_buffer = io.StringIO()
        with contextlib.redirect_stderr(err_buffer):
            rc = triage_alert.main(["triage_alert.py"], stdin=io.StringIO("{}"))
        self.assertEqual(rc, triage_alert.EXIT_USAGE)
        self.assertIn("--execute", err_buffer.getvalue())

    def test_valid_payload_posts_one_batched_envelope_and_redacts_secrets(self):
        results = self.temp_file("host,user,count\nh1,u1,3\nh2,u2,4\n")
        payload = self.make_payload(results)
        rc, err, calls = self.run_action(json.dumps(payload))

        self.assertEqual(rc, 0, err)
        self.assertEqual(len(calls), 1, "all result rows must be batched into one POST")
        request, timeout = calls[0]
        self.assertEqual(timeout, triage_alert.DEFAULT_TIMEOUT_SECONDS)
        self.assertEqual(request.full_url, "https://triage.example.test/v1/ingest/splunk")
        self.assertEqual(request.get_header("Authorization"), "Bearer tenant-secret")
        raw_body = request.data.decode("utf-8")
        body = json.loads(raw_body)

        self.assertEqual(body["schema"], "1triage.ingest/v1")
        self.assertEqual(body["siem"], "splunk")
        self.assertEqual(body["installation_id"], "splunk-prod-01")
        self.assertEqual(body["payload"]["results"]["rows_included"], 2)
        self.assertEqual(body["payload"]["results"]["rows"][0]["host"], "h1")
        self.assertEqual(body["payload"]["results"]["rows"][1]["user"], "u2")
        self.assertEqual(body["payload"]["splunk"]["configuration"]["tenant_token"], "<redacted>")
        self.assertEqual(body["payload"]["splunk"]["session_key"], "<redacted>")
        self.assertNotIn("tenant-secret", raw_body)
        self.assertNotIn("splunk-session-secret", raw_body)
        self.assertNotIn("tenant-secret", err)
        self.assertNotIn("splunk-session-secret", err)

    def test_gzip_results_file_is_read(self):
        results = self.temp_file("host,count\nh1,7\n", gzip_compress=True)
        payload = self.make_payload(results)
        rc, err, calls = self.run_action(json.dumps(payload))

        self.assertEqual(rc, 0, err)
        body = json.loads(calls[0][0].data.decode("utf-8"))
        self.assertEqual(body["payload"]["results"]["rows_included"], 1)
        self.assertEqual(body["payload"]["results"]["rows"][0]["count"], "7")

    def test_missing_results_file_is_reported_but_still_forwarded(self):
        payload = self.make_payload("/definitely/not/a/results/file.csv")
        rc, err, calls = self.run_action(json.dumps(payload))

        self.assertEqual(rc, 0, err)
        body = json.loads(calls[0][0].data.decode("utf-8"))
        self.assertEqual(body["payload"]["results"]["rows"], [])
        self.assertIn("results file", body["payload"]["results"]["read_error"])

    def test_malformed_stdin_is_nonzero_without_network_or_traceback(self):
        calls = []

        def fake_urlopen(request, timeout):
            calls.append(request)
            return FakeResponse(200)

        rc, err, captured = self.run_action('{"broken":', fake_urlopen=fake_urlopen)

        self.assertEqual(rc, triage_alert.EXIT_PAYLOAD)
        self.assertEqual(calls, [])
        self.assertEqual(captured, [])
        self.assertIn("not valid JSON", err)
        self.assertNotIn("Traceback", err)

    def test_empty_stdin_is_nonzero_without_network(self):
        rc, err, calls = self.run_action("")
        self.assertEqual(rc, triage_alert.EXIT_PAYLOAD)
        self.assertEqual(calls, [])
        self.assertIn("empty", err)

    def test_network_failure_retries_once_and_does_not_leak_secrets(self):
        results = self.temp_file("host\nh1\n")
        payload = self.make_payload(results)
        calls = []

        def failing_urlopen(request, timeout):
            calls.append(request)
            raise urllib.error.URLError("connection refused")

        original_sleep = triage_alert.time.sleep
        triage_alert.time.sleep = lambda _seconds: None
        try:
            rc, err, captured = self.run_action(json.dumps(payload), fake_urlopen=failing_urlopen)
        finally:
            triage_alert.time.sleep = original_sleep

        self.assertEqual(rc, triage_alert.EXIT_NETWORK)
        self.assertEqual(len(calls), 2)
        self.assertIn("delivery to https://triage.example.test/v1/ingest/splunk failed", err)
        self.assertNotIn("tenant-secret", err)
        self.assertNotIn("splunk-session-secret", err)
        self.assertNotIn("Traceback", err)

    def test_max_rows_batches_up_to_limit_and_marks_truncation(self):
        results = self.temp_file("host\nh1\nh2\nh3\n")
        payload = self.make_payload(results, {"max_rows": "2"})
        rc, err, calls = self.run_action(json.dumps(payload))

        self.assertEqual(rc, 0, err)
        body = json.loads(calls[0][0].data.decode("utf-8"))
        results_meta = body["payload"]["results"]
        self.assertEqual(results_meta["rows_seen"], 3)
        self.assertEqual(results_meta["rows_included"], 2)
        self.assertTrue(results_meta["truncated"])
        self.assertEqual(len(results_meta["rows"]), 2)

    def test_empty_results_file_does_not_crash(self):
        results = self.temp_file("")
        payload = self.make_payload(results)
        rc, err, calls = self.run_action(json.dumps(payload))
        self.assertEqual(rc, 0, err)
        body = json.loads(calls[0][0].data.decode("utf-8"))
        self.assertEqual(body["payload"]["results"]["rows"], [])
        self.assertIsNone(body["payload"]["results"]["read_error"])


if __name__ == "__main__":
    unittest.main()
