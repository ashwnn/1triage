#!/usr/bin/env python3
"""Unit tests for bin/custom-1triage using only the Python standard library."""

import contextlib
import importlib.machinery
import importlib.util
import io
import json
import os
import tempfile
import unittest
import urllib.error

SCRIPT_PATH = os.path.join(os.path.dirname(__file__), "bin", "custom-1triage")


def load_module():
    loader = importlib.machinery.SourceFileLoader("custom_1triage", SCRIPT_PATH)
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


class FakeResponse:
    def __init__(self, status=200):
        self.status = status
        self.closed = False

    def close(self):
        self.closed = True


class CustomOneTriageTest(unittest.TestCase):
    def setUp(self):
        self.mod = load_module()
        self._temp_paths = []

    def tearDown(self):
        for path in self._temp_paths:
            try:
                os.unlink(path)
            except OSError:
                pass

    def temp_alert(self, content):
        fd, path = tempfile.mkstemp(prefix="wazuh-alert-", suffix=".json")
        self._temp_paths.append(path)
        mode = "wb" if isinstance(content, bytes) else "w"
        with os.fdopen(fd, mode) as handle:
            handle.write(content)
        return path

    def run_with_fake_urlopen(self, argv, fake_urlopen):
        original_urlopen = self.mod.urllib.request.urlopen
        original_sleep = self.mod.time.sleep
        self.mod.urllib.request.urlopen = fake_urlopen
        self.mod.time.sleep = lambda _seconds: None
        stderr_buffer = io.StringIO()
        try:
            with contextlib.redirect_stderr(stderr_buffer):
                result = self.mod.main(argv)
        finally:
            self.mod.urllib.request.urlopen = original_urlopen
            self.mod.time.sleep = original_sleep
        return result, stderr_buffer.getvalue()

    def test_resolve_endpoint_appends_siem_path(self):
        self.assertEqual(
            self.mod.resolve_endpoint("https://triage.example.test/"),
            "https://triage.example.test/v1/ingest/wazuh",
        )
        self.assertEqual(
            self.mod.resolve_endpoint("https://triage.example.test/v1/ingest/wazuh"),
            "https://triage.example.test/v1/ingest/wazuh",
        )

    def test_valid_alert_posts_envelope_with_bearer_auth(self):
        path = self.temp_alert('{"rule":{"id":"1002"},"agent":{"name":"host1"}}')
        calls = []

        def fake_urlopen(request, timeout):
            calls.append((request, timeout))
            return FakeResponse(200)

        rc, err = self.run_with_fake_urlopen(
            ["custom-1triage", path, "secret-token", "https://triage.example.test"],
            fake_urlopen,
        )

        self.assertEqual(rc, 0, err)
        self.assertEqual(len(calls), 1)
        request, timeout = calls[0]
        self.assertEqual(timeout, self.mod.DEFAULT_TIMEOUT_SECONDS)
        self.assertEqual(request.full_url, "https://triage.example.test/v1/ingest/wazuh")
        self.assertEqual(request.get_header("Authorization"), "Bearer secret-token")
        self.assertEqual(request.get_header("Content-type"), "application/json")
        body = json.loads(request.data.decode("utf-8"))
        self.assertEqual(body["schema"], "1triage.ingest/v1")
        self.assertEqual(body["siem"], "wazuh")
        self.assertEqual(body["payload"]["alert"]["rule"]["id"], "1002")
        self.assertEqual(body["plugin"]["name"], "1triage-wazuh")
        self.assertNotIn("secret-token", err)

    def test_malformed_alert_is_wrapped_and_forwarded_without_traceback(self):
        path = self.temp_alert(b'{"broken":')
        calls = []

        def fake_urlopen(request, timeout):
            calls.append(request)
            return FakeResponse(200)

        rc, err = self.run_with_fake_urlopen(
            ["custom-1triage", path, "secret-token", "https://triage.example.test"],
            fake_urlopen,
        )

        self.assertEqual(rc, 0, err)
        self.assertEqual(len(calls), 1)
        body = json.loads(calls[0].data.decode("utf-8"))
        self.assertIsNone(body["payload"]["alert"])
        self.assertTrue(body["payload"]["parse_error"].startswith("invalid_json"))
        self.assertIn("raw_excerpt", body["payload"])
        self.assertNotIn("Traceback", err)

    def test_empty_alert_is_wrapped_and_forwarded(self):
        path = self.temp_alert("")
        calls = []

        def fake_urlopen(request, timeout):
            calls.append(request)
            return FakeResponse(202)

        rc, err = self.run_with_fake_urlopen(
            ["custom-1triage", path, "secret-token", "https://triage.example.test"],
            fake_urlopen,
        )

        self.assertEqual(rc, 0, err)
        body = json.loads(calls[0].data.decode("utf-8"))
        self.assertEqual(body["payload"]["parse_error"], "empty_alert_file")

    def test_network_failure_is_nonzero_retries_and_hides_token(self):
        path = self.temp_alert('{"rule":{"id":"1002"}}')
        calls = []

        def fake_urlopen(request, timeout):
            calls.append(request)
            raise urllib.error.URLError("connection refused")

        rc, err = self.run_with_fake_urlopen(
            ["custom-1triage", path, "secret-token", "https://triage.example.test"],
            fake_urlopen,
        )

        self.assertEqual(rc, self.mod.EXIT_NETWORK)
        self.assertEqual(len(calls), 2, "one small retry is expected by default")
        self.assertIn("delivery to https://triage.example.test/v1/ingest/wazuh failed", err)
        self.assertNotIn("secret-token", err)
        self.assertNotIn("Traceback", err)

    def test_missing_alert_file_is_nonzero_without_network(self):
        calls = []

        def fake_urlopen(request, timeout):
            calls.append(request)
            return FakeResponse(200)

        rc, err = self.run_with_fake_urlopen(
            ["custom-1triage", "/does/not/exist", "secret-token", "https://triage.example.test"],
            fake_urlopen,
        )

        self.assertEqual(rc, self.mod.EXIT_INPUT)
        self.assertEqual(calls, [])
        self.assertNotIn("secret-token", err)

    def test_usage_error_when_required_wazuh_arguments_are_missing(self):
        err_buffer = io.StringIO()
        with contextlib.redirect_stderr(err_buffer):
            rc = self.mod.main(["custom-1triage"])
        self.assertEqual(rc, self.mod.EXIT_USAGE)
        self.assertIn("expected: custom-1triage", err_buffer.getvalue())

    def test_http_429_is_retried_once(self):
        path = self.temp_alert('{"rule":{"id":"1002"}}')
        calls = []

        def fake_urlopen(request, timeout):
            calls.append(request)
            if len(calls) == 1:
                raise urllib.error.HTTPError(request.full_url, 429, "too many", None, None)
            return FakeResponse(200)

        rc, err = self.run_with_fake_urlopen(
            ["custom-1triage", path, "secret-token", "https://triage.example.test"],
            fake_urlopen,
        )

        self.assertEqual(rc, 0, err)
        self.assertEqual(len(calls), 2)

    def temp_json(self, obj):
        fd, path = tempfile.mkstemp(prefix="wazuh-options-", suffix=".json")
        self._temp_paths.append(path)
        with os.fdopen(fd, "w") as handle:
            json.dump(obj, handle)
        return path

    def test_integratord_full_argv_shape_is_accepted(self):
        # Wazuh 4.x integratord passes: alert, api_key, hook_url, debug-or-"",
        # options-file-or-"", timeout, retries, plus a trailing redirect token
        # when debug logging is off (see src/os_integrator/integrator.c).
        path = self.temp_alert('{"id":"1700000000.1","rule":{"id":"5710"}}')
        calls = []

        def fake_urlopen(request, timeout):
            calls.append((request, timeout))
            return FakeResponse(202)

        rc, err = self.run_with_fake_urlopen(
            [
                "/var/ossec/integrations",
                path,
                "secret-token",
                "https://triage.example.test",
                "",
                "",
                "10",
                "3",
                "> /dev/null 2>&1",
            ],
            fake_urlopen,
        )
        self.assertEqual(rc, 0, err)
        self.assertEqual(len(calls), 1)
        # integratord's <timeout> slot is ignored; the bounded default applies.
        self.assertEqual(calls[0][1], self.mod.DEFAULT_TIMEOUT_SECONDS)
        body = json.loads(calls[0][0].data.decode("utf-8"))
        self.assertEqual(body["payload"]["alert"]["id"], "1700000000.1")

    def test_plain_http_to_non_loopback_host_is_rejected_by_default(self):
        path = self.temp_alert('{"rule":{"id":"1002"}}')
        calls = []

        def fake_urlopen(request, timeout):
            calls.append(request)
            return FakeResponse(200)

        rc, err = self.run_with_fake_urlopen(
            ["custom-1triage", path, "secret-token", "http://host.docker.internal:18080"],
            fake_urlopen,
        )
        self.assertEqual(rc, self.mod.EXIT_USAGE)
        self.assertEqual(calls, [])
        self.assertIn("allow_insecure_http", err)

    def test_options_file_can_allow_lab_http_and_set_bounded_timeouts(self):
        path = self.temp_alert('{"rule":{"id":"1002"}}')
        options = self.temp_json(
            {
                "allow_insecure_http": True,
                "timeout_seconds": 99,
                "retries": 0,
                "installation_id": "wazuh-lab-01",
            }
        )
        calls = []

        def fake_urlopen(request, timeout):
            calls.append((request, timeout))
            raise urllib.error.URLError("connection refused")

        rc, err = self.run_with_fake_urlopen(
            [
                "custom-1triage",
                path,
                "secret-token",
                "http://host.docker.internal:18080",
                "",
                options,
            ],
            fake_urlopen,
        )
        self.assertEqual(rc, self.mod.EXIT_NETWORK)
        self.assertEqual(len(calls), 1, "options retries=0 disables the retry")
        self.assertEqual(calls[0][1], 30.0, "timeout is clamped to 30 seconds")
        body = json.loads(calls[0][0].data.decode("utf-8"))
        self.assertEqual(body["installation_id"], "wazuh-lab-01")
        self.assertEqual(
            calls[0][0].full_url, "http://host.docker.internal:18080/v1/ingest/wazuh"
        )

    def test_sidecar_can_allow_lab_http(self):
        path = self.temp_alert('{"rule":{"id":"1002"}}')
        sidecar = self.temp_json({"allow_insecure_http": True})
        calls = []

        def fake_urlopen(request, timeout):
            calls.append(request)
            return FakeResponse(202)

        original = os.environ.get("ONETRIAGE_WAZUH_CONFIG")
        os.environ["ONETRIAGE_WAZUH_CONFIG"] = sidecar
        try:
            rc, err = self.run_with_fake_urlopen(
                ["custom-1triage", path, "secret-token", "http://10.0.0.5:8080"],
                fake_urlopen,
            )
        finally:
            if original is None:
                os.environ.pop("ONETRIAGE_WAZUH_CONFIG", None)
            else:
                os.environ["ONETRIAGE_WAZUH_CONFIG"] = original
        self.assertEqual(rc, 0, err)
        self.assertEqual(len(calls), 1)

    def test_malformed_options_file_is_ignored(self):
        path = self.temp_alert('{"rule":{"id":"1002"}}')
        options = self.temp_alert("not json")
        calls = []

        def fake_urlopen(request, timeout):
            calls.append(request)
            return FakeResponse(200)

        rc, err = self.run_with_fake_urlopen(
            ["custom-1triage", path, "secret-token", "https://triage.example.test", "", options],
            fake_urlopen,
        )
        self.assertEqual(rc, 0, err)
        self.assertEqual(len(calls), 1)

    def test_failure_reason_is_the_last_stderr_line_in_debug_mode(self):
        # integratord quotes only the last output line in its ERROR message.
        path = self.temp_alert('{"rule":{"id":"1002"}}')

        def fake_urlopen(request, timeout):
            raise urllib.error.URLError("connection refused")

        rc, err = self.run_with_fake_urlopen(
            ["custom-1triage", path, "secret-token", "https://triage.example.test", "debug"],
            fake_urlopen,
        )
        self.assertEqual(rc, self.mod.EXIT_NETWORK)
        last = err.strip().splitlines()[-1]
        self.assertIn("failed: URLError", last)
        self.assertNotIn("secret-token", err)

    def test_sent_at_is_utc_without_deprecation_warning(self):
        import warnings

        with warnings.catch_warnings():
            warnings.simplefilter("error")
            value = self.mod.utc_now()
        self.assertTrue(value.endswith("Z"))
        self.assertNotIn("+", value)


if __name__ == "__main__":
    unittest.main()
