#!/usr/bin/env python3
"""Local mock decision provider and agent webhook for docker-compose development."""

from __future__ import annotations

import json
import os
import threading
import time
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict
from urllib import error, request

CASES_FILE = "/tmp/1triage-mock-cases.jsonl"


def now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def read_json(handler: BaseHTTPRequestHandler) -> Dict[str, Any]:
    length = int(handler.headers.get("Content-Length", "0"))
    raw = handler.rfile.read(length) if length else b"{}"
    value = json.loads(raw.decode("utf-8"))
    if not isinstance(value, dict):
        raise ValueError("JSON body must be an object")
    return value


def bearer_valid(handler: BaseHTTPRequestHandler, token: str) -> bool:
    if not token:
        return True
    return handler.headers.get("Authorization") == f"Bearer {token}"


def post_verdict(case: Dict[str, Any]) -> None:
    callback_url = str(case.get("callback_url") or "")
    if not callback_url.startswith(("http://", "https://")):
        return
    token = str(case.get("callback_token") or os.environ.get("MOCK_CALLBACK_TOKEN") or "")
    body = {
        "verdict": "cannot_tell",
        "confidence": 0.42,
        "summary": "Mock server received the case but did not perform an investigation.",
        "recommended_actions": ["Inspect the case with a real analyst or agent"],
    }
    req = request.Request(
        callback_url,
        method="POST",
        data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json", "x-1triage-callback-token": token},
    )
    try:
        with request.urlopen(req, timeout=5) as response:
            response.read()
    except (error.URLError, error.HTTPError, TimeoutError):
        # The mock must never block or crash the webhook receiver.
        pass


class Handler(BaseHTTPRequestHandler):
    server_version = "1triage-mock/0.1"

    def log_message(self, fmt: str, *args: Any) -> None:
        print("%s - %s" % (self.address_string(), fmt % args), flush=True)

    def respond(self, status: int, body: Dict[str, Any]) -> None:
        data = json.dumps(body, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:  # noqa: N802 - stdlib handler naming
        if self.path in {"/healthz", "/readyz"}:
            self.respond(HTTPStatus.OK, {"status": "ok", "time": now()})
        elif self.path == "/":
            self.respond(HTTPStatus.OK, {"service": "1triage mock", "endpoints": ["/decisions", "/webhook", "/healthz"]})
        else:
            self.respond(HTTPStatus.NOT_FOUND, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802 - stdlib handler naming
        try:
            if self.path == "/decisions":
                self.handle_decision()
            elif self.path == "/webhook":
                self.handle_webhook()
            else:
                self.respond(HTTPStatus.NOT_FOUND, {"error": "not found"})
        except (json.JSONDecodeError, ValueError) as exc:
            self.respond(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
        except Exception as exc:  # noqa: BLE001 - development mock should not die on one request
            self.respond(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)})

    def handle_decision(self) -> None:
        body = read_json(self)
        state_size = len(json.dumps(body.get("state", "")))
        questions = body.get("questions") if isinstance(body.get("questions"), dict) else {}
        severity_score = 3.2 if state_size else 1.0
        answers: Dict[str, Any] = {
            "is_malicious": 0.72,
            "verdict": {"choice": "suspicious", "confidence": 0.66},
            "severity": {"score": severity_score, "label": "High"},
            "needs_human": 0.35,
            "attack_tactic": {"choice": "none", "confidence": 0.50},
            "is_prompt_injection": 0.01,
            "needs_more_context": 0.20,
        }
        # Preserve any unknown question names with explicit abstention-shaped output.
        for name in questions:
            answers.setdefault(name, {"choice": "cannot_tell", "confidence": 0.0})
        self.respond(
            HTTPStatus.OK,
            {
                "schema": "decision.response/v1",
                "model": "mock-local-decision/0.1",
                "model_version": "mock",
                "answers": answers,
                "usage": {"input_tokens": max(1, state_size // 4), "output_tokens": 0, "latency_ms": 1},
            },
        )

    def handle_webhook(self) -> None:
        expected = os.environ.get("MOCK_AGENT_TOKEN", "")
        if not bearer_valid(self, expected):
            self.respond(HTTPStatus.UNAUTHORIZED, {"error": "invalid bearer token"})
            return
        case = read_json(self)
        case["mock_received_at"] = now()
        with open(CASES_FILE, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(case, separators=(",", ":")) + "\n")
        if os.environ.get("MOCK_AUTO_VERDICT", "false").lower() in {"1", "true", "yes"}:
            threading.Thread(target=lambda: (time.sleep(0.2), post_verdict(case)), daemon=True).start()
        self.respond(HTTPStatus.OK, {"status": "accepted", "case_id": case.get("case_id")})


def main() -> None:
    bind = os.environ.get("MOCK_BIND", "0.0.0.0")
    port = int(os.environ.get("MOCK_PORT", "9000"))
    server = ThreadingHTTPServer((bind, port), Handler)
    print(f"1triage mock server listening on {bind}:{port}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
