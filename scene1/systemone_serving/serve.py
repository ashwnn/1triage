"""CPU-only local SystemOne cross-encoder decision server.

Routes:
  POST /decisions      1triage canonical or SystemOne questions (autodetected)
  POST /v1/systemone   SystemOne questions only, for wire-format clients
  GET  /health         bounded model/limits metadata
  GET  /v1/models      served model metadata

The server binds to loopback by default and never logs request bodies. State
inside requests is evidence data only.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

try:
    from .backends import BackendError, MockCrossEncoder, TransformersCrossEncoder
    from .contract import Limits, RequestValidationError
    from .engine import DecisionEngine
except ImportError:  # Direct execution: python scene1/systemone_serving/serve.py
    import sys
    from pathlib import Path

    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from backends import BackendError, MockCrossEncoder, TransformersCrossEncoder
    from contract import Limits, RequestValidationError
    from engine import DecisionEngine

SERVER_VERSION = "scene1-systemone-serving/0.1.0"


class DecisionHTTPServer(ThreadingHTTPServer):
    daemon_threads = True


def error_body(code: str, message: str) -> dict[str, Any]:
    return {"error": {"code": code, "message": message}}


def parse_json_body(
    handler: BaseHTTPRequestHandler, max_body_bytes: int
) -> dict[str, Any]:
    if handler.headers.get("Transfer-Encoding"):
        raise RequestValidationError(
            "unsupported_transfer_encoding",
            "chunked request bodies are not supported",
            400,
        )
    raw_lengths = handler.headers.get_all("Content-Length", [])
    if not raw_lengths:
        raise RequestValidationError(
            "missing_content_length", "Content-Length is required", 411
        )
    if len(raw_lengths) != 1:
        raise RequestValidationError(
            "invalid_content_length",
            "exactly one Content-Length header is required",
            400,
        )
    raw_length = raw_lengths[0].strip()
    if not re.fullmatch(r"[0-9]{1,12}", raw_length):
        raise RequestValidationError(
            "invalid_content_length", "Content-Length must be a decimal integer", 400
        )
    length = int(raw_length)
    if length <= 0:
        raise RequestValidationError(
            "empty_body", "request body must not be empty", 400
        )
    if length > max_body_bytes:
        handler.close_connection = True
        raise RequestValidationError(
            "body_too_large",
            f"request body exceeds {max_body_bytes} bytes",
            413,
        )
    raw = handler.rfile.read(length)
    if len(raw) != length:
        raise RequestValidationError(
            "truncated_body", "request body ended before Content-Length bytes", 400
        )
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise RequestValidationError(
            "invalid_json", "request body must be UTF-8 JSON", 400
        ) from exc

    def reject_constant(value: str) -> None:
        raise ValueError(f"non-finite JSON number {value}")

    try:
        body = json.loads(text, parse_constant=reject_constant)
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise RequestValidationError(
            "invalid_json", "request body is not valid bounded JSON", 400
        ) from exc
    if not isinstance(body, dict):
        raise RequestValidationError(
            "invalid_request", "request body must be a JSON object", 400
        )
    return body


def make_handler(
    engine: DecisionEngine,
    *,
    max_body_bytes: int,
    auth_token: str | None,
    max_inflight: int = 8,
) -> type[BaseHTTPRequestHandler]:
    inflight = threading.BoundedSemaphore(max_inflight)

    class Handler(BaseHTTPRequestHandler):
        server_version = SERVER_VERSION
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt: str, *args: Any) -> None:
            # Paths are fixed and bodies are never included here. Keeping the
            # normal access line is useful for local smoke runs.
            super().log_message(fmt, *args)

        def send_json(
            self,
            status: int,
            payload: dict[str, Any],
            headers: dict[str, str] | None = None,
        ) -> None:
            body = json.dumps(
                payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")
            ).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            for name, value in (headers or {}).items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(body)

        def authorized(self) -> bool:
            if auth_token is None:
                return True
            header = self.headers.get("Authorization", "")
            expected = "Bearer " + auth_token
            return secrets.compare_digest(
                header.encode("utf-8"), expected.encode("utf-8")
            )

        def model_payload(self) -> dict[str, Any]:
            return {
                "status": "ok",
                "server": SERVER_VERSION,
                "model": engine.backend.name,
                "model_version": engine.backend.version,
                "model_metadata": engine.backend.metadata(),
                "limits": {
                    "max_body_bytes": max_body_bytes,
                    "max_state_bytes": engine.limits.max_state_bytes,
                    "max_questions": engine.limits.max_questions,
                    "max_candidates": engine.limits.max_candidates,
                    "max_depth": engine.limits.max_depth,
                    "max_inflight": max_inflight,
                },
                "routes": [
                    "POST /decisions",
                    "POST /v1/systemone",
                    "GET /health",
                    "GET /v1/models",
                ],
            }

        def do_GET(self) -> None:
            if self.path == "/health":
                self.send_json(200, self.model_payload())
                return
            if self.path == "/v1/models":
                if not self.authorized():
                    self.send_json(
                        401, error_body("unauthorized", "valid bearer token required")
                    )
                    return
                metadata = engine.backend.metadata()
                self.send_json(
                    200, {"default": engine.backend.name, "data": [metadata]}
                )
                return
            self.send_json(404, error_body("route_not_found", "route not found"))

        def do_POST(self) -> None:
            if self.path not in ("/decisions", "/v1/systemone"):
                self.send_json(404, error_body("route_not_found", "route not found"))
                return
            if not self.authorized():
                self.send_json(
                    401, error_body("unauthorized", "valid bearer token required")
                )
                return
            if not inflight.acquire(blocking=False):
                self.send_json(
                    429,
                    error_body(
                        "inflight_limit",
                        "too many concurrent decision requests; retry shortly",
                    ),
                    headers={"Retry-After": "1"},
                )
                return
            try:
                try:
                    body = parse_json_body(self, max_body_bytes)
                    response = engine.answer(
                        body,
                        forced_dialect="systemone"
                        if self.path == "/v1/systemone"
                        else None,
                    )
                except RequestValidationError as exc:
                    self.send_json(exc.status, error_body(exc.code, exc.message))
                    return
                except BackendError as exc:
                    # Do not include backend exception text in the client response:
                    # deep-learning stack messages can contain local paths and, in
                    # some tokenizers, input snippets. The type is printed locally.
                    print(
                        f"[systemone-serving] backend failure: {type(exc).__name__}",
                        flush=True,
                    )
                    self.send_json(
                        502,
                        error_body(
                            "model_scoring_failed",
                            "model could not produce a complete typed decision",
                        ),
                    )
                    return
                except Exception as exc:  # noqa: BLE001 - defensive boundary; never expose state-derived details
                    print(
                        f"[systemone-serving] unexpected failure: {type(exc).__name__}",
                        flush=True,
                    )
                    self.send_json(
                        500, error_body("internal_error", "internal server error")
                    )
                    return
                self.send_json(200, response)
            finally:
                inflight.release()

    return Handler


def make_server(
    host: str,
    port: int,
    engine: DecisionEngine,
    *,
    max_body_bytes: int = 131072,
    auth_token: str | None = None,
    max_inflight: int = 8,
) -> DecisionHTTPServer:
    handler = make_handler(
        engine,
        max_body_bytes=max_body_bytes,
        auth_token=auth_token,
        max_inflight=max_inflight,
    )
    return DecisionHTTPServer((host, port), handler)


def build_backend(args: argparse.Namespace):
    if args.model == "mock":
        return MockCrossEncoder(
            max_pair_tokens=args.max_pair_tokens, chunk_size=args.chunk_size
        )
    return TransformersCrossEncoder(
        args.model,
        model_version=args.model_version,
        model_revision=args.model_revision,
        max_pair_tokens=args.max_pair_tokens,
        chunk_size=args.chunk_size,
        device=args.device,
    )


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="bind host; keep loopback unless network controls exist",
    )
    parser.add_argument("--port", type=int, default=8093)
    parser.add_argument(
        "--model",
        default="mock",
        help="'mock' or a local/Hugging Face sequence-classification model bundle",
    )
    parser.add_argument(
        "--model-version", help="artifact revision or digest recorded in responses"
    )
    parser.add_argument(
        "--model-revision",
        help="Hugging Face revision to download when --model is a repo id",
    )
    parser.add_argument(
        "--device", choices=["cpu"], default="cpu", help="CPU-only prototype"
    )
    parser.add_argument("--max-pair-tokens", type=int, default=2048)
    parser.add_argument(
        "--chunk-size",
        type=int,
        default=16,
        help="candidate pairs per model forward batch",
    )
    parser.add_argument("--max-body-bytes", type=int, default=131072)
    parser.add_argument("--max-state-bytes", type=int, default=16384)
    parser.add_argument("--max-questions", type=int, default=32)
    parser.add_argument("--max-candidates", type=int, default=512)
    parser.add_argument(
        "--max-inflight",
        type=int,
        default=8,
        help="concurrent decision requests before HTTP 429",
    )
    parser.add_argument(
        "--auth-token-env",
        default="SYSTEMONE_SERVING_TOKEN",
        help="environment variable containing an optional bearer token",
    )
    args = parser.parse_args(argv)
    for field in (
        "port",
        "max_pair_tokens",
        "chunk_size",
        "max_body_bytes",
        "max_state_bytes",
        "max_questions",
        "max_candidates",
        "max_inflight",
    ):
        if getattr(args, field) <= 0:
            parser.error(f"--{field.replace('_', '-')} must be positive")
    return args


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    limits = Limits(
        max_state_bytes=args.max_state_bytes,
        max_questions=args.max_questions,
        max_candidates=args.max_candidates,
    )
    try:
        backend = build_backend(args)
    except BackendError as exc:
        print(f"[systemone-serving] startup failed: {exc}", flush=True)
        return 2
    engine = DecisionEngine(backend, limits)
    token = os.environ.get(args.auth_token_env) or None
    server = make_server(
        args.host,
        args.port,
        engine,
        max_body_bytes=args.max_body_bytes,
        auth_token=token,
        max_inflight=args.max_inflight,
    )
    auth_note = "bearer auth enabled" if token else "no bearer auth configured"
    print(
        f"[systemone-serving] {backend.name} ({backend.version}) on http://{args.host}:{server.server_port}; "
        f"{auth_note}; cpu only",
        flush=True,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
