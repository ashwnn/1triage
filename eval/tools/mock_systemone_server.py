#!/usr/bin/env python3
"""Deterministic mock SystemOne server for harness smoke tests only.

This server performs no inference. Its outputs exist only to exercise the
native provider, resume, analysis, and comparison plumbing; they are never
model-quality evidence.
"""
import argparse
import hashlib
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def canonical(value) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def unit_interval(*parts: str) -> float:
    digest = hashlib.sha256("\x1f".join(parts).encode("utf-8")).digest()
    return int.from_bytes(digest[:8], "big") / 2**64


def normalized_weights(kind: str, name: str, keys: list[str], state_hash: str) -> dict[str, float]:
    weights = [0.05 + unit_interval(kind, name, key, state_hash) for key in keys]
    total = sum(weights)
    return {key: weight / total for key, weight in zip(keys, weights)}


def answer_question(name: str, spec: dict, state_hash: str) -> dict:
    kind = spec.get("type")
    if kind == "noul":
        probability = 0.2 + 0.6 * unit_interval("noul", name, state_hash)
        return {"type": "noul", "noul": round(probability, 6), "confidence": round(abs(probability - 0.5) * 2, 6)}
    if kind == "choice":
        options = list((spec.get("criteria") or {}).keys())
        probabilities = normalized_weights("choice", name, options, state_hash)
        choice = max(options, key=lambda option: (probabilities[option], -options.index(option)))
        return {
            "type": "choice",
            "choice": choice,
            "probabilities": {key: round(value, 6) for key, value in probabilities.items()},
            "confidence": round(probabilities[choice], 6),
        }
    if kind == "score":
        levels = list(spec.get("criteria") or [])
        keys = [str(index) for index in range(len(levels))]
        probabilities = normalized_weights("score", name, keys, state_hash)
        score = sum(index * probabilities[str(index)] for index in range(len(levels)))
        winner = max(range(len(levels)), key=lambda index: probabilities[str(index)])
        return {
            "type": "score",
            "score": round(score, 6),
            "legend": {str(index): str(level) for index, level in enumerate(levels)},
            "probabilities": {key: round(value, 6) for key, value in probabilities.items()},
            "confidence": round(probabilities[str(winner)], 6),
        }
    raise ValueError(f"unsupported question type {kind!r}")


class MockSystemOneHandler(BaseHTTPRequestHandler):
    server_version = "MockSystemOne/1"

    def log_message(self, format_string, *args):  # noqa: A002 - stdlib name
        # Keep request bodies and synthetic alert text out of logs entirely.
        print(f"mock-systemone {self.address_string()} {format_string % args}")

    def send_json(self, status: int, value: dict) -> None:
        data = canonical(value).encode("utf-8")
        self.send_response(status)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):  # noqa: N802 - stdlib name
        if self.path != "/health":
            self.send_json(404, {"error": "not found"})
            return
        self.send_json(200, {
            "status": "ok",
            "model": "mock-systemone",
            "model_version": "mock-systemone-v1",
            "path": "mock",
            "device": "cpu",
            "max_length": 2048,
            "base_model": "mock",
            "question_temperature": {},
            "type_temperature": {},
            "question_bias": {},
            "type_bias": {},
        })

    def do_POST(self):  # noqa: N802 - stdlib name
        if self.path != "/v1/systemone":
            self.send_json(404, {"error": "not found"})
            return
        try:
            length = int(self.headers.get("content-length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            questions = body["questions"]
            if not isinstance(questions, dict) or not questions:
                raise ValueError("questions must be a non-empty object")
            state_hash = hashlib.sha256(canonical(body.get("state")).encode("utf-8")).hexdigest()
            answers = {
                name: answer_question(name, spec, state_hash)
                for name, spec in sorted(questions.items())
            }
            self.send_json(200, {
                "model": "mock-systemone",
                "model_version": "mock-systemone-v1",
                "answers": answers,
                "usage": {"input_tokens": max(1, length // 4), "output_tokens": 0},
            })
        except (ValueError, KeyError, json.JSONDecodeError) as error:
            self.send_json(400, {"error": str(error)})


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8091)
    args = parser.parse_args()
    server = ThreadingHTTPServer((args.host, args.port), MockSystemOneHandler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    print(f"mock SystemOne harness server on http://{args.host}:{args.port}/v1/systemone", flush=True)
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        server.shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
