"""Loopback-only canonical 1triage decision endpoint backed by llama-server."""
import argparse
import json
import math
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.error import URLError
from urllib.request import Request, urlopen

from contract import dumps, message_prefix, questions


def probability(value):
    if type(value) not in (float, int) or not 0 <= value <= 1:
        raise ValueError("invalid probability")
    return float(value)


def validated_answers(answers, specs):
    if not isinstance(answers, dict) or answers.keys() != specs.keys():
        raise ValueError("answer keys must match pack")
    result = {}
    for name, spec in specs.items():
        answer = answers[name]
        if not isinstance(answer, dict):
            raise ValueError("invalid answer object")
        kind = spec["kind"]
        answer_type = answer.get("type")
        if answer_type == "refusal":
            result[name] = {"type": "refusal", "reason": "insufficient_evidence"}
            continue
        if kind == "noul":
            if answer_type != kind:
                raise ValueError("invalid noul answer type")
            result[name] = {"type": kind, "probability": probability(answer.get("probability"))}
            continue
        expected, fields = next(iter(kind.items()))
        options = fields["options" if expected == "choice" else "scale"]
        distribution = answer.get("probabilities")
        if answer_type != expected or not isinstance(distribution, dict) or not distribution.keys() <= set(options):
            raise ValueError("invalid distribution answer")
        distribution = {key: probability(distribution.get(key, 0)) for key in options}
        mass = sum(distribution.values())
        if not math.isclose(mass, 1.0, abs_tol=0.02):
            raise ValueError("distribution must sum to one")
        distribution = {key: value / mass for key, value in distribution.items()}
        winner = max(options, key=distribution.get)
        if expected == "choice":
            choice = answer.get("choice")
            if choice not in options or distribution[choice] != distribution[winner]:
                raise ValueError("choice does not match distribution")
            result[name] = {"type": expected, "choice": choice, "probabilities": distribution,
                            "confidence": distribution[choice]}
        else:
            result[name] = {"type": expected, "label": winner, "probabilities": distribution,
                            "score": sum(i * distribution[key] for i, key in enumerate(options))}
    return result


def completion(endpoint, model, state, specs, timeout):
    payload = {"model": model, "messages": message_prefix(state, specs), "temperature": 0,
               "max_tokens": 1536, "response_format": {"type": "json_object"}}
    req = Request(endpoint, data=dumps(payload).encode(), headers={"Content-Type": "application/json"})
    with urlopen(req, timeout=timeout) as response:
        reply = json.load(response)
    choice = reply["choices"][0]
    if choice.get("finish_reason") != "stop":
        raise ValueError("incomplete decision")
    decision = json.loads(choice["message"]["content"])
    return validated_answers(decision["answers"], specs), reply.get("usage", {})


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--port", type=int, default=8082)
    p.add_argument("--llama-port", type=int, default=8081)
    p.add_argument("--model", default="Scene1")
    p.add_argument("--model-version", required=True, help="Revision or artifact digest for audit")
    p.add_argument("--timeout", type=float, default=150)
    args = p.parse_args()
    specs = questions()
    url = f"http://127.0.0.1:{args.llama_port}/v1/chat/completions"

    class Handler(BaseHTTPRequestHandler):
        def send_json(self, status, data):
            body = dumps(data).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            if self.path != "/decisions":
                self.send_json(404, {"error": "route not found"})
                return
            try:
                size = int(self.headers.get("Content-Length", 0))
                if not 0 < size <= 131072:
                    raise ValueError("invalid request size")
                body = json.loads(self.rfile.read(size))
                state = body["state"]
                if state["schema"] != "1triage.state/v1" or body["questions"] != specs:
                    raise ValueError("unsupported state or pack")
            except (KeyError, TypeError, ValueError):
                self.send_json(400, {"error": "expected a bounded 1triage.state/v1 decision request"})
                return
            try:
                answers, usage = completion(url, args.model, state, specs, args.timeout)
            except (URLError, TimeoutError, KeyError, IndexError, TypeError, ValueError):
                self.send_json(502, {"error": "Scene1 could not produce a complete typed decision"})
                return
            self.send_json(200, {"answers": answers, "model": args.model,
                                 "model_version": args.model_version, "usage": usage})

    with ThreadingHTTPServer(("127.0.0.1", args.port), Handler) as server:
        server.serve_forever()


if __name__ == "__main__":
    main()
