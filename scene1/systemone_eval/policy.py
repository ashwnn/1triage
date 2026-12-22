"""Small deterministic evaluator for the packaged 1triage policy language.

The converter uses this only to reconstruct the audit fields of a native run
from already-produced decision answers.  Expressions are an AST over literals
and typed answer/fact paths: there are no functions, no mutation, and no way
for alert or model text to become executable input.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from typing import Any

import yaml


MAX_EXPRESSION_BYTES = 4096
VALID_ACTIONS = {"drop", "annotate", "escalate"}


class PolicyError(ValueError):
    pass


@dataclass(frozen=True)
class Token:
    kind: str
    value: Any = None


def lex(source: str) -> list[Token]:
    tokens: list[Token] = []
    index = 0
    while index < len(source):
        char = source[index]
        if char.isspace():
            index += 1
            continue
        if char == "(":
            tokens.append(Token("lparen"))
            index += 1
            continue
        if char == ")":
            tokens.append(Token("rparen"))
            index += 1
            continue
        if char in "><=!":
            two = source[index:index + 2]
            if two in {">=", "<=", "==", "!="}:
                tokens.append(Token("op", two))
                index += 2
                continue
            if char in "><":
                tokens.append(Token("op", char))
                index += 1
                continue
            raise PolicyError(f"invalid operator at character {index}")
        if char in {'"', "'"}:
            quote = char
            index += 1
            out = []
            closed = False
            escapes = {"n": "\n", "r": "\r", "t": "\t", "\\": "\\", "'": "'", '"': '"'}
            while index < len(source):
                if source[index] == quote:
                    closed = True
                    index += 1
                    break
                if source[index] == "\\":
                    index += 1
                    if index >= len(source) or source[index] not in escapes:
                        raise PolicyError("unsupported or unterminated string escape")
                    out.append(escapes[source[index]])
                    index += 1
                    continue
                out.append(source[index])
                index += 1
            if not closed:
                raise PolicyError("unterminated string")
            tokens.append(Token("string", "".join(out)))
            continue
        if char.isascii() and char.isdigit() or (char == "-" and index + 1 < len(source) and source[index + 1].isdigit()):
            match = re.match(r"-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?", source[index:])
            if not match:
                raise PolicyError(f"invalid number at character {index}")
            raw = match.group(0)
            value = float(raw)
            if not math.isfinite(value):
                raise PolicyError(f"number {raw!r} is not finite")
            tokens.append(Token("number", value))
            index += len(raw)
            continue
        if char.isascii() and (char.isalpha() or char == "_"):
            start = index
            index += 1
            while index < len(source) and (source[index].isascii() and (source[index].isalnum() or source[index] in "_-.")):
                index += 1
            ident = source[start:index]
            lowered = ident.lower()
            if lowered in {"and", "or", "not", "true", "false"}:
                tokens.append(Token(lowered if lowered in {"and", "or", "not"} else "bool", lowered == "true" if lowered in {"true", "false"} else None))
            else:
                if ident.startswith(".") or ident.endswith(".") or ".." in ident or any(not part for part in ident.split(".")):
                    raise PolicyError(f"invalid dotted path {ident!r}")
                tokens.append(Token("ident", ident))
            continue
        raise PolicyError(f"unexpected character {char!r}")
    return tokens


@dataclass(frozen=True)
class Expr:
    kind: str
    value: Any = None
    left: "Expr | None" = None
    right: "Expr | None" = None


class Parser:
    def __init__(self, tokens: list[Token]):
        self.tokens = tokens
        self.pos = 0

    @classmethod
    def parse(cls, source: str) -> Expr:
        if len(source.encode()) > MAX_EXPRESSION_BYTES:
            raise PolicyError(f"expression exceeds {MAX_EXPRESSION_BYTES} bytes")
        tokens = lex(source)
        if not tokens:
            raise PolicyError("empty expression")
        parser = cls(tokens)
        expr = parser.parse_or()
        if parser.pos != len(tokens):
            raise PolicyError("unexpected tokens after expression")
        return expr

    def peek(self) -> Token | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def next(self) -> Token | None:
        token = self.peek()
        if token is not None:
            self.pos += 1
        return token

    def parse_or(self) -> Expr:
        expr = self.parse_and()
        while self.peek() and self.peek().kind == "or":
            self.next()
            expr = Expr("or", left=expr, right=self.parse_and())
        return expr

    def parse_and(self) -> Expr:
        expr = self.parse_not()
        while self.peek() and self.peek().kind == "and":
            self.next()
            expr = Expr("and", left=expr, right=self.parse_not())
        return expr

    def parse_not(self) -> Expr:
        if self.peek() and self.peek().kind == "not":
            self.next()
            return Expr("not", left=self.parse_not())
        return self.parse_comparison()

    def parse_comparison(self) -> Expr:
        left = self.parse_primary()
        token = self.peek()
        if token and token.kind == "op":
            self.next()
            right = self.parse_primary()
            if self.peek() and self.peek().kind == "op":
                raise PolicyError("chained comparisons are not supported")
            return Expr("compare", token.value, left, right)
        return left

    def parse_primary(self) -> Expr:
        token = self.next()
        if token is None:
            raise PolicyError("unexpected end of expression")
        if token.kind == "ident":
            return Expr("path", token.value)
        if token.kind in {"number", "string", "bool"}:
            return Expr("literal", token.value)
        if token.kind == "lparen":
            expr = self.parse_or()
            closing = self.next()
            if closing is None or closing.kind != "rparen":
                raise PolicyError("missing closing parenthesis")
            return expr
        raise PolicyError(f"unexpected token {token.kind}")


def scalar(value: Any) -> Any:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        number = float(value)
        return number if math.isfinite(number) else None
    if isinstance(value, str):
        return value
    return None


def answer_path_value(answer: dict[str, Any], path: str) -> Any:
    parts = path.split(".")
    if not parts:
        return None
    rest = ".".join(parts[1:])
    answer_type = answer.get("type")
    if not rest:
        if answer_type == "noul":
            return answer.get("probability")
        if answer_type == "choice":
            return answer.get("choice")
        if answer_type == "score":
            return answer.get("score")
        return None
    if answer_type == "noul":
        if rest == "probability":
            return answer.get("probability")
        if rest == "confidence":
            return answer.get("confidence")
        return None
    if answer_type == "choice":
        if rest == "choice":
            return answer.get("choice")
        if rest == "confidence":
            return answer.get("confidence")
        probabilities = answer.get("probabilities") if isinstance(answer.get("probabilities"), dict) else {}
        return probabilities.get(rest)
    if answer_type == "score":
        if rest == "score":
            return answer.get("score")
        if rest == "label":
            return answer.get("label")
        if rest == "confidence":
            return answer.get("confidence")
        probabilities = answer.get("probabilities") if isinstance(answer.get("probabilities"), dict) else {}
        return probabilities.get(rest)
    return None


def fact_values(facts: list[dict[str, Any]], path: str) -> list[Any]:
    if "." not in path:
        return []
    source, key = path.split(".", 1)
    if not key:
        return []
    values = []
    for fact in facts:
        if fact.get("source") != source or fact.get("key") != key:
            continue
        value = scalar(fact.get("value"))
        if value is not None:
            values.append(value)

    def policy_order(value: Any) -> tuple[int, Any]:
        if isinstance(value, bool):
            return (0, value)
        if isinstance(value, (int, float)):
            return (1, float(value))
        return (2, value)

    values.sort(key=policy_order)
    deduped = []
    typed_seen = set()
    for value in values:
        if isinstance(value, bool):
            typed_key = ("bool", value)
        elif isinstance(value, (int, float)):
            typed_key = ("number", float(value))
        else:
            typed_key = ("string", value)
        if typed_key not in typed_seen:
            typed_seen.add(typed_key)
            deduped.append(value)
    return deduped


def resolve_values(answers: dict[str, Any], facts: list[dict[str, Any]], path: str) -> list[Any]:
    if path.startswith("answers."):
        path = path[len("answers."):]
        first = path.split(".", 1)[0]
        answer = answers.get(first)
        value = answer_path_value(answer, path) if isinstance(answer, dict) else None
        value = scalar(value)
        return [] if value is None else [value]
    if path.startswith("facts."):
        return fact_values(facts, path[len("facts."):])
    first = path.split(".", 1)[0]
    if first in answers:
        value = scalar(answer_path_value(answers[first], path))
        return [] if value is None else [value]
    return fact_values(facts, path)


def truthy(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if not math.isfinite(float(value)):
            raise PolicyError("non-finite number cannot be used as a boolean")
        return float(value) != 0.0
    if isinstance(value, str):
        raise PolicyError("strings require an explicit comparison")
    raise PolicyError("value cannot be used as a boolean")


def compare_values(left: Any, op: str, right: Any) -> bool:
    numeric = (
        isinstance(left, (int, float))
        and not isinstance(left, bool)
        and isinstance(right, (int, float))
        and not isinstance(right, bool)
        and math.isfinite(float(left))
        and math.isfinite(float(right))
    )
    if numeric:
        left, right = float(left), float(right)
    elif isinstance(left, bool) and isinstance(right, bool):
        if op == "==":
            return left == right
        if op == "!=":
            return left != right
        return False
    elif not (isinstance(left, str) and isinstance(right, str)):
        if op == "==":
            return False
        if op == "!=":
            return True
        return False
    try:
        return {
            ">=": left >= right,
            "<=": left <= right,
            ">": left > right,
            "<": left < right,
            "==": left == right,
            "!=": left != right,
        }[op]
    except TypeError:
        return False


def eval_expr(expr: Expr, answers: dict[str, Any], facts: list[dict[str, Any]]) -> bool:
    if expr.kind == "or":
        return eval_expr(expr.left, answers, facts) or eval_expr(expr.right, answers, facts)
    if expr.kind == "and":
        return eval_expr(expr.left, answers, facts) and eval_expr(expr.right, answers, facts)
    if expr.kind == "not":
        return not eval_expr(expr.left, answers, facts)
    if expr.kind == "compare":
        if expr.left.kind not in {"literal", "path"} or expr.right.kind not in {"literal", "path"}:
            raise PolicyError("boolean expression cannot be used as a comparison operand")
        left = expression_values(expr.left, answers, facts)
        right = expression_values(expr.right, answers, facts)
        if not left or not right:
            return False
        return any(compare_values(a, expr.value, b) for a in left for b in right)
    if expr.kind == "literal":
        return truthy(expr.value)
    if expr.kind == "path":
        values = resolve_values(answers, facts, expr.value)
        if not values:
            return False
        saw_error = None
        for value in values:
            try:
                if truthy(value):
                    return True
            except PolicyError as error:
                saw_error = error
        if saw_error:
            raise saw_error
        return False
    raise PolicyError(f"unknown expression kind {expr.kind}")


def expression_values(expr: Expr, answers: dict[str, Any], facts: list[dict[str, Any]]) -> list[Any]:
    if expr.kind == "literal":
        return [expr.value]
    if expr.kind == "path":
        return resolve_values(answers, facts, expr.value)
    raise PolicyError("boolean expression cannot be used as a comparison operand")


@dataclass(frozen=True)
class CompiledRule:
    name: str
    source: str
    expr: Expr
    action: str
    sink: str | None = None


class PolicySet:
    def __init__(self, config: dict[str, Any]):
        if not isinstance(config, dict):
            raise PolicyError("policy config must be a mapping")
        self.shadow_mode = bool(config.get("shadow_mode", True))
        self.default_action = str(config.get("default_action", "annotate"))
        if self.default_action not in VALID_ACTIONS:
            raise PolicyError(f"invalid default action {self.default_action!r}")
        self.rules: list[CompiledRule] = []
        names = set()
        saw_inline_default = False
        for entry in config.get("policies", []) or []:
            if not isinstance(entry, dict):
                raise PolicyError("policy entries must be mappings")
            if "default" in entry:
                if saw_inline_default:
                    raise PolicyError("only one inline default policy is allowed")
                saw_inline_default = True
                self.default_action = str(entry["default"])
                if self.default_action not in VALID_ACTIONS:
                    raise PolicyError(f"invalid default action {self.default_action!r}")
                continue
            name = str(entry.get("name", ""))
            source = str(entry.get("when", ""))
            action = str(entry.get("action", "annotate"))
            if not name.strip() or not source.strip():
                raise PolicyError("policy rules need non-empty name and when fields")
            if action not in VALID_ACTIONS:
                raise PolicyError(f"invalid action {action!r} for policy {name}")
            if name in names:
                raise PolicyError(f"duplicate policy {name}")
            names.add(name)
            self.rules.append(
                CompiledRule(name, source, Parser.parse(source), action, entry.get("sink"))
            )

    @classmethod
    def from_yaml_text(cls, text: str) -> "PolicySet":
        return cls(yaml.safe_load(text))

    def evaluate(self, answers: dict[str, Any], facts: list[dict[str, Any]]) -> dict[str, Any]:
        errors = []
        for rule in self.rules:
            try:
                matched = eval_expr(rule.expr, answers, facts)
            except PolicyError as error:
                errors.append(f"{rule.name}: {error}")
                continue
            if matched:
                return self.outcome(rule.action, rule.name)
        if errors:
            return self.outcome("escalate", "fail-open")
        return self.outcome(self.default_action, "default")

    def outcome(self, requested: str, rule: str) -> dict[str, Any]:
        shadowed = self.shadow_mode and requested != "annotate"
        return {
            "action": "annotate" if shadowed else requested,
            "requested_action": requested,
            "rule": rule,
            "shadowed": shadowed,
        }


def load_default_policy(path) -> PolicySet:
    return PolicySet.from_yaml_text(path.read_text(encoding="utf-8"))


def provider_error_policy(shadow_mode: bool = True) -> dict[str, Any]:
    shadowed = shadow_mode
    return {
        "action": "annotate" if shadowed else "escalate",
        "requested_action": "escalate",
        "rule": "fail-open",
        "shadowed": shadowed,
    }
