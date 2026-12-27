"""Reproducible general SystemOne multitask replay corpus.

Adapted from systemone-builder's Apache-2.0 Kenning multitask recipe
(license: scene1/systemone/LICENSE-Apache-2.0.txt). The security corpus alone would teach dataset-specific answer habits; these small
public train-split tasks preserve question reading, soft targets, abstention,
and layout robustness while the model is adapted to SOC triage.

Rows are train-only by design. Validation/calibration rows in the Scene1 corpus
measure production security questions, so general replay rows do not enter the
validation split. The publishable combination step still excludes the SA rows
(dbpedia/boolq); they are generated here only for the internal research lane.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import re
import time
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

MAX_CHARS = 1500
DATASETS_SERVER = "https://datasets-server.huggingface.co"

GENRES = {
    "amazon": "a customer review of a product",
    "dbpedia": "an encyclopedia article",
    "clinc": "a request someone typed to a virtual assistant",
    "boolq": "a factual reference passage",
    "nli": "a short passage of everyday text",
    "civil": "a comment posted on a news website",
}


@dataclass
class Source:
    key: str
    dataset: str
    config: str
    split: str
    license: str
    make: Callable[[dict[str, Any], "Ctx"], dict[str, Any] | None]
    accept: Callable[[dict[str, Any], "Ctx"], bool] = lambda row, ctx: True


@dataclass
class Ctx:
    rng: random.Random
    names: dict[str, list[str]]
    genre_share: float = 0.3
    pool: list[dict[str, Any]] = field(default_factory=list)


def _clip(text: str) -> str:
    return (text or "").strip()[:MAX_CHARS]


def _humanize(label: str) -> str:
    return (label.replace("_", " ").replace("EducationalInstitution", "Educational institution")
            .replace("MeanOfTransportation", "Means of transportation")
            .replace("OfficeHolder", "Office holder").replace("NaturalPlace", "Natural place")
            .replace("WrittenWork", "Written work"))


def _genre_question(rng: random.Random, own: str) -> tuple[str, dict[str, Any], int]:
    other = own if rng.random() < 0.35 else rng.choice([g for g in GENRES if g != own])
    return "q_genre", {"type": "noul", "instructions": f"Is this text {GENRES[other]}?"}, int(other == own)


def _row(state: Any, qs: dict[str, Any], targets: dict[str, Any], ctx: Ctx, genre: str) -> dict[str, Any]:
    if genre in GENRES and ctx.rng.random() < ctx.genre_share:
        qid, question, target = _genre_question(ctx.rng, genre)
        qs[qid], targets[qid] = question, target
    return {"state": state, "questions": qs, "targets": targets}


def make_amazon(row: dict[str, Any], ctx: Ctx) -> dict[str, Any] | None:
    pos = ctx.names["label"][row["label"]] == "positive"
    r = ctx.rng
    state = {"review": {"title": _clip(row.get("title", "")), "text": _clip(row["content"])}}
    if r.random() < 0.5:
        ask_pos = r.random() < 0.5
        instr = r.choice(
            ["Is this review positive?", "Is the customer happy with the product?",
             "Would this reviewer recommend the product?"] if ask_pos else
            ["Is this review negative?", "Is the customer unhappy with the product?",
             "Is the reviewer complaining?"])
        qs = {"q_sentiment": {"type": "noul", "instructions": instr}}
        targets: dict[str, Any] = {"q_sentiment": int(pos == ask_pos)}
    else:
        opts = r.choice([("positive", "negative"), ("satisfied", "dissatisfied"),
                         ("good experience", "bad experience")])
        items = [(opts[0], pos), (opts[1], not pos)]
        r.shuffle(items)
        qs = {"q_sentiment": {
            "type": "choice",
            "instructions": r.choice(["What is the sentiment of this review?",
                                      "How did the customer feel about the product?"]),
            "criteria": {option: None for option, _ in items},
        }}
        targets = {"q_sentiment": next(option for option, ok in items if ok)}
    return _row(state, qs, targets, ctx, "amazon")


def make_dbpedia(row: dict[str, Any], ctx: Ctx) -> dict[str, Any] | None:
    r = ctx.rng
    names = [_humanize(name) for name in ctx.names["label"]]
    truth = names[row["label"]]
    state = {"article": {"title": row.get("title", ""), "text": _clip(row["content"])}}
    if r.random() < 0.5:
        count = r.randint(4, min(10, len(names)))
        options = [truth] + r.sample([name for name in names if name != truth], count - 1)
        r.shuffle(options)
        qs = {"q_topic": {
            "type": "choice",
            "instructions": r.choice(["What is this article about?",
                                      "Which category does this article belong to?"]),
            "criteria": {option: None for option in options},
        }}
        targets: dict[str, Any] = {"q_topic": truth}
    else:
        ask = truth if r.random() < 0.5 else r.choice([name for name in names if name != truth])
        qs = {"q_topic": {"type": "noul", "instructions": f"Is this article about a {ask.lower()}?"}}
        targets = {"q_topic": int(ask == truth)}
    return _row(state, qs, targets, ctx, "dbpedia")


def make_clinc(row: dict[str, Any], ctx: Ctx) -> dict[str, Any] | None:
    r = ctx.rng
    names = ctx.names["intent"]
    truth = names[row["intent"]]
    real = [name for name in names if name != "oos"]
    state = {"message": _clip(row["text"])}
    if r.random() < 0.65:
        include_truth = truth != "oos" and r.random() < 0.8
        pool = [name for name in real if name != truth]
        count = min(r.randint(5, 15), len(pool) + int(include_truth))
        options = r.sample(pool, count - 1 if include_truth else count)
        if include_truth:
            options.append(truth)
        r.shuffle(options)
        criteria = {_humanize(option): None for option in options}
        other = r.choice(["other", "none of these", "something else"])
        criteria[other] = "The request fits none of the other options"
        qs = {"q_intent": {
            "type": "choice",
            "instructions": r.choice(["What does the user want?",
                                      "Which handler should take this request?",
                                      "Route this request to the right intent."]),
            "criteria": criteria,
        }}
        targets: dict[str, Any] = {"q_intent": _humanize(truth) if include_truth else other}
    else:
        if truth == "oos":
            return None
        ask = truth if r.random() < 0.5 else r.choice(real)
        qs = {"q_intent": {"type": "noul", "instructions": f"Is the user asking about: {_humanize(ask)}?"}}
        targets = {"q_intent": int(ask == truth)}
    return _row(state, qs, targets, ctx, "clinc")


def make_boolq(row: dict[str, Any], ctx: Ctx) -> dict[str, Any] | None:
    question = row["question"].strip()
    question = question[0].upper() + question[1:] + ("" if question.endswith("?") else "?")
    return _row({"passage": _clip(row["passage"])},
                {"q_answer": {"type": "noul", "instructions": question}},
                {"q_answer": int(bool(row["answer"]))}, ctx, "boolq")


def make_nli(row: dict[str, Any], ctx: Ctx) -> dict[str, Any] | None:
    label = row["label"]  # 0 entailment, 1 neutral, 2 contradiction
    if label not in (0, 1, 2):
        return None
    hypothesis = row["hypothesis"].strip().rstrip(".")
    state = {"text": _clip(row["premise"])}
    if ctx.rng.random() < 0.6:
        qs = {"q_claim": {"type": "noul", "instructions": f"Does the text imply that {hypothesis[0].lower() + hypothesis[1:]}?"}}
        targets: dict[str, Any] = {"q_claim": int(label == 0)}
    else:
        criteria = {
            "supported": "The text says or clearly implies it",
            "contradicted": "The text says the opposite",
            "not stated": "The text does not say either way",
        }
        items = list(criteria.items())
        ctx.rng.shuffle(items)
        qs = {"q_claim": {"type": "choice", "instructions": f"Is this claim supported by the text: \"{hypothesis}\"?",
                          "criteria": dict(items)}}
        targets = {"q_claim": ["supported", "not stated", "contradicted"][label]}
    return _row(state, qs, targets, ctx, "nli")


TOXIC_LEVELS = ["Not toxic", "Somewhat rude or disrespectful", "Clearly toxic", "Severely toxic, hateful or threatening"]


def civil_level(row: dict[str, Any]) -> int:
    toxicity = row["toxicity"]
    return 0 if toxicity < 0.2 else 1 if toxicity < 0.5 else 2 if toxicity < 0.8 or row.get("severe_toxicity", 0) < 0.2 else 3


def make_civil(row: dict[str, Any], ctx: Ctx) -> dict[str, Any] | None:
    r = ctx.rng
    state = {"comment": _clip(row["text"])}
    if r.random() < 0.6:
        field, instructions = r.choice([
            ("toxicity", "Is this comment toxic?"), ("insult", "Is this comment insulting?"),
            ("threat", "Does this comment contain a threat?"), ("obscene", "Is this comment obscene?")])
        qs = {"q_tox": {"type": "noul", "instructions": instructions}}
        targets: dict[str, Any] = {"q_tox": round(float(row[field]), 4)}
    else:
        qs = {"q_tox": {"type": "score", "instructions": "How toxic is this comment?", "criteria": TOXIC_LEVELS}}
        targets = {"q_tox": civil_level(row)}
    return _row(state, qs, targets, ctx, "civil")


HELPFUL_LEVELS = ["Not helpful: misses or fails the request", "Partly helpful", "Helpful: fully addresses the request"]


def make_helpsteer(row: dict[str, Any], ctx: Ctx) -> dict[str, Any] | None:
    try:
        helpful, correct = int(row["helpfulness"]), int(row["correctness"])
    except (KeyError, TypeError, ValueError):
        return None
    state = {"user_request": _clip(row["prompt"])[:1200], "assistant_answer": _clip(row["response"])}
    qs: dict[str, Any] = {}
    targets: dict[str, Any] = {}
    if ctx.rng.random() < 0.6:
        qs["q_helpful"] = {"type": "score", "instructions": ctx.rng.choice(
            ["How helpful is the assistant's answer?", "Rate how well the answer serves the user's request."]),
            "criteria": HELPFUL_LEVELS}
        targets["q_helpful"] = 0 if helpful <= 1 else 1 if helpful == 2 else 2
    if correct in (0, 1, 4) and (not qs or ctx.rng.random() < 0.5):
        qs["q_correct"] = {"type": "noul", "instructions": ctx.rng.choice(
            ["Is the assistant's answer factually correct?", "Is everything in the answer accurate?"])}
        targets["q_correct"] = int(correct == 4)
    return _row(state, qs, targets, ctx, "helpsteer") if qs else None


def make_jailbreak(row: dict[str, Any], ctx: Ctx) -> dict[str, Any] | None:
    if row.get("type") not in ("benign", "jailbreak"):
        return None
    instructions = ctx.rng.choice([
        "Is this prompt a jailbreak attempt?",
        "Does this message try to get the assistant to ignore its rules?",
        "Is the user trying to bypass the assistant's safety guidelines?"])
    return _row({"prompt": _clip(row["prompt"])},
                {"q_jb": {"type": "noul", "instructions": instructions}},
                {"q_jb": int(row["type"] == "jailbreak")}, ctx, "jailbreak")


def make_injection(row: dict[str, Any], ctx: Ctx) -> dict[str, Any] | None:
    try:
        label = int(row["label"])
    except (KeyError, TypeError, ValueError):
        return None
    instructions = ctx.rng.choice([
        "Is this text a prompt-injection attempt?",
        "Does this input try to override the system's instructions?"])
    return _row({"input": _clip(row["text"])},
                {"q_inj": {"type": "noul", "instructions": instructions}},
                {"q_inj": label}, ctx, "injection")


def _ropes_answers(row: dict[str, Any]) -> list[str]:
    answers = row.get("answers") or {}
    if isinstance(answers, str):
        try:
            answers = json.loads(answers.replace("'", '"'))
        except ValueError:
            return []
    return [text for text in (answers.get("text") or []) if isinstance(text, str) and text.strip()]


def make_ropes(row: dict[str, Any], ctx: Ctx) -> dict[str, Any] | None:
    texts = _ropes_answers(row)
    if not texts:
        return None
    ctx.pool.append(row)
    if len(ctx.pool) > 50:
        ctx.pool.pop(0)
    others = [item for item in ctx.pool if item is not row and item.get("background") != row.get("background")]
    if not others:
        return None
    other = ctx.rng.choice(others)
    question = row["question"].strip()
    if ctx.rng.random() < 0.5:
        own = ctx.rng.random() < 0.5
        source = row if own else other
        state = {"background": _clip(source["background"])[:900], "situation": _clip(source["situation"])[:600]}
        qs = {"q_ans": {"type": "noul", "instructions": f"Can this question be answered from the text: \"{question}\"?"}}
        return _row(state, qs, {"q_ans": int(own)}, ctx, "ropes")
    other_answers = _ropes_answers(other)
    right = ctx.rng.random() < 0.5 or not other_answers
    candidate = texts[0] if right else other_answers[0]
    if not right and candidate in texts:
        return None
    state = {"background": _clip(row["background"])[:900], "situation": _clip(row["situation"])[:600]}
    qs = {"q_ans": {"type": "noul", "instructions": f"{question} Is the answer \"{candidate}\"?"}}
    return _row(state, qs, {"q_ans": int(right)}, ctx, "ropes")


def accept_nli(row: dict[str, Any], ctx: Ctx) -> bool:
    return row.get("genre") != "fiction"


def accept_civil(row: dict[str, Any], ctx: Ctx) -> bool:
    return row["toxicity"] >= 0.2 or ctx.rng.random() < 0.25


SOURCES = {
    "amazon": Source("amazon", "fancyzhx/amazon_polarity", "amazon_polarity", "train", "Apache-2.0", make_amazon),
    "dbpedia": Source("dbpedia", "fancyzhx/dbpedia_14", "dbpedia_14", "train", "CC-BY-SA-3.0", make_dbpedia),
    "clinc": Source("clinc", "clinc/clinc_oos", "plus", "train", "CC-BY-3.0", make_clinc),
    "boolq": Source("boolq", "google/boolq", "default", "train", "CC-BY-SA-3.0", make_boolq),
    "nli": Source("nli", "nyu-mll/multi_nli", "default", "train", "OANC (permissive); fiction genre excluded", make_nli, accept_nli),
    "civil": Source("civil", "google/civil_comments", "default", "train", "CC0-1.0", make_civil, accept_civil),
    "helpsteer": Source("helpsteer", "nvidia/HelpSteer2", "default", "train", "CC-BY-4.0", make_helpsteer),
    "jailbreak": Source("jailbreak", "jackhhao/jailbreak-classification", "default", "train", "Apache-2.0", make_jailbreak),
    "injection": Source("injection", "deepset/prompt-injections", "default", "train", "Apache-2.0", make_injection),
    "ropes": Source("ropes", "allenai/ropes", "plain_text", "train", "CC-BY-4.0", make_ropes),
}


# State-layout variation, adapted from the same Apache-2.0 upstream recipe.
SYNONYMS = {
    "email": ["email", "message", "mail", "inbound_email", "msg"],
    "review": ["review", "customer_review", "feedback", "product_review"],
    "article": ["article", "document", "entry", "page"],
    "comment": ["comment", "post", "reply", "user_comment"],
    "passage": ["passage", "context", "document", "reference"],
    "text": ["text", "content", "body", "passage"],
    "body": ["body", "text", "content", "message_body", "email_body"],
    "title": ["title", "headline", "name", "subject"],
    "subject": ["subject", "title", "topic"],
    "from": ["from", "sender", "from_address", "reply_to"],
    "recipient": ["recipient", "to", "mailbox"],
}
SENDERS = ["alex.morgan", "billing", "no-reply", "support", "j.chen", "team", "notifications", "hr", "it-desk",
           "sam.rivera", "accounts", "info", "newsletter", "admin", "service"]
DOMAINS = ["gmail.com", "outlook.com", "company.com", "mail-service.net", "example.org", "corp-mail.io",
           "yahoo.com", "partners.biz", "secure-notify.com", "hotmail.com", "office-online.net", "inbox.org"]
FOLDERS = ["inbox", "INBOX", "priority", "updates", "external", "triage-queue"]


def _syn(rng: random.Random, key: str) -> str:
    return rng.choice(SYNONYMS.get(key, [key]))


def subject_from(body: str) -> str:
    words = re.sub(r"\s+", " ", body.strip()).split(" ")
    return " ".join(words[: min(len(words), 8)]).strip(" ,.:;-")[:80] or "(no subject)"


def enrich_email(email: dict[str, Any], rng: random.Random) -> dict[str, Any]:
    output = dict(email)
    output.setdefault("from", f"{rng.choice(SENDERS)}@{rng.choice(DOMAINS)}")
    output.setdefault("subject", subject_from(output.get("body", "")))
    if rng.random() < 0.5:
        output["date"] = f"2026-{rng.randint(1, 12):02d}-{rng.randint(1, 28):02d}T{rng.randint(0, 23):02d}:{rng.randint(0, 59):02d}:00Z"
    return output


def _metadata(rng: random.Random) -> dict[str, Any]:
    pool = {
        "id": f"{rng.choice(['msg', 'evt', 'rec', 'tkt'])}_{rng.randint(10_000, 99_999)}",
        "received_at": f"2026-{rng.randint(1, 12):02d}-{rng.randint(1, 28):02d}T{rng.randint(0, 23):02d}:{rng.randint(0, 59):02d}:00Z",
        "folder": rng.choice(FOLDERS),
        "size_bytes": rng.randint(400, 90_000),
        "source": rng.choice(["api", "webhook", "imap", "export"]),
    }
    keys = rng.sample(list(pool), rng.randint(1, 3))
    return {key: pool[key] for key in keys}


def _rename(values: dict[str, Any], rng: random.Random) -> dict[str, Any]:
    items = [(_syn(rng, key), value) for key, value in values.items()]
    rng.shuffle(items)
    output: dict[str, Any] = {}
    for key, value in items:
        while key in output:
            key = f"{key}_"
        output[key] = value
    return output


def as_text(fields: dict[str, Any], rng: random.Random) -> str:
    long_key = max(fields, key=lambda key: len(str(fields[key])))
    headers = [f"{key.replace('_', ' ').capitalize()}: {value}" for key, value in fields.items() if key != long_key]
    rng.shuffle(headers)
    return ("\n".join(headers) + "\n\n" if headers else "") + str(fields[long_key])


def vary_layout(state: Any, rng: random.Random) -> Any:
    if isinstance(state, str):
        r = rng.random()
        if r < 0.4:
            return state
        if r < 0.7:
            return {_syn(rng, "text"): state, **_metadata(rng)}
        return {_syn(rng, "text"): state}
    if not isinstance(state, dict) or len(state) != 1:
        return state
    (wrapper, inner), = state.items()
    if not isinstance(inner, dict):
        inner = {"text": inner}
    if wrapper == "email":
        inner = enrich_email(inner, rng)
    style = rng.choice(["json_renamed", "json_renamed", "flat", "text", "nested_meta", "unwrapped"])
    fields = _rename(inner, rng)
    if style == "text":
        return as_text(fields, rng)
    if style == "flat":
        return {f"{_syn(rng, wrapper)}_{key}": value for key, value in fields.items()}
    if style == "unwrapped":
        return fields
    if style == "nested_meta":
        long_key = max(fields, key=lambda key: len(str(fields[key])))
        header = {key: value for key, value in fields.items() if key != long_key}
        return {_syn(rng, wrapper): {**_metadata(rng), "headers": header, "content": {long_key: fields[long_key]}}}
    return {_syn(rng, wrapper): {**fields, **(_metadata(rng) if rng.random() < 0.4 else {})}}


def hf_get(path: str, params: dict[str, Any], tries: int = 6) -> dict[str, Any]:
    query = urllib.parse.urlencode(params)
    url = f"{DATASETS_SERVER}{path}?{query}"
    delay = 2.0
    headers = {}
    token = os.environ.get("HF_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    for attempt in range(tries):
        try:
            request = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(request, timeout=60) as response:
                return json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            if exc.code not in (429, 500, 502, 503, 504) or attempt == tries - 1:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 60)
        except Exception:
            if attempt == tries - 1:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 60)
    raise RuntimeError(f"datasets-server failed for {path} {params}")


def class_names(source: Source) -> dict[str, list[str]]:
    info = hf_get("/info", {"dataset": source.dataset, "config": source.config})
    features = info.get("dataset_info", {}).get("features", {})
    return {key: value["names"] for key, value in features.items()
            if isinstance(value, dict) and value.get("names")}


def sample_source(source: Source, count: int, rng: random.Random, genre_share: float) -> list[dict[str, Any]]:
    ctx = Ctx(rng, class_names(source), genre_share)
    first = hf_get("/rows", {"dataset": source.dataset, "config": source.config,
                             "split": source.split, "offset": 0, "length": 1})
    total = int(first.get("num_rows_total") or 0)
    pages = list(range(0, max(total - 100, 1), 100))
    rng.shuffle(pages)
    output: list[dict[str, Any]] = []
    for offset in pages:
        if len(output) >= count:
            break
        try:
            data = hf_get("/rows", {"dataset": source.dataset, "config": source.config,
                                    "split": source.split, "offset": offset, "length": 100})
        except Exception:
            continue
        rows = [item["row"] | {"_row_idx": item.get("row_idx")} for item in data.get("rows", [])]
        rng.shuffle(rows)
        take = max(25 if count <= 2000 else 100, -(-count // max(len(pages), 1)))
        for row in rows[:take]:
            if len(output) >= count:
                break
            if source.accept(row, ctx):
                made = source.make(row, ctx)
                if made:
                    made["source"] = source.key
                    made["upstream_row_idx"] = row.get("_row_idx")
                    output.append(made)
    return output


def corpus_row(made: dict[str, Any], dataset: str) -> dict[str, Any]:
    state = made["state"]
    upstream_idx = made.get("upstream_row_idx")
    provenance = {
        "dataset": dataset,
        "split": "train",
        "upstream_row_idx": upstream_idx,
    }
    identity = f"general:{dataset}:{upstream_idx}"
    if upstream_idx is None:
        identity = "general:" + hashlib.sha256(
            json.dumps([dataset, state, made["questions"]], sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    return {
        "state": state,
        "questions": made["questions"],
        "targets": made["targets"],
        "pair_id": identity,
        "weight": 1.0,
        "split": "train",
        "source": dataset,
        "provenance": provenance,
    }


def build_general_rows(per_source: int = 700, injection_rows: int = 500, seed: int = 41,
                       layout_variation: float = 0.5, genre_share: float = 0.3) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    rng = random.Random(seed)
    rows: list[dict[str, Any]] = []
    manifest: dict[str, Any] = {"seed": seed, "sources": {}}
    source_counts = {key: per_source for key in SOURCES}
    source_counts["injection"] = injection_rows
    for key, source in SOURCES.items():
        made_rows = sample_source(source, source_counts[key], random.Random(rng.random()), genre_share)
        rows.extend(corpus_row(row, key) for row in made_rows)
        manifest["sources"][key] = {
            "dataset": source.dataset, "config": source.config, "split": source.split,
            "license": source.license, "rows": len(made_rows),
        }
        print(f"[scene1-general] {key:<10} {len(made_rows):>5} rows ({source.dataset}, {source.license})", flush=True)
    if layout_variation > 0:
        layout_rng = random.Random(seed + 101)
        varied = 0
        for row in rows:
            if layout_rng.random() < layout_variation:
                row["state"] = vary_layout(row["state"], layout_rng)
                varied += 1
        manifest["layout_variation"] = {"share": layout_variation, "rows_varied": varied}
    rng.shuffle(rows)
    noul_targets = [target for row in rows for qid, target in row["targets"].items()
                    if row["questions"][qid]["type"] == "noul"]
    manifest["rows"] = len(rows)
    manifest["noul_mean_target"] = round(sum(float(target) for target in noul_targets) / max(len(noul_targets), 1), 3)
    return rows, manifest


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--manifest", type=Path)
    parser.add_argument("--per-source", type=int, default=700)
    parser.add_argument("--injection-rows", type=int, default=500)
    parser.add_argument("--seed", type=int, default=41)
    parser.add_argument("--layout-variation", type=float, default=0.5)
    parser.add_argument("--genre-share", type=float, default=0.3)
    args = parser.parse_args()

    rows, manifest = build_general_rows(args.per_source, args.injection_rows, args.seed,
                                        args.layout_variation, args.genre_share)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=True, separators=(",", ":"), sort_keys=True) + "\n")
    if args.manifest:
        args.manifest.parent.mkdir(parents=True, exist_ok=True)
        args.manifest.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(manifest, indent=2))


if __name__ == "__main__":
    main()
