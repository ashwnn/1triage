"""Serve a trained Scene1 SystemOne cross-encoder.

POST /v1/systemone implements the SystemOne wire dialect consumed by
1triage's local provider. Inference uses the same compact state rendering,
hypothesis generation, premise budgeting, calibration and deterministic
settings as training.
"""
from __future__ import annotations

import asyncio
import gc
import math
import os
import threading
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, AsyncIterator

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

if __package__ in (None, ""):
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from systemone.artifact_digest import bundle_digest  # type: ignore[no-redef]
    from systemone.common import (  # type: ignore[no-redef]
        CONFIG_FILE, Question, SystemOneRequest, SystemOneResponse, Usage,
        budget_premise, calibration_key, choice_answer, clean_bias,
        entailment_index, hypotheses, local_dir, make_deterministic,
        noul_answer, load_tokenizer, pair_scores, read_config, render_state, score_answer,
    )
else:
    from .artifact_digest import bundle_digest
    from .common import (
        CONFIG_FILE, Question, SystemOneRequest, SystemOneResponse, Usage,
        budget_premise, calibration_key, choice_answer, clean_bias,
        entailment_index, hypotheses, local_dir, make_deterministic,
        noul_answer, load_tokenizer, pair_scores, read_config, render_state, score_answer,
    )


class Scene1SystemOne:
    """A loaded Scene1 cross-encoder. Requests are serialized for determinism."""

    def __init__(self, path: str, device: str | None = None, max_length: int | None = None,
                 chunk: int | None = None) -> None:
        import torch
        from transformers import AutoModelForSequenceClassification

        make_deterministic()
        configured_path = str(path)
        local = local_dir(configured_path)
        self.path = str(Path(local).resolve())
        self.config = read_config(local)
        self.name = self.config.get("name") or Path(configured_path).name or configured_path
        self.checkpoint_digest, self.checkpoint_digest_info = bundle_digest(Path(local))
        self.version = self.checkpoint_digest or self.config.get("revision") or self.config.get("version")
        self.device = device or ("cuda" if torch.cuda.is_available() else "cpu")
        dtype = torch.float16 if self.device.startswith("cuda") else torch.float32
        self.tokenizer = load_tokenizer(local)
        self.model = AutoModelForSequenceClassification.from_pretrained(local, dtype=dtype).to(self.device).eval()
        self.positive_index = int(self.config.get("positive_index", entailment_index(self.model)))
        self.max_length = max_length or int(self.config.get("max_length", 2048))
        self.chunk = chunk or (16 if self.device.startswith("cuda") else 4)
        self.question_temperature = self.config.get("question_temperature", {})
        self.type_temperature = self.config.get("type_temperature", self.config.get("temperature", {}))
        self.question_bias = clean_bias(self.config.get("question_bias", {}))
        self.type_bias = clean_bias(self.config.get("type_bias", self.config.get("bias", {})))
        self._lock = threading.Lock()

    def temperature_for(self, qid: str, question: Question) -> float:
        if qid in self.question_temperature:
            return float(self.question_temperature[qid])
        key = calibration_key(question)
        return float(self.type_temperature.get(key, self.type_temperature.get(question.type, 1.0)))

    def bias_for(self, qid: str, question: Question) -> float:
        if question.type != "noul":
            return 0.0
        if qid in self.question_bias:
            return float(self.question_bias[qid])
        key = calibration_key(question)
        return float(self.type_bias.get(key, self.type_bias.get("noul", 0.0)))

    def premises_for(self, premise: str, groups: list[tuple[str, Question, list[Any], int, int]],
                     hyps: list[str]) -> list[str]:
        premise_ids = self.tokenizer(premise, add_special_tokens=False)["input_ids"]
        premises: list[str] = [premise] * len(hyps)
        for _qid, _question, _options, start, count in groups:
            budgeted = budget_premise(self.tokenizer, premise, hyps[start:start + count],
                                      self.max_length, premise_ids=premise_ids)
            for index in range(start, start + count):
                premises[index] = budgeted
        return premises

    def scores(self, premises: list[str], hyps: list[str]) -> tuple[list[float], int]:
        import torch

        output: list[float] = []
        tokens = 0
        with torch.inference_mode():
            for index in range(0, len(hyps), self.chunk):
                part_hyps = hyps[index:index + self.chunk]
                part_premises = premises[index:index + self.chunk]
                encoded = self.tokenizer(part_premises, part_hyps, truncation="only_first",
                                         max_length=self.max_length, padding=True,
                                         return_tensors="pt").to(self.device)
                tokens += int(encoded["attention_mask"].sum())
                logits = self.model(**encoded).logits
                output.extend(pair_scores(self.model, logits, self.positive_index).tolist())
                del encoded, logits
        return output, tokens

    def answer(self, request: SystemOneRequest) -> SystemOneResponse:
        started = time.perf_counter()
        premise = render_state(request.state)
        groups: list[tuple[str, Question, list[Any], int, int]] = []
        hyps: list[str] = []
        for qid, question in request.questions.items():
            texts, options = hypotheses(question)
            groups.append((qid, question, options, len(hyps), len(texts)))
            hyps.extend(texts)
        with self._lock:
            flat, tokens = self.scores(self.premises_for(premise, groups, hyps), hyps)
        answers: dict[str, Any] = {}
        for qid, question, options, start, count in groups:
            temperature = self.temperature_for(qid, question)
            adjusted = [score / temperature for score in flat[start:start + count]]
            bias = self.bias_for(qid, question)
            if bias:
                adjusted[0] += bias
            peak = max(adjusted)
            probabilities = [math.exp(score - peak) for score in adjusted]
            if question.type == "noul":
                answers[qid] = noul_answer(probabilities[0], probabilities[1])
            elif question.type == "choice":
                answers[qid] = choice_answer(options, probabilities)
            else:
                answers[qid] = score_answer(options, probabilities)
        return SystemOneResponse(
            model=self.name,
            model_version=self.version,
            answers=answers,
            usage=Usage(input_tokens=tokens, output_tokens=0),
            latency_ms=(time.perf_counter() - started) * 1000,
        )


_model: Scene1SystemOne | None = None
_model_lock = asyncio.Lock()


def configured_model() -> str:
    return os.environ.get("SCENE1_SYSTEMONE_MODEL") or os.environ.get("KENNING_MODEL") or "scene1-systemone"


def load_model(path: str | None = None) -> Scene1SystemOne:
    max_length = os.environ.get("SCENE1_SYSTEMONE_MAX_LENGTH")
    chunk = os.environ.get("SCENE1_SYSTEMONE_CHUNK")
    return Scene1SystemOne(
        path or configured_model(),
        max_length=int(max_length) if max_length else None,
        chunk=int(chunk) if chunk else None,
    )


def current_model() -> Scene1SystemOne:
    global _model
    if _model is None:
        _model = load_model()
    return _model


def describe(model: Scene1SystemOne) -> dict[str, object]:
    return {
        "model": model.name,
        "model_version": model.version,
        "path": model.path,
        "device": model.device,
        "max_length": model.max_length,
        "base_model": model.config.get("base_model", model.path),
        "question_temperature": model.question_temperature,
        "type_temperature": model.type_temperature,
        "question_bias": model.question_bias,
        "type_bias": model.type_bias,
    }


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    model = await asyncio.to_thread(current_model)
    print(f"[scene1-systemone] serving {model.name} on {model.device}, max_length={model.max_length}", flush=True)
    yield


app = FastAPI(title="Scene1 SystemOne", version="1", lifespan=lifespan)


@app.get("/health")
async def health() -> dict[str, object]:
    return {"status": "ok", **describe(current_model())}


class LoadRequest(BaseModel):
    model: str


@app.post("/admin/load")
async def admin_load(request: LoadRequest) -> dict[str, object]:
    """Hot-load a local model directory or Hugging Face id.

    This development server is intended for localhost use; unlike the builder's
    multi-model registry there is no registry indirection here.
    """
    global _model
    async with _model_lock:
        new = await asyncio.to_thread(load_model, request.model)
        old, _model = _model, new
        del old
        gc.collect()
        try:
            import torch
            torch.cuda.empty_cache()
        except Exception:
            pass
    return {"status": "ok", **describe(new)}


@app.post("/v1/systemone", response_model=SystemOneResponse, response_model_exclude_none=True)
async def systemone(request: SystemOneRequest) -> SystemOneResponse:
    try:
        return await asyncio.to_thread(current_model().answer, request)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc


def main() -> None:
    import uvicorn

    uvicorn.run(
        "systemone.serve:app",
        host=os.environ.get("SCENE1_SYSTEMONE_HOST", "127.0.0.1"),
        port=int(os.environ.get("SCENE1_SYSTEMONE_PORT", "8091")),
        log_level="info",
    )


if __name__ == "__main__":
    main()
