"""PyTorch/Transformers backend for cross-encoder candidate training.

This module keeps heavyweight imports inside the training entry point so the
CPU-only data, conversion, metrics, and mock smoke tests do not require torch.
"""

import hashlib
import json
import math
import os
import platform
import random
import tempfile
from collections import Counter
from contextlib import nullcontext
from dataclasses import asdict, dataclass
from pathlib import Path

try:
    from .data import CandidateScoringExample, specs_key
    from .metrics import ScoredGroup, fit_temperature, summarize_records
except ImportError:  # Direct execution through scene1/systemone/train.py
    from data import CandidateScoringExample, specs_key
    from metrics import ScoredGroup, fit_temperature, summarize_records

DEFAULT_BASE_MODEL = "tasksource/ModernBERT-base-nli"


@dataclass(frozen=True)
class TrainingSettings:
    base_model: str = DEFAULT_BASE_MODEL
    base_model_revision: str = ""
    max_length: int = 1024
    epochs: int = 2
    batch_groups: int = 1
    eval_batch_groups: int = 2
    gradient_accumulation_steps: int = 4
    learning_rate: float = 2e-5
    weight_decay: float = 0.01
    warmup_ratio: float = 0.1
    max_steps: int = -1
    save_steps: int = 100
    seed: int = 20261221
    mixed_precision: bool = True
    gradient_checkpointing: bool = True
    score_mode: str = "entailment"
    calibration_fraction: float = 0.5

    def validate(self):
        if self.max_length < 64:
            raise ValueError("--max-length must be at least 64")
        if self.epochs < 1:
            raise ValueError("--epochs must be a positive integer")
        if self.batch_groups < 1 or self.eval_batch_groups < 1:
            raise ValueError("batch group counts must be positive")
        if self.gradient_accumulation_steps < 1:
            raise ValueError("--gradient-accumulation-steps must be positive")
        if self.learning_rate <= 0:
            raise ValueError("--learning-rate must be positive")
        if not 0 <= self.warmup_ratio < 1:
            raise ValueError("--warmup-ratio must be in [0, 1)")
        if self.save_steps < 1:
            raise ValueError("--save-steps must be positive")
        if self.score_mode not in ("entailment", "single"):
            raise ValueError("--score-mode must be entailment or single")
        if not 0 <= self.calibration_fraction < 1:
            raise ValueError("--calibration-fraction must be in [0, 1)")


@dataclass(frozen=True)
class CollatedMetadata:
    group_sizes: tuple[int, ...]
    target_distributions: tuple[tuple[float, ...], ...]
    target_indices: tuple[int, ...]
    example_ids: tuple[str, ...]


def entailment_index(config):
    """Find the entailment logit without assuming a vendor-specific ordering."""
    label2id = getattr(config, "label2id", None) or {}
    for label, index in label2id.items():
        if str(label).casefold() == "entailment":
            return int(index)
    id2label = getattr(config, "id2label", None) or {}
    for index, label in id2label.items():
        if str(label).casefold() == "entailment":
            return int(index)
    raise ValueError("score-mode=entailment requires a label named entailment")


def candidate_scores(logits, config, score_mode="entailment"):
    """Select one relevance score per candidate.

    The default uses the pretrained NLI entailment logit, preserving the
    zero-shot premise/hypothesis head instead of discarding it for a randomly
    initialized one-unit head. Nested lists are supported so CPU tests can use
    a mocked model without importing torch.
    """
    if score_mode == "entailment":
        index = entailment_index(config)
    elif score_mode == "single":
        index = 0
    else:
        raise ValueError(f"unsupported score mode: {score_mode}")
    if isinstance(logits, (list, tuple)):
        if any(len(row) <= index for row in logits):
            raise ValueError("model logits do not contain the selected score index")
        if score_mode == "single" and any(len(row) != 1 for row in logits):
            raise ValueError("score-mode=single requires num_labels=1")
        return [row[index] for row in logits]
    if logits.shape[-1] <= index:
        raise ValueError("model logits do not contain the selected score index")
    if score_mode == "single" and logits.shape[-1] != 1:
        raise ValueError("score-mode=single requires num_labels=1")
    return logits[:, index].float()


def collate_examples(examples, tokenizer, max_length):
    """Flatten grouped candidates into premise/hypothesis tokenizer inputs."""
    premises = []
    hypotheses = []
    group_sizes = []
    target_distributions = []
    target_indices = []
    example_ids = []
    for example in examples:
        premise = example.premise()
        group_sizes.append(len(example.candidates))
        target_distributions.append(tuple(example.target_distribution))
        target_indices.append(example.target_index)
        example_ids.append(example.example_id)
        for candidate in example.candidates:
            premises.append(premise)
            hypotheses.append(candidate.statement)
    encoded = tokenizer(
        text=premises,
        text_pair=hypotheses,
        padding=True,
        truncation="only_first",
        max_length=max_length,
        return_tensors="pt",
    )
    metadata = CollatedMetadata(
        group_sizes=tuple(group_sizes),
        target_distributions=tuple(target_distributions),
        target_indices=tuple(target_indices),
        example_ids=tuple(example_ids),
    )
    return encoded, metadata


def grouped_score_lists(scores, group_sizes):
    values = scores.tolist() if hasattr(scores, "tolist") else list(scores)
    groups = []
    cursor = 0
    for size in group_sizes:
        groups.append(tuple(float(value) for value in values[cursor:cursor + size]))
        cursor += size
    if cursor != len(values):
        raise ValueError("group sizes do not consume all candidate scores")
    return groups


def split_validation_calibration(validation, fraction):
    """Split validation states deterministically without separating a state's questions."""
    if fraction <= 0:
        return [], list(validation)
    keys = sorted({example.state_hash for example in validation})
    if len(keys) < 2:
        return [], list(validation)
    calibration_count = min(len(keys) - 1, max(1, round(len(keys) * fraction)))
    calibration_keys = set(keys[:calibration_count])
    calibration = [example for example in validation if example.state_hash in calibration_keys]
    heldout = [example for example in validation if example.state_hash not in calibration_keys]
    return calibration, heldout


def _write_json_atomic(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=path.parent,
                                     delete=False) as handle:
        json.dump(value, handle, indent=2, sort_keys=True)
        handle.write("\n")
        temporary = handle.name
    os.replace(temporary, path)


def _move_batch(encoded, device):
    return {key: value.to(device) if hasattr(value, "to") else value
            for key, value in encoded.items()}


def _target_tensor(torch, target, dtype, device):
    return torch.tensor(target, dtype=dtype, device=device)


def grouped_cross_entropy(torch, scores, metadata):
    losses = []
    cursor = 0
    for size, target in zip(metadata.group_sizes, metadata.target_distributions, strict=True):
        group = scores[cursor:cursor + size]
        log_probabilities = torch.log_softmax(group, dim=0)
        target_tensor = _target_tensor(torch, target, log_probabilities.dtype, log_probabilities.device)
        losses.append(-(target_tensor * log_probabilities).sum())
        cursor += size
    if cursor != scores.shape[0]:
        raise ValueError("group sizes do not consume all candidate scores")
    return torch.stack(losses).mean()


def _batched(examples, batch_size):
    for start in range(0, len(examples), batch_size):
        yield examples[start:start + batch_size]


def evaluate_model(model, tokenizer, examples, settings, torch, device):
    model.eval()
    records = []
    with torch.no_grad():
        for batch in _batched(list(examples), settings.eval_batch_groups):
            encoded, metadata = collate_examples(batch, tokenizer, settings.max_length)
            encoded = _move_batch(encoded, device)
            outputs = model(**encoded)
            scores = candidate_scores(outputs.logits, model.config, settings.score_mode)
            groups = grouped_score_lists(scores, metadata.group_sizes)
            for example, logits in zip(batch, groups, strict=True):
                records.append(ScoredGroup(
                    question=example.question.name,
                    logits=logits,
                    target_distribution=example.target_distribution,
                ))
    return records


def _save_checkpoint(out, model, tokenizer, optimizer, scheduler, settings, step, epoch, torch):
    directory = Path(out) / f"checkpoint-{step}"
    directory.mkdir(parents=True, exist_ok=True)
    model.save_pretrained(directory)
    tokenizer.save_pretrained(directory)
    torch.save(optimizer.state_dict(), directory / "optimizer.pt")
    if scheduler is not None:
        torch.save(scheduler.state_dict(), directory / "scheduler.pt")
    state = {
        "schema": "scene1.systemone.training-state/v1",
        "optimizer_step": step,
        "epoch": epoch,
        "settings": asdict(settings),
    }
    _write_json_atomic(directory / "systemone-training-state.json", state)


def _question_counts(examples):
    return dict(sorted(Counter(example.question.name for example in examples).items()))


def observed_question_pack(examples):
    specs = {}
    for example in examples:
        existing = specs.get(example.question.name)
        if existing is not None and existing != example.question:
            raise ValueError(f"conflicting specs for question {example.question.name}")
        specs[example.question.name] = example.question
    if not specs:
        raise ValueError("no question specs observed")
    return dict(sorted(specs.items()))


def train_cross_encoder(train_examples, validation_examples, out, settings, provenance=None):
    """Fine-tune a sequence-classification cross-encoder over candidate groups."""
    settings.validate()
    if not train_examples:
        raise ValueError("no training examples")
    if not validation_examples:
        raise ValueError("no validation examples")
    examples = [*train_examples, *validation_examples]
    if not all(isinstance(example, CandidateScoringExample) for example in examples):
        raise TypeError("expected CandidateScoringExample inputs")
    pack = observed_question_pack(examples)
    pack_fingerprint = hashlib.sha256(specs_key(pack).encode("utf-8")).hexdigest()
    template_versions = sorted({example.candidate_template_version for example in examples})
    if len(template_versions) != 1:
        raise ValueError("training and validation examples mix candidate template versions")
    out = Path(out)
    if out.exists() and any(out.iterdir()):
        raise ValueError(f"output directory is not empty: {out}")

    import torch
    import transformers
    from transformers import (
        AutoModelForSequenceClassification,
        AutoTokenizer,
        get_linear_schedule_with_warmup,
    )

    torch.manual_seed(settings.seed)
    random.seed(settings.seed)
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    tokenizer = AutoTokenizer.from_pretrained(
        settings.base_model, revision=settings.base_model_revision or None)
    model_kwargs = {}
    if settings.score_mode == "single":
        model_kwargs = {"num_labels": 1, "ignore_mismatched_sizes": True}
    model = AutoModelForSequenceClassification.from_pretrained(
        settings.base_model, revision=settings.base_model_revision or None, **model_kwargs)
    if settings.gradient_checkpointing:
        model.gradient_checkpointing_enable(
            gradient_checkpointing_kwargs={"use_reentrant": False})
        if hasattr(model.config, "use_cache"):
            model.config.use_cache = False
    model.to(device)
    model.train()

    micro_batches_per_epoch = math.ceil(len(train_examples) / settings.batch_groups)
    optimizer_steps_per_epoch = math.ceil(
        micro_batches_per_epoch / settings.gradient_accumulation_steps)
    total_optimizer_steps = optimizer_steps_per_epoch * settings.epochs
    if settings.max_steps > 0:
        total_optimizer_steps = min(total_optimizer_steps, settings.max_steps)
    optimizer = torch.optim.AdamW(model.parameters(), lr=settings.learning_rate,
                                  weight_decay=settings.weight_decay)
    warmup_steps = math.floor(total_optimizer_steps * settings.warmup_ratio)
    scheduler = get_linear_schedule_with_warmup(optimizer, warmup_steps, total_optimizer_steps)
    use_amp = settings.mixed_precision and device.type == "cuda"
    if hasattr(torch, "amp") and hasattr(torch.amp, "GradScaler"):
        scaler = torch.amp.GradScaler("cuda", enabled=use_amp)
    else:
        scaler = torch.cuda.amp.GradScaler(enabled=use_amp)

    out.mkdir(parents=True, exist_ok=True)
    optimizer_step = 0
    micro_step = 0
    stopped = False
    for epoch in range(settings.epochs):
        if stopped:
            break
        shuffled = list(train_examples)
        random.Random(settings.seed + epoch).shuffle(shuffled)
        optimizer.zero_grad(set_to_none=True)
        for batch_index, batch in enumerate(_batched(shuffled, settings.batch_groups)):
            encoded, metadata = collate_examples(batch, tokenizer, settings.max_length)
            encoded = _move_batch(encoded, device)
            autocast = (torch.autocast(device_type="cuda", dtype=torch.float16)
                        if use_amp else nullcontext())
            with autocast:
                outputs = model(**encoded)
                scores = candidate_scores(outputs.logits, model.config, settings.score_mode)
                loss = grouped_cross_entropy(torch, scores, metadata)
                window_start = (batch_index // settings.gradient_accumulation_steps) * settings.gradient_accumulation_steps
                window_size = min(settings.gradient_accumulation_steps,
                                  micro_batches_per_epoch - window_start)
                loss = loss / window_size
            scaler.scale(loss).backward()
            micro_step += 1
            end_of_epoch = batch_index + 1 == micro_batches_per_epoch
            if ((batch_index + 1) % settings.gradient_accumulation_steps == 0) or end_of_epoch:
                scaler.unscale_(optimizer)
                torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
                scaler.step(optimizer)
                scaler.update()
                scheduler.step()
                optimizer.zero_grad(set_to_none=True)
                optimizer_step += 1
                if optimizer_step % settings.save_steps == 0 or optimizer_step == total_optimizer_steps:
                    _save_checkpoint(out, model, tokenizer, optimizer, scheduler,
                                     settings, optimizer_step, epoch, torch)
                if optimizer_step >= total_optimizer_steps:
                    stopped = True
                    break

    calibration, heldout_validation = split_validation_calibration(
        validation_examples, settings.calibration_fraction)
    calibration_records = evaluate_model(model, tokenizer, calibration or validation_examples,
                                         settings, torch, device)
    temperature = fit_temperature(
        [record.logits for record in calibration_records],
        [record.target_distribution for record in calibration_records],
    )
    validation_records = evaluate_model(model, tokenizer, heldout_validation or validation_examples,
                                        settings, torch, device)
    validation_metrics = summarize_records(validation_records, temperature)
    validation_metrics["temperature_in_sample"] = not bool(calibration)
    calibration_metrics = summarize_records(calibration_records, temperature) if calibration else None

    final_directory = out / "final"
    final_directory.mkdir(parents=True, exist_ok=True)
    model.save_pretrained(final_directory)
    tokenizer.save_pretrained(final_directory)
    metadata = {
        "schema": "scene1.systemone.checkpoint-metadata/v1",
        "base_model": settings.base_model,
        "requested_base_model_revision": settings.base_model_revision or None,
        "base_model_revision": getattr(model.config, "_commit_hash", None),
        "settings": asdict(settings),
        "score_mode": settings.score_mode,
        "candidate_template_version": template_versions[0],
        "observed_question_pack_sha256": pack_fingerprint,
        "observed_questions": sorted(pack),
        "training_data": provenance or {},
        "environment": {
            "python": platform.python_version(),
            "torch": torch.__version__,
            "transformers": transformers.__version__,
        },
        "train": {"groups": len(train_examples), "questions": _question_counts(train_examples)},
        "validation": {"groups": len(validation_examples),
                       "questions": _question_counts(validation_examples)},
        "calibration": {
            "groups": len(calibration_records),
            "independent_of_reported_validation": bool(calibration),
            "metrics": calibration_metrics,
        },
        "temperature": temperature,
        "validation_metrics": validation_metrics,
        "training": {
            "optimizer_steps": optimizer_step,
            "micro_steps": micro_step,
            "device": str(device),
        },
        "research_hygiene": {
            "benchmark_rows_must_be_excluded": True,
            "note": "The caller must supply only pre-approved Scene1 training rows. eval/alerts, HALO, Wazuh lab, replay, ORACLE upstream test, SecAlertBench, and near duplicates are eval-only; this metadata cannot prove input provenance.",
        },
    }
    _write_json_atomic(final_directory / "systemone-metadata.json", metadata)
    return metadata
