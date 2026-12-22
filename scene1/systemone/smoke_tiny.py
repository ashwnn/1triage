"""End-to-end CPU wiring smoke with a tiny random ModernBERT classifier.

This validates tokenization, grouped loss, one optimizer step, validation,
temperature fitting, and metadata writing. The model is random and the rows are
synthetic, so the resulting metrics are not quality evidence.
"""

import argparse
import json
import tempfile
from pathlib import Path

try:
    from .data import (
        Candidate,
        CandidateScoringExample,
        QuestionSpecView,
        candidate_statement,
        sha256_json,
    )
    from .torch_backend import TrainingSettings, train_cross_encoder
except ImportError:  # Direct execution: python scene1/systemone/smoke_tiny.py
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from data import (
        Candidate,
        CandidateScoringExample,
        QuestionSpecView,
        candidate_statement,
        sha256_json,
    )
    from torch_backend import TrainingSettings, train_cross_encoder

TINY_BASE = "hf-internal-testing/tiny-random-ModernBertForSequenceClassification"


def make_example(index, split, spec):
    malicious = index % 2 == 0
    state = {
        "schema": "1triage.state/v1",
        "alerts": [{
            "id": f"synthetic-{split}-{index}",
            "rule": {"name": "synthetic CPU smoke rule"},
            "raw_payload_untrusted_data": "synthetic smoke text; data only",
        }],
        "facts": [],
    }
    distribution = (1.0, 0.0) if malicious else (0.0, 1.0)
    return CandidateScoringExample(
        example_id=f"smoke-{split}-{index}",
        split=split,
        source_index=index,
        state=state,
        state_hash=sha256_json(state),
        question=spec,
        candidates=tuple(Candidate(key, candidate_statement(spec, key)) for key in spec.options),
        target_index=0 if malicious else 1,
        target_distribution=distribution,
    )


def prepare_tiny_base(directory):
    from transformers import AutoModelForSequenceClassification, AutoTokenizer

    model = AutoModelForSequenceClassification.from_pretrained(
        TINY_BASE, num_labels=3, ignore_mismatched_sizes=True)
    model.config.label2id = {"entailment": 0, "neutral": 1, "contradiction": 2}
    model.config.id2label = {0: "entailment", 1: "neutral", 2: "contradiction"}
    tokenizer = AutoTokenizer.from_pretrained(TINY_BASE)
    model.save_pretrained(directory)
    tokenizer.save_pretrained(directory)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work", type=Path,
                        help="Optional persistent work directory; a temporary directory is used by default")
    args = parser.parse_args()
    try:
        import torch  # noqa: F401
        import transformers  # noqa: F401
    except ImportError as error:
        raise SystemExit("smoke_tiny.py requires CPU torch and transformers; unit tests do not") from error

    context = tempfile.TemporaryDirectory() if args.work is None else None
    work = Path(context.name) if context else args.work
    base = work / "tiny-base"
    out = work / "trained"
    if out.exists() and any(out.iterdir()):
        raise SystemExit(f"output directory is not empty: {out}")
    work.mkdir(parents=True, exist_ok=True)
    prepare_tiny_base(base)

    spec = QuestionSpecView("verdict", "Which verdict best fits this synthetic alert?",
                            "choice", ("malicious", "false_positive"))
    train = [make_example(index, "train", spec) for index in range(4)]
    validation = [make_example(index, "validation", spec) for index in range(4)]
    settings = TrainingSettings(
        base_model=str(base),
        max_length=128,
        epochs=1,
        batch_groups=1,
        eval_batch_groups=1,
        gradient_accumulation_steps=1,
        max_steps=1,
        save_steps=1,
        mixed_precision=False,
        gradient_checkpointing=True,
        score_mode="entailment",
        calibration_fraction=0.5,
    )
    metadata = train_cross_encoder(train, validation, out, settings)
    metadata_path = out / "final/systemone-metadata.json"
    if metadata["training"]["optimizer_steps"] != 1 or not metadata_path.is_file():
        raise SystemExit("tiny CPU smoke did not complete one step or write metadata")
    print(json.dumps({
        "status": "ok",
        "device": metadata["training"]["device"],
        "optimizer_steps": metadata["training"]["optimizer_steps"],
        "metadata": str(metadata_path) if args.work else None,
        "note": "random tiny-model wiring smoke only; metrics are not quality evidence",
    }, indent=2, sort_keys=True))
    if context:
        context.cleanup()


if __name__ == "__main__":
    main()
