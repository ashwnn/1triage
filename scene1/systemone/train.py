"""Train the SystemOne-style grouped cross-encoder prototype."""

import argparse
import hashlib
import json
from pathlib import Path

try:
    from .data import load_example_jsonl
    from .torch_backend import DEFAULT_BASE_MODEL, TrainingSettings, train_cross_encoder
except ImportError:  # Direct execution: python scene1/systemone/train.py
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from data import load_example_jsonl
    from torch_backend import DEFAULT_BASE_MODEL, TrainingSettings, train_cross_encoder


def sha256_file(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def input_provenance(data_dir):
    provenance = {
        "train_jsonl_sha256": sha256_file(data_dir / "train.jsonl"),
        "validation_jsonl_sha256": sha256_file(data_dir / "validation.jsonl"),
    }
    manifest = data_dir / "manifest.json"
    if manifest.is_file():
        provenance["conversion_manifest_sha256"] = sha256_file(manifest)
        try:
            converted = json.loads(manifest.read_text(encoding="utf-8"))
        except ValueError:
            provenance["conversion_manifest_parse_error"] = True
        else:
            if converted.get("question_pack_sha256"):
                provenance["conversion_question_pack_sha256"] = converted["question_pack_sha256"]
            mismatched = []
            for split in ("train", "validation"):
                expected = ((converted.get("splits") or {}).get(split) or {}).get("output_sha256")
                if expected and expected != provenance[f"{split}_jsonl_sha256"]:
                    mismatched.append(split)
            if mismatched:
                raise ValueError(
                    "converted JSONL hash does not match conversion manifest for: "
                    + ", ".join(mismatched))
    return provenance


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", type=Path, required=True,
                        help="Directory written by scene1/systemone/convert.py")
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--base-model", default=DEFAULT_BASE_MODEL)
    parser.add_argument("--base-model-revision", default="",
                        help="Optional immutable Hugging Face revision/commit for reproducible downloads")
    parser.add_argument("--max-length", type=int, default=1024)
    parser.add_argument("--epochs", type=int, default=2)
    parser.add_argument("--batch-groups", type=int, default=1,
                        help="State/question groups per microbatch; candidates inside each group are flattened")
    parser.add_argument("--eval-batch-groups", type=int, default=2)
    parser.add_argument("--gradient-accumulation-steps", type=int, default=4)
    parser.add_argument("--learning-rate", type=float, default=2e-5)
    parser.add_argument("--weight-decay", type=float, default=0.01)
    parser.add_argument("--warmup-ratio", type=float, default=0.1)
    parser.add_argument("--max-steps", type=int, default=-1,
                        help="Positive value caps optimizer steps; intended for smoke runs")
    parser.add_argument("--save-steps", type=int, default=100)
    parser.add_argument("--seed", type=int, default=20261221)
    parser.add_argument("--score-mode", choices=("entailment", "single"), default="entailment")
    parser.add_argument("--calibration-fraction", type=float, default=0.5,
                        help="Validation-state fraction used only for temperature fitting")
    parser.add_argument("--no-mixed-precision", action="store_true")
    parser.add_argument("--no-gradient-checkpointing", action="store_true")
    args = parser.parse_args()
    if args.out.exists() and any(args.out.iterdir()):
        parser.error("use a new output directory to avoid mixing checkpoint revisions")

    settings = TrainingSettings(
        base_model=args.base_model,
        base_model_revision=args.base_model_revision,
        max_length=args.max_length,
        epochs=args.epochs,
        batch_groups=args.batch_groups,
        eval_batch_groups=args.eval_batch_groups,
        gradient_accumulation_steps=args.gradient_accumulation_steps,
        learning_rate=args.learning_rate,
        weight_decay=args.weight_decay,
        warmup_ratio=args.warmup_ratio,
        max_steps=args.max_steps,
        save_steps=args.save_steps,
        seed=args.seed,
        mixed_precision=not args.no_mixed_precision,
        gradient_checkpointing=not args.no_gradient_checkpointing,
        score_mode=args.score_mode,
        calibration_fraction=args.calibration_fraction,
    )
    try:
        settings.validate()
    except ValueError as error:
        parser.error(str(error))
    train = load_example_jsonl(args.data / "train.jsonl")
    validation = load_example_jsonl(args.data / "validation.jsonl")
    metadata = train_cross_encoder(train, validation, args.out, settings,
                                   provenance=input_provenance(args.data))
    print(json.dumps({
        "out": str(args.out),
        "optimizer_steps": metadata["training"]["optimizer_steps"],
        "temperature": metadata["temperature"],
        "validation": metadata["validation_metrics"]["overall"],
    }, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
