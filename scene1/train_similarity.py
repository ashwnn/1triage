"""Fine-tune the retrieval encoder on cross-SIEM context pairs."""
import argparse
from pathlib import Path

from checkpoints import resolve_checkpoint

BASE = "Qwen/Qwen3-Embedding-0.6B"


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--data", type=Path, required=True)
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--epochs", type=float, default=2)
    p.add_argument("--max-steps", type=int, default=-1)
    p.add_argument("--save-steps", type=int, default=25)
    p.add_argument("--resume-from-checkpoint", nargs="?", const="latest", metavar="PATH")
    args = p.parse_args()
    if args.save_steps <= 0:
        p.error("--save-steps must be positive")
    try:
        checkpoint = resolve_checkpoint(args.out, args.resume_from_checkpoint)
    except ValueError as e:
        p.error(str(e))

    import torch
    from datasets import load_dataset
    from sentence_transformers import SentenceTransformer, SentenceTransformerTrainer, SentenceTransformerTrainingArguments
    from sentence_transformers.evaluation import EmbeddingSimilarityEvaluator
    from sentence_transformers.losses import CosineSimilarityLoss

    if not torch.cuda.is_available():
        p.error("Scene1 similarity training requires a CUDA GPU")
    data = load_dataset("json", data_files={s: str(args.data / f"similarity-{s}.jsonl")
                                           for s in ("train", "validation")})
    model = SentenceTransformer(BASE, device="cuda")
    model.max_seq_length = 512
    val = data["validation"]
    evaluator = EmbeddingSimilarityEvaluator(val["sentence1"], val["sentence2"], val["label"],
                                              name="scene1-cross-siem")
    config = SentenceTransformerTrainingArguments(
        output_dir=str(args.out), fp16=True, num_train_epochs=args.epochs, max_steps=args.max_steps,
        per_device_train_batch_size=4, per_device_eval_batch_size=4, learning_rate=1e-5,
        eval_strategy="no" if args.max_steps > 0 else "epoch", save_strategy="steps",
        save_steps=args.save_steps, save_total_limit=3,
        seed=20261212, report_to="none")
    trainer = SentenceTransformerTrainer(model=model, args=config, train_dataset=data["train"],
                                         eval_dataset=val, evaluator=evaluator,
                                         loss=CosineSimilarityLoss(model))
    trainer.train(resume_from_checkpoint=checkpoint)
    model.save_pretrained(str(args.out))


if __name__ == "__main__":
    main()
