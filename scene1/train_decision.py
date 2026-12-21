"""Train a CUDA QLoRA Scene1 adapter with completion-only loss."""
import argparse
import json
import math
from pathlib import Path

from checkpoints import resolve_checkpoint

BASE = "Qwen/Qwen3-4B-Instruct-2507"


def tokenize_row(row, tokenizer):
    prefix = tokenizer.apply_chat_template(row["messages"][:-1], tokenize=True, add_generation_prompt=True)
    full = tokenizer.apply_chat_template(row["messages"], tokenize=True, add_generation_prompt=False)
    if full[:len(prefix)] != prefix or len(full) <= len(prefix):
        raise ValueError("chat template changed at the assistant boundary")
    return {"input_ids": full, "completion_mask": [0] * len(prefix) + [1] * (len(full) - len(prefix))}


def fit_row(row, tokenizer, max_length):
    encoded = tokenize_row(row, tokenizer)
    original_length = len(encoded["input_ids"])
    if original_length <= max_length:
        return original_length, encoded
    messages = [message.copy() for message in row["messages"]]
    state = json.loads(messages[1]["content"])
    counts = state["meta"]["truncation"]

    def encode_state():
        messages[1]["content"] = json.dumps(state, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
        return tokenize_row({"messages": messages}, tokenizer)

    raw_key = "raw_payload_untrusted_data"
    raw = [(alert, json.dumps(alert[raw_key], ensure_ascii=False))
           for alert in state["alerts"] if raw_key in alert]
    if raw:
        counts["strings_truncated"] += len(raw)
        for size in (2048, 1024, 512, 256):
            for alert, excerpt in raw:
                alert[raw_key] = {"excerpt": excerpt[:size], "truncated": True}
            encoded = encode_state()
            if len(encoded["input_ids"]) <= max_length:
                return original_length, encoded
        counts["strings_truncated"] -= len(raw)
    for field, counter in (("raw_payload_untrusted_data", "raw_payloads_omitted"),
                           ("metadata", "metadata_omitted")):
        for alert in state["alerts"]:
            if field in alert:
                del alert[field]
                alert["raw_payload_omitted" if field == "raw_payload_untrusted_data" else counter] = True
                counts[counter] += 1
        encoded = encode_state()
        if len(encoded["input_ids"]) <= max_length:
            return original_length, encoded
    return original_length, None


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--data", type=Path, required=True)
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--max-length", type=int, default=2048)
    p.add_argument("--epochs", type=float, default=2)
    p.add_argument("--max-steps", type=int, default=-1, help="Override epochs for GPU smoke tests")
    p.add_argument("--save-steps", type=int, default=25)
    p.add_argument("--resume-from-checkpoint", nargs="?", const="latest", metavar="PATH")
    args = p.parse_args()
    if args.max_length <= 0 or args.save_steps <= 0:
        p.error("--max-length and --save-steps must be positive")
    try:
        checkpoint = resolve_checkpoint(args.out, args.resume_from_checkpoint)
    except ValueError as e:
        p.error(str(e))

    import torch
    from datasets import Dataset, DatasetDict
    from peft import LoraConfig
    from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig
    from trl import SFTConfig, SFTTrainer

    if not torch.cuda.is_available():
        p.error("Scene1 QLoRA requires a CUDA GPU")
    bf16 = torch.cuda.is_bf16_supported(including_emulation=False)
    dtype = torch.bfloat16 if bf16 else torch.float16
    tokenizer = AutoTokenizer.from_pretrained(BASE)
    quant = BitsAndBytesConfig(load_in_4bit=True, bnb_4bit_quant_type="nf4",
                               bnb_4bit_use_double_quant=True, bnb_4bit_compute_dtype=dtype)
    dataset = DatasetDict()
    for split in ("train", "validation"):
        with (args.data / f"{split}.jsonl").open() as handle:
            rows = [fit_row(json.loads(line), tokenizer, args.max_length) for line in handle if line.strip()]
        kept = [row for _, row in rows if row is not None]
        if not kept:
            p.error(f"no {split} rows fit --max-length")
        lengths = sorted(n for n, _ in rows)
        trimmed = sum(row is not None and n > args.max_length for n, row in rows)
        print(f"{split}: p95={lengths[math.ceil(0.95 * len(lengths)) - 1]} tokens before truncation; "
              f"{len(kept)} kept ({trimmed} truncated), {len(rows) - len(kept)} skipped")
        dataset[split] = Dataset.from_list(kept)
    model = AutoModelForCausalLM.from_pretrained(BASE, device_map={"": torch.cuda.current_device()},
                                                quantization_config=quant, dtype=dtype,
                                                attn_implementation="sdpa")
    model.config.use_cache = False
    lora = LoraConfig(task_type="CAUSAL_LM", r=16, lora_alpha=32,
                      lora_dropout=0.05, target_modules="all-linear")
    config = SFTConfig(output_dir=str(args.out), max_length=args.max_length, completion_only_loss=True,
                       dataset_kwargs={"skip_prepare_dataset": True}, bf16=bf16, fp16=not bf16,
                       num_train_epochs=args.epochs, max_steps=args.max_steps,
                       per_device_train_batch_size=1, per_device_eval_batch_size=1,
                       gradient_accumulation_steps=8, gradient_checkpointing=True,
                       gradient_checkpointing_kwargs={"use_reentrant": False},
                       learning_rate=1e-4, optim="paged_adamw_8bit", logging_steps=10,
                       eval_strategy="no" if args.max_steps > 0 else "epoch",
                       save_strategy="steps", save_steps=args.save_steps, save_total_limit=3,
                       report_to="none", seed=20261212)
    trainer = SFTTrainer(model=model, args=config, train_dataset=dataset["train"],
                         eval_dataset=dataset["validation"], processing_class=tokenizer,
                         peft_config=lora)
    trainer.train(resume_from_checkpoint=checkpoint)
    trainer.save_model()
    tokenizer.save_pretrained(args.out)


if __name__ == "__main__":
    main()
