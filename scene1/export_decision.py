"""Merge a Scene1 PEFT adapter into its base and export GGUF via llama.cpp."""
import argparse
import subprocess
import sys
from pathlib import Path

from train_decision import BASE


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--adapter", type=Path, required=True)
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--llama-cpp", type=Path, required=True)
    p.add_argument("--quantize", type=Path, required=True, help="Path to llama-quantize")
    args = p.parse_args()

    import torch
    from peft import PeftModel
    from transformers import AutoModelForCausalLM, AutoTokenizer

    args.out.mkdir(parents=True, exist_ok=False)
    merged = args.out / "merged"
    base = AutoModelForCausalLM.from_pretrained(BASE, dtype=torch.bfloat16, low_cpu_mem_usage=True)
    model = PeftModel.from_pretrained(base, args.adapter).merge_and_unload(safe_merge=True)
    model.config.use_cache = True
    model.save_pretrained(merged)
    AutoTokenizer.from_pretrained(args.adapter).save_pretrained(merged)
    f16 = args.out / "Scene1-4B-f16.gguf"
    subprocess.run([sys.executable, str(args.llama_cpp / "convert_hf_to_gguf.py"),
                    str(merged), "--outtype", "f16", "--outfile", str(f16)], check=True)
    subprocess.run([str(args.quantize.resolve()), str(f16), str(args.out / "Scene1-4B-Q4_K_M.gguf"),
                    "Q4_K_M"], check=True)


if __name__ == "__main__":
    main()
