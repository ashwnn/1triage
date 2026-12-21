"""Select a resumable, single-GPU Trainer checkpoint."""
import json
from pathlib import Path


def complete(path):
    required = ("optimizer.pt", "scheduler.pt", "rng_state.pth", "trainer_state.json")
    if not all((path / name).is_file() and (path / name).stat().st_size for name in required):
        return False
    try:
        json.loads((path / "trainer_state.json").read_text())
    except (OSError, ValueError):
        return False
    return any((path / name).is_file() and (path / name).stat().st_size for name in
               ("adapter_model.safetensors", "model.safetensors"))


def resolve_checkpoint(out, requested):
    candidates = sorted(
        (p for p in out.glob("checkpoint-*") if p.is_dir() and p.name[11:].isdigit()),
        key=lambda p: int(p.name[11:]), reverse=True)
    if requested is None:
        if candidates:
            raise ValueError("output has checkpoints; pass --resume-from-checkpoint or use a new output")
        return None
    if requested != "latest":
        path = Path(requested)
        if complete(path):
            return str(path)
        raise ValueError(f"incomplete checkpoint: {path}")
    for path in candidates:
        if complete(path):
            return str(path)
    raise ValueError(f"no complete checkpoint under {out}")
