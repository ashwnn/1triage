"""Immutable-ish content digest for a top-level serving artifact bundle.

Training state is deliberately excluded: optimizer/scheduler/RNG files can
change without changing inference semantics. The digest covers only files in
the checkpoint root because recursive tokenizer/cache side effects are not part
of the serving artifact contract.
"""
from __future__ import annotations

import hashlib
from pathlib import Path

DIGEST_SUFFIXES = {".bin", ".jinja", ".json", ".model", ".safetensors", ".txt"}
TRAINING_STATE_NAMES = {
    "optimizer.pt",
    "optimizer.bin",
    "scheduler.pt",
    "scheduler.bin",
    "rng_state.pth",
    "trainer_state.json",
    "training_args.bin",
}


def bundle_digest(root: Path) -> tuple[str | None, dict]:
    """Digest serving files in ``root`` without loading them into memory."""
    if not root.is_dir():
        return None, {"status": "not_a_local_directory"}
    files = [
        path
        for path in sorted(root.iterdir(), key=lambda item: item.name)
        if path.is_file() and path.name not in TRAINING_STATE_NAMES and path.suffix in DIGEST_SUFFIXES
    ]
    if not files:
        return None, {"status": "no_serving_files_found"}
    digest = hashlib.sha256()
    total = 0
    for path in files:
        size = path.stat().st_size
        digest.update(path.name.encode("utf-8") + b"\0" + str(size).encode("ascii") + b"\0")
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
        total += size
    return digest.hexdigest(), {
        "status": "ok",
        "algorithm": "sha256-top-level-serving-files-v1",
        "file_count": len(files),
        "bytes": total,
        "files": [path.name for path in files],
        "training_state_excluded": sorted(TRAINING_STATE_NAMES),
    }
