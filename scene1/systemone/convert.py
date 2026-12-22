"""Convert Scene1 chat JSONL into grouped SystemOne candidate-scoring JSONL."""

import argparse
import hashlib
import json
from collections import Counter
from pathlib import Path

try:
    from .data import (
        SCHEMA,
        convert_scene1_rows,
        dumps,
        parse_embedded_specs,
        read_jsonl,
        spec_view,
        specs_key,
        write_jsonl,
    )
except ImportError:  # Direct execution: python scene1/systemone/convert.py
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from data import (
        SCHEMA,
        convert_scene1_rows,
        dumps,
        parse_embedded_specs,
        read_jsonl,
        spec_view,
        specs_key,
        write_jsonl,
    )


def sha256_file(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_specs(path):
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or not raw:
        raise ValueError("questions JSON must be a non-empty object")
    return {name: spec_view(name, spec) for name, spec in raw.items()}


def skip_counts(skipped):
    return {f"{question}:{reason}": count
            for (question, reason), count in sorted(skipped.items())}


def convert_split(data_dir, split, specs):
    """Load and convert one split without writing output rows."""
    source = data_dir / f"{split}.jsonl"
    rows = read_jsonl(source)
    result = convert_scene1_rows(rows, split, specs)
    questions = Counter(example.question.name for example in result.examples)
    candidate_counts = Counter(len(example.candidates) for example in result.examples)
    pack_key = specs_key(specs) if specs is not None else (
        specs_key(parse_embedded_specs(rows[0]["messages"][0]["content"])) if rows else None)
    return {
        "examples": result.examples,
        "pack_key": pack_key,
        "stats": {
            "source_file": str(source),
            "source_sha256": sha256_file(source),
            "input_rows": result.input_rows,
            "groups": len(result.examples),
            "groups_by_question": dict(sorted(questions.items())),
            "candidate_count_histogram": dict(sorted(candidate_counts.items())),
            "skipped": skip_counts(result.skipped),
        },
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", type=Path, required=True,
                        help="Directory containing Scene1 train.jsonl and validation.jsonl chat rows")
    parser.add_argument("--out", type=Path, required=True,
                        help="New or empty directory for grouped candidate-scoring rows")
    parser.add_argument("--questions-json", type=Path,
                        help="Optional canonical question-spec JSON override; embedded specs are used by default")
    args = parser.parse_args()
    if args.out.exists() and any(args.out.iterdir()):
        parser.error("use a new output directory to avoid mixing dataset revisions")
    for split in ("train", "validation"):
        if not (args.data / f"{split}.jsonl").is_file():
            parser.error(f"missing {args.data / (split + '.jsonl')}")
    specs = load_specs(args.questions_json) if args.questions_json else None
    manifest = {
        "schema": "scene1.systemone.conversion-manifest/v1",
        "example_schema": SCHEMA,
        "questions_source": str(args.questions_json) if args.questions_json else "embedded in Scene1 rows",
        "splits": {},
    }
    scene1_manifest = args.data / "manifest.json"
    if scene1_manifest.is_file():
        source_manifest = json.loads(scene1_manifest.read_text(encoding="utf-8"))
        manifest["scene1_manifest"] = {
            "sha256": sha256_file(scene1_manifest),
            "sources": source_manifest.get("sources"),
            "embargoed_rows": source_manifest.get("embargoed_rows"),
            "source_split_counts": {
                split: counts.get("rows")
                for split, counts in (source_manifest.get("splits") or {}).items()
                if isinstance(counts, dict)
            },
        }
    converted = {}
    for split in ("train", "validation"):
        converted[split] = convert_split(args.data, split, specs)
        if converted[split]["stats"]["input_rows"] == 0:
            parser.error(f"{split}.jsonl contains no rows")
    if converted["train"]["pack_key"] != converted["validation"]["pack_key"]:
        parser.error("train and validation rows use different question packs")

    # Only create outputs after every input-pack validation has passed; a failed
    # conversion must not leave a plausible-looking partial dataset behind.
    args.out.mkdir(parents=True, exist_ok=True)
    for split in ("train", "validation"):
        output = args.out / f"{split}.jsonl"
        write_jsonl(output, [example.to_dict() for example in converted[split]["examples"]])
        stats = converted[split]["stats"]
        stats["output_file"] = str(output)
        stats["output_sha256"] = sha256_file(output)
        manifest["splits"][split] = stats
    pack_key = converted["train"]["pack_key"]
    manifest["question_pack_sha256"] = hashlib.sha256(
        (pack_key or "").encode("utf-8")).hexdigest()
    (args.out / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n",
                                            encoding="utf-8")
    print(dumps({"train_groups": manifest["splits"]["train"]["groups"],
                 "validation_groups": manifest["splits"]["validation"]["groups"]}))


if __name__ == "__main__":
    main()
