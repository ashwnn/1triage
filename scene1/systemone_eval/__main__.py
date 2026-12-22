"""Command-line entry point for the SystemOne evaluation prototype."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import compare, convert, fixture
from .jsonutil import read_jsonl, sha256_json, write_json
from .leakage import audit_overlap, audit_training_sources
from .manifest import validate_dataset_manifest
from .split import split_summary, split_units


def rows_from(paths: list[Path]) -> list[dict]:
    rows = []
    for path in paths or []:
        rows.extend(read_jsonl(path))
    return rows


def split_input_rows(row_paths: list[Path], label_paths: list[Path], scored_paths: list[Path]) -> list[dict]:
    rows = rows_from(row_paths)
    labels = rows_from(label_paths)
    scored = rows_from(scored_paths)
    if not scored:
        return rows + labels
    features: dict[str, dict] = {}
    statuses: dict[str, str] = {}
    for record in scored:
        feature = record.get("features")
        if not isinstance(feature, dict) or not feature.get("alert_id"):
            continue
        alert_key = str(feature["alert_id"])
        status = str(record.get("status", ""))
        existing_status = statuses.get(alert_key)
        if existing_status == "scored" and status != "scored":
            continue
        features[alert_key] = feature
        statuses[alert_key] = status
    merged = []
    for label in labels:
        alert_id = str(label.get("alert_id", ""))
        feature = features.get(alert_id, {})
        merged.append({
            "alert_id": alert_id,
            "group": label.get("group"),
            "content_hash": label.get("content_hash") or feature.get("content_hash") or alert_id,
            "positive": label.get("positive", label.get("review_required", False)),
            "review_required": label.get("review_required", label.get("positive", False)),
            "time": label.get("time") or feature.get("time"),
            "split": label.get("split"),
        })
    return rows + merged


def split_main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Compute the deterministic calibration/test assignment for JSONL rows")
    parser.add_argument("--rows", type=Path, action="append", default=[], help="generic split-unit JSONL; may repeat")
    parser.add_argument("--labels", type=Path, action="append", default=[], help="labels JSONL; may repeat")
    parser.add_argument("--scored", type=Path, action="append", default=[], help="scored JSONL supplying content hashes; may repeat")
    parser.add_argument("--strategy", choices=("stratified", "temporal", "predefined"), default="stratified")
    parser.add_argument("--calibration-fraction", type=float, default=0.5)
    parser.add_argument("--seed", type=int, default=20261212)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    rows = split_input_rows(args.rows, args.labels, args.scored)
    if not rows:
        print("systemone-eval split: no input rows", file=sys.stderr)
        return 2
    assignments = split_units(rows, strategy=args.strategy, calibration_fraction=args.calibration_fraction, seed=args.seed)
    if assignments is None:
        print("systemone-eval split: invalid duplicate IDs, strategy, or calibration fraction", file=sys.stderr)
        return 2
    result = {
        "schema": "systemone-eval.split-assignment/v1",
        "strategy": args.strategy,
        "calibration_fraction": args.calibration_fraction if args.strategy != "predefined" else None,
        "seed": args.seed if args.strategy == "stratified" else None,
        "assignments": assignments,
        "summary": split_summary(assignments, rows),
    }
    write_json(args.out, result)
    print(f"wrote {args.out}; assignments_sha256={sha256_json(assignments)}")
    return 0


def leakage_main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Metadata-only exact/near-duplicate leakage audit")
    parser.add_argument("--training", type=Path, action="append", default=[], help="training JSONL; may repeat")
    parser.add_argument("--eval", "--evaluation", dest="eval", type=Path, action="append", required=True, help="evaluation JSONL; may repeat")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    report = audit_overlap(rows_from(args.training), rows_from(args.eval))
    report["training_source_audit"] = audit_training_sources([{"path": str(path)} for path in args.training])
    write_json(args.out, report)
    print(f"wrote {args.out}; exact={report['counts']['exact']} near={report['counts']['near']} kept={report['counts']['kept']}")
    return 1 if report["counts"]["exact"] or report["counts"]["near"] else 0


def validate_manifest_main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Validate a dataset manifest without reading row data")
    parser.add_argument("manifest", type=Path, nargs="?")
    parser.add_argument("--manifest", dest="manifest_flag", type=Path)
    args = parser.parse_args(argv)
    manifest_path = args.manifest_flag or args.manifest
    if manifest_path is None:
        print("systemone-eval validate-manifest: manifest path is required", file=sys.stderr)
        return 2
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    result = validate_dataset_manifest(manifest)
    print(json.dumps(result, sort_keys=True))
    return 0 if result["passed"] else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python3 -m scene1.systemone_eval", description=__doc__)
    parser.add_argument("command", choices=("convert", "compare", "fixture", "split", "leakage", "validate-manifest"))
    parser.add_argument("args", nargs=argparse.REMAINDER)
    args = parser.parse_args(argv)
    if args.command == "convert":
        return convert.main(args.args)
    if args.command == "compare":
        return compare.main(args.args)
    if args.command == "fixture":
        return fixture.main(args.args)
    if args.command == "split":
        return split_main(args.args)
    if args.command == "leakage":
        return leakage_main(args.args)
    if args.command == "validate-manifest":
        return validate_manifest_main(args.args)
    raise AssertionError(args.command)


if __name__ == "__main__":
    raise SystemExit(main())
