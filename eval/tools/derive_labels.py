#!/usr/bin/env python3
"""Derive an experiment-specific labels file from converter output.

Only split-control fields are changed; ground truth is never touched:

  --group-field F      set `group` to the value of label field F (rows missing
                       F keep their existing group)
  --split-field F      assign `split` = "calibration" when label field F is in
  --calibration V,...  the given values, else "test" (rows missing F get no
                       split and are excluded by `--split predefined`)

Example (mfaks cross-network protocol: calibrate on one simulated network,
test on the other, grouping windows by source log file):

  python eval/tools/derive_labels.py \
    eval/external/generated/mfaks/labels.jsonl target/labels.mfaks.jsonl \
    --group-field mfaks_log_file --split-field mfaks_scenario --calibration fox
"""
import argparse
import json
import sys
from collections import Counter


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("source")
    parser.add_argument("dest")
    parser.add_argument("--group-field")
    parser.add_argument("--split-field")
    parser.add_argument("--calibration", default="")
    args = parser.parse_args()
    if bool(args.split_field) != bool(args.calibration):
        parser.error("--split-field and --calibration go together")
    calibration = {value for value in args.calibration.split(",") if value}
    stats = Counter()
    with open(args.source, encoding="utf-8") as src, open(args.dest, "w", encoding="utf-8", newline="\n") as dst:
        for line in src:
            if not line.strip():
                continue
            row = json.loads(line)
            if args.group_field:
                if row.get(args.group_field) is not None:
                    row["group"] = str(row[args.group_field])
                    stats["regrouped"] += 1
                else:
                    stats["group_field_missing"] += 1
            if args.split_field:
                value = row.get(args.split_field)
                if value is None:
                    row.pop("split", None)
                    stats["split_field_missing"] += 1
                else:
                    row["split"] = "calibration" if str(value) in calibration else "test"
                    stats[f"split_{row['split']}"] += 1
                    stats[f"split_{row['split']}_review_required_{row.get('review_required')}"] += 1
            dst.write(json.dumps(row, ensure_ascii=False) + "\n")
            stats["rows"] += 1
    json.dump(dict(sorted(stats.items())), sys.stdout, indent=1)
    print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
