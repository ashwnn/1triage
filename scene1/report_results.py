"""Render the completed native decision and synthetic retrieval comparisons."""
import argparse
import json
from pathlib import Path

from baseline import SUITES


def load(path):
    return json.loads(path.read_text())


def number(value, percent=False):
    return "—" if value is None else (f"{value:.1%}" if percent else f"{value:.3f}")


def report(untuned, tuned, retrieval):
    lines = [
        "# Scene1 evaluation", "",
        "Exploratory results on frozen repository holdouts, not production evidence. "
        "The untuned base uses first-token logprobs; Scene1 uses the canonical generated "
        "JSON provider. This compares complete provider setups, not fine-tuning in isolation.", "",
        "Both runs set the operating threshold on calibration. Compare achieved test recall "
        "before calling workload reductions matched; rows with different achieved recall "
        "do not establish matched-recall gains. Verdict and contrast metrics are pooled "
        "over scored rows, so coverage belongs alongside quality.", "",
        "| Suite | Facts | Model | Scored | Review recall | Malicious verdict FN | Benign workload reduction | Verdict macro-F1 | Malicious ECE / Brier | Human review ECE / Brier | Contrast ordering |",
        "| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for suite in SUITES:
        for facts, arm in (("off", "model"), ("on", "model_enriched")):
            for name, root in (("Qwen3-4B", untuned), ("Scene1-4B", tuned)):
                directory = root / suite
                manifest = load(directory / "manifest.json")
                if manifest["status"] != "completed":
                    raise ValueError(f"{directory}: evaluation has not completed")
                metrics = load(directory / "scene1-metrics.json").get(arm, {})
                counts = {}
                with (directory / "scored.jsonl").open() as handle:
                    for line in handle:
                        record = json.loads(line)
                        if record["arm"] == ("unenriched" if facts == "off" else "enriched"):
                            alert_id = record["features"]["alert_id"]
                            if counts.get(alert_id) != "scored":
                                counts[alert_id] = record["status"]
                scored = sum(status == "scored" for status in counts.values())
                calibration = metrics.get("test_calibration", {})

                def calibration_pair(key):
                    values = calibration.get(key, {})
                    return " / ".join(number(values.get(metric)) for metric in ("ece", "brier"))

                lines.append("| " + " | ".join((
                    suite, facts, name, f"{scored}/{len(counts)}",
                    number(metrics.get("test_review_required_recall"), True),
                    number(metrics.get("pooled_malicious_verdict_fn_rate"), True),
                    number(metrics.get("test_benign_workload_reduction"), True),
                    number(metrics.get("pooled_verdict_macro_f1")),
                    calibration_pair("is_malicious"), calibration_pair("needs_human"),
                    number(metrics.get("pooled_contrast_pair_ordering_accuracy"), True),
                )) + " |")
    lines.extend(retrieval_table(retrieval))
    return "\n".join(lines) + "\n"


def retrieval_table(retrieval):
    lines = [
        "", "— means the score is unavailable for that suite or arm.", "",
        "## Encoder retrieval", "",
        "The retrieval corpus uses unique validation-pair texts, excludes exact "
        "self-matches and treats only labeled positives as relevant. This is a "
        "synthetic single-family check, not a deployment benchmark.", "",
        "| Encoder | Queries | Documents | Recall@1 | Recall@3 | Recall@5 | MRR |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for name, key in (("Qwen3-Embedding-0.6B", "untuned"), ("Scene1-Embed", "scene1")):
        row = retrieval[key]
        lines.append("| " + " | ".join((
            name, str(row["queries"]), str(row["documents"]),
            *(number(row[f"recall@{k}"], True) for k in (1, 3, 5)), number(row["mrr"]),
        )) + " |")
    return lines


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--untuned", type=Path)
    p.add_argument("--tuned", type=Path)
    p.add_argument("--leaderboard", type=Path)
    p.add_argument("--retrieval", type=Path, required=True)
    p.add_argument("--out", type=Path, required=True)
    args = p.parse_args()
    if bool(args.untuned) != bool(args.tuned) or not (args.untuned or args.leaderboard):
        p.error("provide a leaderboard or both decision runs")
    retrieval = load(args.retrieval)
    if args.untuned:
        contents = report(args.untuned, args.tuned, retrieval)
    else:
        contents = "# Scene1 evaluation\n\nExploratory results on held-out data, not production evidence.\n"
        contents += "\n".join(retrieval_table(retrieval)) + "\n"
    if args.leaderboard:
        contents += "\n" + args.leaderboard.read_text()
    args.out.write_text(contents, encoding="utf-8")


if __name__ == "__main__":
    main()
