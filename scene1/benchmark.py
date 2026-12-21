"""Run the same native 1triage logprob benchmark for each local GGUF."""
import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from urllib.error import URLError
from urllib.request import urlopen

from baseline import ROOT, SUITES, summarize
from report_results import number

EXTERNAL = ("halo", "oracle", "secalertbench")
PORT = 8081
ENDPOINT = f"http://127.0.0.1:{PORT}"


def health():
    try:
        with urlopen(f"{ENDPOINT}/health", timeout=2) as response:
            return response.status == 200
    except (TimeoutError, URLError):
        return False


def run_native(binary, python, model, config, out, data, secalert_sample):
    missing = []
    for suite in SUITES:
        path = out / suite / "manifest.json"
        if not path.is_file() or json.loads(path.read_text())["status"] != "completed":
            missing += ["--suite", suite]
    if missing:
        subprocess.run([python, str(ROOT / "scene1/baseline.py"), "--bin", str(binary),
                        "--config", str(config), "--out", str(out), "--compare-baselines", *missing],
                       cwd=ROOT, check=True)
    for suite in EXTERNAL:
        suite_out = out / suite
        suite_out.mkdir(exist_ok=True)
        command = [str(binary), "eval", "--directory", str(data / suite), "--config", str(config),
                   "--evidence-class", "benchmark", "--out", str(suite_out), "--resume",
                   "--arms", "unenriched", "--dedupe", "off"]
        if suite == "oracle":
            command += ["--split", "predefined"]
        if suite == "secalertbench" and secalert_sample:
            command += ["--sample", str(secalert_sample), "--seed", "20261212"]
        with (suite_out / "run.log").open("w") as log:
            subprocess.run(command, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT, check=True)
        print(f"{model}: {suite} completed", flush=True)


def benchmark(server, binary, data, out, models, secalert_sample):
    import yaml

    config_template = yaml.safe_load((ROOT / "scene1/baseline.yaml").read_text())
    for ident, gguf in models:
        if not gguf.is_file() or gguf.stat().st_size == 0:
            raise ValueError(f"Missing model file: {gguf}")
        if health():
            raise RuntimeError(f"Port {PORT} already serves llama.cpp")
        model_out = out / ident
        model_out.mkdir(parents=True, exist_ok=True)
        config = model_out / "config.yaml"
        config_template["providers"]["adapters"]["qwen"].update(model=ident, base_url=f"{ENDPOINT}/v1")
        config.write_text(yaml.safe_dump(config_template), encoding="utf-8")
        command = [str(server), "--host", "127.0.0.1", "--port", str(PORT), "--alias", ident,
                   "--model", str(gguf), "--n-gpu-layers", "99", "--ctx-size", "8192",
                   "--parallel", "1", "--batch-size", "512", "--ubatch-size", "256",
                   "--cache-type-k", "f16", "--cache-type-v", "f16", "--flash-attn", "off",
                   "--jinja", "--no-webui"]
        with (model_out / "llama-server.log").open("w") as log:
            with subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT) as process:
                try:
                    deadline = time.monotonic() + 180
                    while not health():
                        if process.poll() is not None or time.monotonic() >= deadline:
                            raise RuntimeError(f"{ident} failed readiness: see {log.name}")
                        time.sleep(2)
                    run_native(binary, sys.executable, ident, config, model_out, data, secalert_sample)
                finally:
                    if process.poll() is None:
                        process.terminate()
                        try:
                            process.wait(timeout=20)
                        except subprocess.TimeoutExpired:
                            process.kill()
                            process.wait()


def matched_reduction(comparisons, target=.99):
    frontiers = []
    for arm, metrics in comparisons:
        if "test_missed_review_required" not in metrics or not arm.get("targets"):
            return None, [None] * len(comparisons)
        point = arm["targets"][0]
        positives = point["n_positive"]
        negatives = point["n_alerts"] - positives
        frontier = {}
        if positives and negatives:
            for row in arm.get("test_set_oracle_curve", []):
                recall, precision = row["recall"], row["precision"]
                if recall is not None and recall >= target and precision:
                    covered = round(recall * positives)
                    benign_escalated = round(covered / precision) - covered
                    frontier[covered] = max(frontier.get(covered, 0), 1 - benign_escalated / negatives)
        frontiers.append((positives, frontier))
    if not frontiers or len({positives for positives, _ in frontiers}) != 1:
        return None, [None] * len(comparisons)
    shared = set.intersection(*(set(frontier) for _, frontier in frontiers))
    if not shared:
        return None, [None] * len(comparisons)
    covered = min(shared)
    return covered / frontiers[0][0], [frontier[covered] for _, frontier in frontiers]


def leaderboard(root, model_names):
    lines = [
        "## Common 1triage logprob leaderboard", "",
        "All models used the same native 1triage scoring path and Q4_K_M quantization. "
        "Scene1 was trained for structured JSON, not for first-token logprobs. These rows "
        "test transfer to a common provider, not performance behind the canonical JSON bridge.", "",
        "Macro-F1, malicious verdict recall and contrast ordering are pooled over scored rows; "
        "review recall and benign workload reduction use the native operating point on the held-out "
        "portion. The matched-recall column is a descriptive test-set frontier: the lowest "
        "achieved recall at or above 99% shared by every listed system. These thresholds "
        "are not used for deployment or model selection. ORACLE has no clean independent "
        "calibration split, so its calibrated operating point is omitted. Deterministic "
        "policies do not emit verdicts or probabilities.", "",
        "| Dataset | Facts | Model or policy | Scored | Macro-F1 | Malicious recall | Review recall | Benign workload reduction | Benign reduction @ matched recall | Malicious ECE / Brier | Review ECE / Brier | Contrast ordering |",
        "| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for suite in (*SUITES, *EXTERNAL):
        for facts, arm in (("off", "unenriched"), ("on", "enriched")):
            if suite in EXTERNAL and arm == "enriched":
                continue
            suffix = "_enriched" if arm == "enriched" else ""
            comparisons = []
            for i, name in enumerate(model_names):
                path = root / name / suite
                analysis = json.loads((path / "analysis.json").read_text())
                manifest = json.loads((path / "manifest.json").read_text())
                if manifest["status"] != "completed":
                    raise ValueError(f"{path}: evaluation has not completed")
                metrics = summarize(analysis)
                counts = {}
                with (path / "scored.jsonl").open() as records:
                    for line in records:
                        record = json.loads(line)
                        if record["arm"] == arm:
                            alert_id = record["features"]["alert_id"]
                            if counts.get(alert_id) != "scored":
                                counts[alert_id] = record["status"]
                scored = f"{sum(v == 'scored' for v in counts.values())}/{len(counts)}"
                if i == 0:
                    key = "deterministic" + suffix
                    comparisons.append(("1triage deterministic", "—", analysis["arms"].get(key, {}),
                                        metrics.get(key, {})))
                key = "model" + suffix
                comparisons.append((name, scored, analysis["arms"].get(key, {}), metrics.get(key, {})))
            matched_recall, matched = matched_reduction([(arm, data) for _, _, arm, data in comparisons])
            for (label, coverage, _, data), matched_benign in zip(comparisons, matched):

                def calibration_pair(question):
                    row = data.get("test_calibration", {}).get(question, {})
                    return " / ".join(number(row.get(k)) for k in ("ece", "brier"))

                fn = data.get("pooled_malicious_verdict_fn_rate")
                recall = data.get("test_review_required_recall") if suite != "oracle" else None
                reduction = data.get("test_benign_workload_reduction") if suite != "oracle" else None
                lines.append("| " + " | ".join((
                    suite, facts, label, coverage, number(data.get("pooled_verdict_macro_f1")),
                    number(None if fn is None else 1 - fn, True), number(recall, True),
                    number(reduction, True),
                    "—" if matched_benign is None else f"{matched_benign:.1%} @ {matched_recall:.1%}",
                    calibration_pair("is_malicious"), calibration_pair("needs_human"),
                    number(data.get("pooled_contrast_pair_ordering_accuracy"), True),
                )) + " |")
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server", type=Path, required=True)
    parser.add_argument("--bin", type=Path, default=ROOT / "target/release/1triage")
    parser.add_argument("--data", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--model", nargs=2, metavar=("NAME", "GGUF"), action="append", required=True)
    parser.add_argument("--secalert-sample", type=int, default=0)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    os.environ.pop("HF_TOKEN", None)
    models = [(name, Path(path).resolve()) for name, path in args.model]
    benchmark(args.server.resolve(), args.bin.resolve(), args.data.resolve(), args.out.resolve(),
              models, args.secalert_sample)
    lines = leaderboard(args.out, [name for name, _ in models])
    overlap = json.loads((args.data / "overlap.json").read_text())
    lines += "\nExternal overlap audit (train and validation): " + "; ".join(
        f"{suite}: {row['kept']} retained, {row['exact']} exact and {row['near']} near matches excluded"
        for suite, row in overlap.items()) + ".\n"
    if args.secalert_sample:
        lines += f"SecAlertBench: fixed-seed sample of at most {args.secalert_sample} retained rows.\n"
    args.report.write_text(lines, encoding="utf-8")


if __name__ == "__main__":
    main()
