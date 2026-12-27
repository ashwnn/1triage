#!/usr/bin/env python3
"""Render and validate a secret-free SystemOne benchmark provider config.

The committed config keeps the endpoint behind an environment variable. A
benchmark run needs the resolved endpoint in the hashed config so resume and
fairness provenance cannot silently change underneath an output directory.
"""
import argparse
import hashlib
import json
import sys
from pathlib import Path
from urllib.parse import urlsplit

try:
    import yaml
except ImportError:  # pragma: no cover - exercised by operators without PyYAML
    yaml = None


def fail(message: str) -> int:
    print(f"render_systemone_config: error: {message}", file=sys.stderr)
    return 2


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_yaml(path: Path):
    if yaml is None:
        raise RuntimeError("PyYAML is required; use the Scene1 Python environment or install pyyaml")
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise RuntimeError(f"{path}: top-level YAML value must be a mapping")
    return data


def validate(data: dict, endpoint: str, context_window: int | None = None) -> dict:
    providers = data.get("providers")
    if not isinstance(providers, dict):
        raise RuntimeError("config has no providers mapping")
    adapters = providers.get("adapters")
    if not isinstance(adapters, dict):
        raise RuntimeError("config has no providers.adapters mapping")
    enabled = [
        (name, config)
        for name, config in adapters.items()
        if isinstance(config, dict) and config.get("enabled", True)
    ]
    if len(enabled) != 1:
        raise RuntimeError("benchmark config must enable exactly one adapter")
    name, adapter = enabled[0]
    if adapter.get("type") != "local":
        raise RuntimeError("benchmark adapter must be type: local")
    if adapter.get("wire_format") != "systemone":
        raise RuntimeError("benchmark adapter must use wire_format: systemone")
    if adapter.get("calibrated") is not False:
        raise RuntimeError("benchmark adapter must declare calibrated: false; server-side calibration is provenance, not a wire guarantee")
    secret_keys = {"auth", "token", "bearer_token", "api_key"} & set(adapter)
    if secret_keys:
        raise RuntimeError(f"benchmark adapter must not embed credentials ({sorted(secret_keys)})")
    parsed = urlsplit(endpoint)
    if parsed.username or parsed.password:
        raise RuntimeError("endpoint must not contain userinfo credentials")
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise RuntimeError("endpoint must be an absolute http(s) URL")
    routing = providers.get("routing")
    if not isinstance(routing, dict):
        raise RuntimeError("config has no providers.routing mapping")
    if routing.get("default") != name:
        raise RuntimeError("routing.default must be the single enabled adapter")
    if routing.get("fallback_chain") not in ([], None):
        raise RuntimeError("fallback_chain must be empty; fallback mixes model identities in one benchmark")
    adapter["endpoint"] = endpoint
    if context_window is not None:
        if context_window <= 0:
            raise RuntimeError("context window must be a positive integer")
        adapter["context_window"] = context_window
    return data


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--template", type=Path, default=Path("eval/local/config.scene1-systemone.yaml"))
    parser.add_argument("--endpoint", required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--overlay", type=Path, help="YAML whose tenancy/enrichment keys overlay the template (historical replay)")
    parser.add_argument("--context-window", type=int, help="actual serving max_length reported by preflight health")
    args = parser.parse_args()
    try:
        data = load_yaml(args.template)
        if args.overlay:
            overlay = load_yaml(args.overlay)
            for key in ("tenancy", "enrichment"):
                if key in overlay:
                    data[key] = overlay[key]
        data = validate(data, args.endpoint, args.context_window)
        args.out.parent.mkdir(parents=True, exist_ok=True)
        text = yaml.safe_dump(data, sort_keys=False, allow_unicode=True)
        args.out.write_text(text, encoding="utf-8", newline="\n")
    except (OSError, RuntimeError) as error:
        return fail(str(error))
    print(json.dumps({"config": str(args.out), "sha256": sha256_file(args.out)}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
