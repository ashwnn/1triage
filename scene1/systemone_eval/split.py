"""Deterministic leakage-resistant calibration/test splitting.

This is a Python compatibility implementation of ``crates/eval/src/partition.rs``.
Rows sharing an explicit group or content hash are transitively linked before
assignment, so duplicate or contrast-paired benchmark rows cannot straddle the
calibration/test boundary.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Iterable

from .jsonutil import sha256_json

MASK64 = (1 << 64) - 1


class SplitMix64:
    """Exact wrapping SplitMix64 stream used by the native evaluator."""

    def __init__(self, seed: int):
        self.state = seed & MASK64

    def next_u64(self) -> int:
        self.state = (self.state + 0x9E3779B97F4A7C15) & MASK64
        value = self.state
        value = ((value ^ (value >> 30)) * 0xBF58476D1CE4E5B9) & MASK64
        value = ((value ^ (value >> 27)) * 0x94D049BB133111EB) & MASK64
        return value ^ (value >> 31)

    def index(self, upper: int) -> int | None:
        if upper == 0:
            return None
        limit = ((-upper) & MASK64) % upper
        while True:
            value = self.next_u64()
            if value >= limit:
                return value % upper


def parse_time_value(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def unit_from_mapping(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "alert_id": str(row.get("alert_id", "")),
        "group": row.get("group"),
        "content_hash": str(row.get("content_hash", row.get("alert_id", ""))),
        "positive": bool(row.get("positive", row.get("review_required", False))),
        "time": parse_time_value(row.get("time")),
        "split": row.get("split"),
    }


def normalize_units(rows: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    return [unit_from_mapping(row) for row in rows]


def group_components(units: list[dict[str, Any]]) -> list[list[int]] | None:
    order = sorted(range(len(units)), key=lambda index: units[index]["alert_id"])
    if any(units[a]["alert_id"] == units[b]["alert_id"] for a, b in zip(order, order[1:])):
        return None
    parents = list(range(len(units)))

    def root(index: int) -> int:
        while parents[index] != index:
            parents[index] = parents[parents[index]]
            index = parents[index]
        return index

    def unite(a: int, b: int) -> None:
        ra, rb = root(a), root(b)
        if ra != rb:
            first, last = min(ra, rb), max(ra, rb)
            parents[last] = first

    groups: dict[str, int] = {}
    contents: dict[str, int] = {}
    for index in order:
        group = units[index].get("group")
        if group is not None:
            key = str(group)
            if key in groups:
                unite(index, groups[key])
            else:
                groups[key] = index
        content = str(units[index].get("content_hash", ""))
        if content in contents:
            unite(index, contents[content])
        else:
            contents[content] = index

    components: dict[int, list[int]] = {}
    for index in order:
        components.setdefault(root(index), []).append(index)
    return sorted(components.values(), key=lambda members: units[members[0]]["alert_id"])


def split_units(
    rows: Iterable[dict[str, Any]],
    *,
    strategy: str = "stratified",
    calibration_fraction: float = 0.5,
    seed: int = 20261212,
) -> dict[str, bool] | None:
    """Assign rows to calibration (``True``) or test (``False``).

    ``strategy`` is ``stratified``, ``temporal``, or ``predefined``.  ``None``
    signals invalid input such as duplicate identifiers or a bad fraction.
    """

    units = normalize_units(rows)
    if strategy not in {"stratified", "temporal", "predefined"}:
        return None
    if strategy != "predefined" and not 0.0 <= calibration_fraction <= 1.0:
        return None
    components = group_components(units)
    if components is None:
        return None
    selected = [False] * len(components)

    if strategy == "predefined":
        for index, component in enumerate(components):
            selected[index] = not any(units[i].get("split") == "test" for i in component)
    elif strategy == "stratified":
        rng = SplitMix64(seed)
        for positive in (False, True):
            stratum = [
                index
                for index, members in enumerate(components)
                if any(units[i]["positive"] for i in members) == positive
            ]
            for index in range(len(stratum) - 1, 0, -1):
                choice = rng.index(index + 1)
                if choice is None:
                    return None
                stratum[index], stratum[choice] = stratum[choice], stratum[index]
            count = int(calibration_fraction * len(stratum))
            for component_index in stratum[:count]:
                selected[component_index] = True
    else:
        def temporal_key(component_index: int):
            times = [units[i]["time"] for i in components[component_index] if units[i]["time"] is not None]
            return (
                not times,
                min(times) if times else None,
                units[components[component_index][0]]["alert_id"],
            )

        indices = sorted(range(len(components)), key=temporal_key)
        cutoff = int(calibration_fraction * len(units))
        count = 0
        for component_index in indices:
            if count >= cutoff:
                break
            selected[component_index] = True
            count += len(components[component_index])

    result: dict[str, bool] = {}
    for component, calibration in zip(components, selected):
        for index in component:
            if strategy == "predefined" and units[index].get("split") not in {"calibration", "test"}:
                continue
            result[units[index]["alert_id"]] = calibration
    return result


def split_summary(assignments: dict[str, bool], rows: Iterable[dict[str, Any]]) -> dict[str, Any]:
    positives = {str(row.get("alert_id")): bool(row.get("positive", row.get("review_required", False))) for row in rows}
    calibration = [alert_id for alert_id, is_calibration in assignments.items() if is_calibration]
    test = [alert_id for alert_id, is_calibration in assignments.items() if not is_calibration]
    return {
        "alerts": len(assignments),
        "calibration_alerts": len(calibration),
        "test_alerts": len(test),
        "calibration_positive": sum(positives.get(alert_id, False) for alert_id in calibration),
        "test_positive": sum(positives.get(alert_id, False) for alert_id in test),
        "assignments_sha256": sha256_json(assignments) if assignments else None,
    }
