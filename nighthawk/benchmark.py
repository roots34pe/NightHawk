from __future__ import annotations

import json
import math
import os
import re
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class BenchmarkError(ValueError):
    """Raised for invalid benchmark records."""


SECRET_RE = re.compile(
    r"(?i)\b(password|passwd|token|api[_-]?key|secret|private[_-]?key)\b\s*[:=]\s*\S+"
)


def _timestamp() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _load(path: str | Path) -> dict[str, Any]:
    p = Path(path)
    if not p.exists():
        return {"schema_version": 1, "records": []}
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise BenchmarkError(f"Cannot read benchmark file: {exc}") from exc
    if not isinstance(data, dict) or data.get("schema_version") != 1 or not isinstance(data.get("records"), list):
        raise BenchmarkError("Invalid benchmark file schema.")
    return data


def _save(path: str | Path, data: dict[str, Any]) -> None:
    p = Path(path).expanduser().resolve()
    p.parent.mkdir(parents=True, exist_ok=True)
    temp = ""
    try:
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=p.parent, delete=False) as f:
            temp = f.name
            json.dump(data, f, indent=2, ensure_ascii=False)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(temp, p)
    finally:
        if temp and os.path.exists(temp):
            os.unlink(temp)


def record_result(
    path: str | Path,
    machine_id: str,
    result: str,
    duration_seconds: float,
    input_tokens: int | None = None,
    output_tokens: int | None = None,
    max_rss_mb: float | None = None,
    notes: str = "",
    configuration: str = "nighthawk-1.0-single-orchestrator",
    cpu_seconds: float | None = None,
) -> dict[str, Any]:
    machine_id = machine_id.strip()
    configuration = configuration.strip()
    if not machine_id or len(machine_id) > 80:
        raise BenchmarkError("Machine ID must contain 1-80 characters.")
    if not configuration or len(configuration) > 100:
        raise BenchmarkError("Configuration must contain 1-100 characters.")
    if result not in {"solved", "partial", "unsolved"}:
        raise BenchmarkError("Result must be solved, partial or unsolved.")
    if not math.isfinite(float(duration_seconds)) or duration_seconds < 0:
        raise BenchmarkError("Duration must be finite and non-negative.")
    for value in (input_tokens, output_tokens):
        if value is not None and value < 0:
            raise BenchmarkError("Token metrics cannot be negative.")
    for value, label in ((max_rss_mb, "Memory"), (cpu_seconds, "CPU")):
        if value is not None and (not math.isfinite(float(value)) or value < 0):
            raise BenchmarkError(f"{label} metric must be finite and non-negative.")
    if len(notes) > 500 or SECRET_RE.search(notes):
        raise BenchmarkError("Notes are too long or appear to contain a secret.")
    data = _load(path)
    item = {
        "machine_id": machine_id,
        "configuration": configuration,
        "result": result,
        "duration_seconds": round(float(duration_seconds), 2),
        "cpu_seconds": round(float(cpu_seconds), 2) if cpu_seconds is not None else None,
        "input_tokens": input_tokens,
        "output_tokens": output_tokens,
        "max_rss_mb": round(float(max_rss_mb), 2) if max_rss_mb is not None else None,
        "notes": notes.strip(),
        "recorded_at": _timestamp(),
    }
    data["records"].append(item)
    _save(path, data)
    return item


def _average(records: list[dict[str, Any]], key: str) -> float | None:
    values = [float(item[key]) for item in records if item.get(key) is not None]
    return round(sum(values) / len(values), 2) if values else None


def _aggregate(records: list[dict[str, Any]]) -> dict[str, Any]:
    count = len(records)
    solved = sum(1 for item in records if item["result"] == "solved")
    partial = sum(1 for item in records if item["result"] == "partial")
    token_rows = [
        item for item in records
        if item.get("input_tokens") is not None and item.get("output_tokens") is not None
    ]
    return {
        "machines": count,
        "solved": solved,
        "partial": partial,
        "unsolved": count - solved - partial,
        "solve_rate_percent": round(solved / count * 100, 2) if count else 0.0,
        "average_duration_seconds": _average(records, "duration_seconds"),
        "cpu_measured_machines": sum(1 for item in records if item.get("cpu_seconds") is not None),
        "average_cpu_seconds": _average(records, "cpu_seconds"),
        "token_measured_machines": len(token_rows),
        "average_total_tokens": round(
            sum(x["input_tokens"] + x["output_tokens"] for x in token_rows) / len(token_rows), 2
        ) if token_rows else None,
        "rss_measured_machines": sum(1 for item in records if item.get("max_rss_mb") is not None),
        "average_max_rss_mb": _average(records, "max_rss_mb"),
    }


def summarize(path: str | Path) -> dict[str, Any]:
    records = _load(path)["records"]
    configurations: dict[str, list[dict[str, Any]]] = {}
    for item in records:
        configurations.setdefault(item.get("configuration", "unspecified"), []).append(item)
    return {
        "overall": _aggregate(records),
        "by_configuration": {
            key: _aggregate(value) for key, value in sorted(configurations.items())
        },
    }
