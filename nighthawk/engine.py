from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1
CASE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,49}$")
TASK_STATUSES = {"pending", "in_progress", "completed", "blocked", "skipped"}
MEMORY_KINDS = {"fact", "hypothesis", "finding", "assumption"}
CONFIDENCE = {"low", "medium", "high"}
SECRET_RE = re.compile(
    r"(?i)-----BEGIN [A-Z ]*PRIVATE KEY-----|\b(password|passwd|token|api[_-]?key|secret|private[_-]?key)\b\s*[:=]\s*\S+"
)


class WorkspaceError(ValueError):
    """Raised for invalid workspace operations."""


def now_utc() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _reject_secret_text(value: str, field: str = "text") -> None:
    if SECRET_RE.search(value):
        raise WorkspaceError(
            f"{field} appears to contain a secret. Store secret values in a dedicated "
            "local password manager, not in NIGHTHAWK case memory."
        )


def _atomic_json(path: Path, document: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp_name = ""
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=path.parent, delete=False
        ) as handle:
            temp_name = handle.name
            json.dump(document, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_name, path)
    finally:
        if temp_name and os.path.exists(temp_name):
            os.unlink(temp_name)


def _case_file(case_dir: str | Path) -> Path:
    directory = Path(case_dir).expanduser().resolve()
    state_file = directory / "case.json"
    if not state_file.is_file():
        raise WorkspaceError(f"Case file not found: {state_file}")
    return state_file


def load_case(case_dir: str | Path) -> tuple[Path, dict[str, Any]]:
    state_file = _case_file(case_dir)
    try:
        data = json.loads(state_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise WorkspaceError(f"Cannot read case state: {exc}") from exc
    if not isinstance(data, dict) or data.get("schema_version") != SCHEMA_VERSION:
        raise WorkspaceError("Unsupported or invalid case schema.")
    data.setdefault("manual_decisions", [])
    for key in ("tasks", "memory", "actions", "evidence", "manual_decisions"):
        if not isinstance(data.get(key), list):
            raise WorkspaceError(f"Invalid case state: {key} must be a list.")
    return state_file, data


def save_case(state_file: Path, data: dict[str, Any]) -> None:
    data["updated_at"] = now_utc()
    _atomic_json(state_file, data)


def create_case(case_id: str, target: str, root: str | Path = "runs") -> Path:
    if not CASE_ID_RE.fullmatch(case_id):
        raise WorkspaceError(
            "Case ID must be 1-50 characters: letters, numbers, underscore or hyphen."
        )
    target = target.strip()
    if not target:
        raise WorkspaceError("Target cannot be empty.")
    try:
        ipaddress.ip_address(target)
    except ValueError:
        hostname_pattern = (
            r"(?=.{1,253}$)([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)"
            r"(\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*"
        )
        if not re.fullmatch(hostname_pattern, target):
            raise WorkspaceError("Target must be a valid IP address or hostname.")

    root_path = Path(root).expanduser().resolve()
    root_path.mkdir(parents=True, exist_ok=True)
    case_path = root_path / case_id
    try:
        case_path.mkdir(mode=0o700)
    except FileExistsError as exc:
        raise WorkspaceError(f"Case already exists: {case_path}") from exc

    (case_path / "evidence").mkdir(mode=0o700)
    stamp = now_utc()
    document: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "case_id": case_id,
        "target": target,
        "status": "active",
        "created_at": stamp,
        "updated_at": stamp,
        "tasks": [],
        "memory": [],
        "actions": [],
        "evidence": [],
        "manual_decisions": [],
    }
    _atomic_json(case_path / "case.json", document)
    return case_path


def _next_id(items: list[dict[str, Any]], prefix: str) -> str:
    numbers = []
    for item in items:
        raw = item.get("id", "")
        if isinstance(raw, str) and raw.startswith(prefix) and raw[len(prefix):].isdigit():
            numbers.append(int(raw[len(prefix):]))
    return f"{prefix}{max(numbers, default=0) + 1:03d}"


def add_task(
    case_dir: str | Path,
    title: str,
    phase: str,
    depends_on: list[str] | None = None,
    action_key: str | None = None,
    requires_approval: bool = False,
) -> tuple[dict[str, Any], bool]:
    state_file, data = load_case(case_dir)
    title = title.strip()
    phase = phase.strip().lower()
    if not title or len(title) > 180:
        raise WorkspaceError("Task title must contain 1-180 characters.")
    if not phase or len(phase) > 40:
        raise WorkspaceError("Task phase must contain 1-40 characters.")
    if action_key:
        existing = next((t for t in data["tasks"] if t.get("action_key") == action_key), None)
        if existing:
            return existing, False

    deps = list(dict.fromkeys(depends_on or []))
    known_ids = {task["id"] for task in data["tasks"]}
    missing = [dep for dep in deps if dep not in known_ids]
    if missing:
        raise WorkspaceError(f"Unknown task dependencies: {', '.join(missing)}")

    stamp = now_utc()
    task = {
        "id": _next_id(data["tasks"], "T"),
        "title": title,
        "phase": phase,
        "status": "pending",
        "depends_on": deps,
        "action_key": action_key,
        "requires_approval": bool(requires_approval),
        "result_summary": "",
        "created_at": stamp,
        "updated_at": stamp,
    }
    data["tasks"].append(task)
    save_case(state_file, data)
    return task, True


def add_htb_plan(case_dir: str | Path) -> list[dict[str, Any]]:
    definitions = [
        ("scope", "Confirm current HTB assignment, target and permitted scope.", [], False),
        ("discovery", "Perform approved initial service discovery.", ["scope"], True),
        ("enumeration", "Enumerate discovered services with targeted checks.", ["discovery"], True),
        ("web", "Review web services and application attack surface when present.", ["enumeration"], True),
        ("hypotheses", "Rank foothold hypotheses and identify evidence gaps.", ["enumeration"], False),
        ("foothold", "Manual, operator-controlled foothold validation outside NIGHTHAWK.", ["web", "hypotheses"], True),
        ("host-enum", "Run read-only Linux/Windows host inventory and record local security context.", ["foothold"], True),
        ("priv-esc", "Manual, operator-controlled privilege-escalation validation outside NIGHTHAWK.", ["host-enum"], True),
        ("objective", "Verify user/root flags through established access and preserve minimal evidence.", ["priv-esc"], False),
    ]
    state_file, data = load_case(case_dir)
    by_key = {t.get("action_key"): t for t in data["tasks"] if t.get("action_key")}
    ids: dict[str, str] = {}
    result: list[dict[str, Any]] = []
    for key, title, dep_keys, approval in definitions:
        action_key = f"htb-basic:{key}"
        existing = by_key.get(action_key)
        if existing:
            ids[key] = existing["id"]
            result.append(existing)
            continue
        dependencies = [ids[dep] for dep in dep_keys]
        stamp = now_utc()
        task = {
            "id": _next_id(data["tasks"], "T"),
            "title": title,
            "phase": key,
            "status": "pending",
            "depends_on": dependencies,
            "action_key": action_key,
            "requires_approval": approval,
            "result_summary": "",
            "created_at": stamp,
            "updated_at": stamp,
        }
        data["tasks"].append(task)
        ids[key] = task["id"]
        by_key[action_key] = task
        result.append(task)
    save_case(state_file, data)
    return result


def update_task(
    case_dir: str | Path, task_id: str, status: str, result_summary: str = ""
) -> dict[str, Any]:
    if status not in TASK_STATUSES:
        raise WorkspaceError(f"Invalid task status: {status}")
    _reject_secret_text(result_summary, "Task summary")
    if len(result_summary) > 1000:
        raise WorkspaceError("Task summary is limited to 1000 characters.")

    state_file, data = load_case(case_dir)
    task = next((t for t in data["tasks"] if t["id"] == task_id), None)
    if task is None:
        raise WorkspaceError(f"Task not found: {task_id}")
    current = task["status"]
    transitions = {
        "pending": {"in_progress", "blocked", "skipped"},
        "in_progress": {"pending", "completed", "blocked"},
        "blocked": {"pending", "skipped"},
        "completed": set(),
        "skipped": set(),
    }
    if status != current and status not in transitions[current]:
        raise WorkspaceError(f"Invalid task transition: {current} -> {status}")
    if status in {"in_progress", "completed"}:
        by_id = {item["id"]: item for item in data["tasks"]}
        unresolved = [
            dep for dep in task["depends_on"]
            if by_id[dep]["status"] not in {"completed", "skipped"}
        ]
        if unresolved:
            raise WorkspaceError(
                "Dependencies must be completed or skipped first: " + ", ".join(unresolved)
            )
    task["status"] = status
    task["result_summary"] = result_summary.strip()
    task["updated_at"] = now_utc()
    save_case(state_file, data)
    return task


def add_memory(
    case_dir: str | Path,
    kind: str,
    text: str,
    source: str = "manual",
    confidence: str = "medium",
    evidence_ids: list[str] | None = None,
) -> tuple[dict[str, Any], bool]:
    if kind not in MEMORY_KINDS:
        raise WorkspaceError(f"Memory kind must be one of: {', '.join(sorted(MEMORY_KINDS))}")
    if confidence not in CONFIDENCE:
        raise WorkspaceError(f"Confidence must be one of: {', '.join(sorted(CONFIDENCE))}")
    text = text.strip()
    source = source.strip()
    if not text or len(text) > 2000:
        raise WorkspaceError("Memory text must contain 1-2000 characters.")
    _reject_secret_text(text, "Memory text")
    _reject_secret_text(source, "Memory source")
    if len(source) > 240:
        raise WorkspaceError("Memory source is limited to 240 characters.")

    state_file, data = load_case(case_dir)
    evidence_ids = list(dict.fromkeys(evidence_ids or []))
    known_evidence = {item["id"] for item in data["evidence"]}
    missing = [item for item in evidence_ids if item not in known_evidence]
    if missing:
        raise WorkspaceError(f"Unknown evidence IDs: {', '.join(missing)}")

    normalized = re.sub(r"\s+", " ", text).casefold()
    duplicate = next(
        (m for m in data["memory"] if m["kind"] == kind and
         re.sub(r"\s+", " ", m["text"]).casefold() == normalized),
        None,
    )
    if duplicate:
        return duplicate, False

    item = {
        "id": _next_id(data["memory"], "M"),
        "kind": kind,
        "text": text,
        "source": source or "manual",
        "confidence": confidence,
        "evidence_ids": evidence_ids,
        "created_at": now_utc(),
    }
    data["memory"].append(item)
    save_case(state_file, data)
    return item, True


def register_action(
    case_dir: str | Path,
    tool: str,
    purpose: str,
    parameters: dict[str, str] | None = None,
) -> tuple[dict[str, Any], bool]:
    tool = tool.strip().lower()
    purpose = purpose.strip()
    if not re.fullmatch(r"[a-z0-9_.+-]{1,50}", tool):
        raise WorkspaceError("Tool name must be a simple identifier (1-50 characters).")
    if not purpose or len(purpose) > 180:
        raise WorkspaceError("Action purpose must contain 1-180 characters.")
    _reject_secret_text(purpose, "Action purpose")
    params = parameters or {}
    if len(params) > 30:
        raise WorkspaceError("At most 30 action parameters may be fingerprinted.")
    _, case_data = load_case(case_dir)
    payload = {
        "tool": tool,
        "target": case_data["target"],
        "parameters": dict(sorted(params.items())),
    }
    fingerprint = hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    state_file, data = load_case(case_dir)
    existing = next(
        (action for action in data["actions"] if action["fingerprint"] == fingerprint),
        None,
    )
    if existing:
        return existing, False

    stamp = now_utc()
    action = {
        "id": _next_id(data["actions"], "A"),
        "tool": tool,
        "purpose": purpose,
        "fingerprint": fingerprint,
        "status": "planned",
        "result_summary": "",
        "created_at": stamp,
        "updated_at": stamp,
    }
    data["actions"].append(action)
    save_case(state_file, data)
    return action, True


def update_action(
    case_dir: str | Path, fingerprint: str, status: str, result_summary: str = ""
) -> dict[str, Any]:
    if status not in {"planned", "completed", "failed", "skipped"}:
        raise WorkspaceError("Action status must be planned, completed, failed or skipped.")
    _reject_secret_text(result_summary, "Action summary")
    if len(result_summary) > 1000:
        raise WorkspaceError("Action summary is limited to 1000 characters.")
    state_file, data = load_case(case_dir)
    action = next((a for a in data["actions"] if a["fingerprint"] == fingerprint), None)
    if action is None:
        raise WorkspaceError("Action fingerprint not found.")
    action["status"] = status
    action["result_summary"] = result_summary.strip()
    action["updated_at"] = now_utc()
    save_case(state_file, data)
    return action


def add_evidence(case_dir: str | Path, relative_file: str, label: str) -> tuple[dict[str, Any], bool]:
    label = label.strip()
    if not label or len(label) > 180:
        raise WorkspaceError("Evidence label must contain 1-180 characters.")
    _reject_secret_text(label, "Evidence label")
    case_path = Path(case_dir).expanduser().resolve()
    evidence_root = (case_path / "evidence").resolve()
    candidate = (evidence_root / relative_file).resolve()
    if evidence_root not in candidate.parents or not candidate.is_file():
        raise WorkspaceError("Evidence file must exist inside this case's evidence directory.")
    digest = hashlib.sha256()
    size = 0
    with candidate.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
            size += len(chunk)

    state_file, data = load_case(case_path)
    hexdigest = digest.hexdigest()
    existing = next((e for e in data["evidence"] if e["sha256"] == hexdigest), None)
    if existing:
        return existing, False
    relative_path = candidate.relative_to(case_path).as_posix()
    item = {
        "id": _next_id(data["evidence"], "E"),
        "label": label,
        "path": relative_path,
        "sha256": hexdigest,
        "size_bytes": size,
        "created_at": now_utc(),
    }
    data["evidence"].append(item)
    save_case(state_file, data)
    return item, True


def ready_tasks(data: dict[str, Any]) -> list[dict[str, Any]]:
    by_id = {task["id"]: task for task in data["tasks"]}
    return [
        task for task in data["tasks"]
        if task["status"] == "pending"
        and all(by_id[dep]["status"] in {"completed", "skipped"} for dep in task["depends_on"])
    ]


def compact_summary(case_dir: str | Path) -> dict[str, Any]:
    _, data = load_case(case_dir)
    counts = {status: 0 for status in sorted(TASK_STATUSES)}
    for task in data["tasks"]:
        counts[task["status"]] = counts.get(task["status"], 0) + 1
    ready = ready_tasks(data)
    memory = [
        {
            "id": item["id"],
            "kind": item["kind"],
            "confidence": item["confidence"],
            "text": item["text"][:240],
            "evidence_ids": item["evidence_ids"],
        }
        for item in data["memory"][-8:]
    ]
    return {
        "case_id": data["case_id"],
        "target": data["target"],
        "status": data["status"],
        "updated_at": data["updated_at"],
        "tasks": {"total": len(data["tasks"]), "counts": counts},
        "ready_tasks": [
            {
                "id": task["id"],
                "phase": task["phase"],
                "title": task["title"],
                "requires_approval": task["requires_approval"],
            }
            for task in ready[:8]
        ],
        "memory": memory,
        "actions": {
            "registered": len(data["actions"]),
            "completed": sum(1 for item in data["actions"] if item["status"] == "completed"),
        },
        "evidence_count": len(data["evidence"]),
    }
