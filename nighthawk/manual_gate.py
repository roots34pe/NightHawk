from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from pathlib import Path
from typing import Any

from nighthawk.engine import load_case, now_utc, save_case, _reject_secret_text
from nighthawk.scope import ScopeError, is_in_scope, load_scope

STAGES = {"exploit", "priv-esc"}
DECISIONS = {"approve", "deny"}


class ManualGateError(RuntimeError):
    """Raised when a manual approval decision cannot be recorded."""


def check_manual_scope(case_dir: str | Path, scope_path: str | Path) -> str:
    _, data = load_case(case_dir)
    target = str(data["target"]).strip()
    try:
        ipaddress.ip_address(target)
    except ValueError:
        if not re.fullmatch(r"(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?", target):
            raise ManualGateError("Case target is not a valid IP address or hostname.")
    try:
        entries = load_scope(scope_path)
    except ScopeError as exc:
        raise ManualGateError(f"Cannot load target scope: {exc}") from exc
    if not is_in_scope(target, entries):
        raise ManualGateError(f"OUT OF SCOPE: {target}. Approval denied; no action was authorized.")
    return target


def record_manual_decision(
    case_dir: str | Path, scope_path: str | Path, stage: str, decision: str,
    reason: str, operator: str = "local-operator", candidate_id: str | None = None,
    evidence_ids: list[str] | None = None, interactive_confirmed: bool = False,
) -> dict[str, Any]:
    if stage not in STAGES:
        raise ManualGateError("Stage must be exploit or priv-esc.")
    if decision not in DECISIONS:
        raise ManualGateError("Decision must be approve or deny.")
    reason, operator = reason.strip(), operator.strip()
    if not reason or len(reason) > 1000:
        raise ManualGateError("Reason must contain 1-1000 characters.")
    if not operator or len(operator) > 80 or not re.fullmatch(r"[A-Za-z0-9_.@-]+", operator):
        raise ManualGateError("Operator must be a simple identifier.")
    _reject_secret_text(reason, "Manual approval reason")
    target = check_manual_scope(case_dir, scope_path)
    state_file, data = load_case(case_dir)
    if decision == "approve" and not interactive_confirmed:
        raise ManualGateError("Approval requires the interactive target-and-stage confirmation prompt.")

    evidence_ids = list(dict.fromkeys(evidence_ids or []))
    known_evidence = {item.get("id") for item in data["evidence"]}
    missing = sorted(set(evidence_ids) - known_evidence)
    if missing:
        raise ManualGateError("Unknown evidence IDs: " + ", ".join(missing))
    if not evidence_ids:
        raise ManualGateError("At least one evidence reference is required.")
    if stage == "exploit" and not candidate_id:
        raise ManualGateError("Exploit-stage review requires --candidate-id.")
    if candidate_id:
        candidates = data.get("candidates", [])
        candidate = next((item for item in candidates if item.get("id") == candidate_id), None)
        if candidate is None:
            raise ManualGateError(f"Candidate not found: {candidate_id}")
        if candidate.get("status") == "quarantined":
            raise ManualGateError("A quarantined candidate cannot receive manual approval.")

    entries = load_scope(scope_path)
    scope_fingerprint = hashlib.sha256(json.dumps(sorted(entries), separators=(",", ":")).encode()).hexdigest()
    approvals = data.setdefault("manual_decisions", [])
    if not isinstance(approvals, list):
        raise ManualGateError("Invalid case state: manual_decisions must be a list.")
    previous_hash = approvals[-1]["record_hash"] if approvals else "0" * 64
    event = {
        "id": f"G{len(approvals) + 1:03d}", "stage": stage, "decision": decision,
        "target": target, "scope_fingerprint": scope_fingerprint, "candidate_id": candidate_id,
        "evidence_ids": evidence_ids, "reason": reason, "operator": operator,
        "execution": "manual outside NIGHTHAWK; no exploit or escalation command was run",
        "created_at": now_utc(), "previous_hash": previous_hash,
    }
    event["record_hash"] = hashlib.sha256(json.dumps(event, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    approvals.append(event)
    save_case(state_file, data)
    return event


def list_manual_decisions(case_dir: str | Path) -> list[dict[str, Any]]:
    _, data = load_case(case_dir)
    decisions = data.get("manual_decisions", [])
    if not isinstance(decisions, list):
        raise ManualGateError("Invalid case state: manual_decisions must be a list.")
    previous_hash = "0" * 64
    for item in decisions:
        stored_hash = item.get("record_hash")
        payload = {key: value for key, value in item.items() if key != "record_hash"}
        expected_hash = hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        if item.get("previous_hash") != previous_hash or stored_hash != expected_hash:
            raise ManualGateError("Manual decision history hash-chain verification failed.")
        previous_hash = stored_hash
    return decisions
