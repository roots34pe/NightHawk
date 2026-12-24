from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

from nighthawk.engine import (
    add_task,
    load_case,
    now_utc,
    save_case,
    _reject_secret_text,
)

MATCH_QUALITY = {"exact", "close", "unknown"}
AUTHENTICATION = {"none", "required", "unknown"}
OUTCOMES = {"failed", "inconclusive", "validated"}
KEY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,79}$")
MAX_FAILURES = 3


class CandidateError(ValueError):
    """Raised when candidate triage state is invalid or cannot advance."""


def _items(data: dict[str, Any]) -> list[dict[str, Any]]:
    candidates = data.setdefault("candidates", [])
    if not isinstance(candidates, list):
        raise CandidateError("Invalid case state: candidates must be a list.")
    return candidates


def _candidate_by_id(candidates: list[dict[str, Any]], candidate_id: str) -> dict[str, Any]:
    candidate = next((item for item in candidates if item.get("id") == candidate_id), None)
    if candidate is None:
        raise CandidateError(f"Candidate not found: {candidate_id}")
    return candidate


def _next_candidate_id(candidates: list[dict[str, Any]]) -> str:
    values = [
        int(item["id"][1:])
        for item in candidates
        if isinstance(item.get("id"), str)
        and item["id"].startswith("C")
        and item["id"][1:].isdigit()
    ]
    return f"C{max(values, default=0) + 1:03d}"


def _validate_references(data: dict[str, Any], evidence_ids: list[str], memory_ids: list[str]) -> None:
    if not evidence_ids and not memory_ids:
        raise CandidateError("A candidate must reference at least one evidence item or memory fact.")
    known_evidence = {item.get("id") for item in data["evidence"]}
    known_memory = {item.get("id") for item in data["memory"]}
    missing_evidence = sorted(set(evidence_ids) - known_evidence)
    missing_memory = sorted(set(memory_ids) - known_memory)
    if missing_evidence or missing_memory:
        missing = []
        if missing_evidence:
            missing.append("evidence: " + ", ".join(missing_evidence))
        if missing_memory:
            missing.append("memory: " + ", ".join(missing_memory))
        raise CandidateError("Unknown candidate references (" + "; ".join(missing) + ").")


def _basis_snapshot(data: dict[str, Any], evidence_ids: list[str], memory_ids: list[str]) -> str:
    _validate_references(data, evidence_ids, memory_ids)
    evidence_by_id = {item["id"]: item for item in data["evidence"]}
    memory_by_id = {item["id"]: item for item in data["memory"]}
    payload = {
        "evidence": [
            {"id": item_id, "sha256": evidence_by_id[item_id]["sha256"]}
            for item_id in sorted(set(evidence_ids))
        ],
        "memory": [
            {
                "id": item_id,
                "kind": memory_by_id[item_id]["kind"],
                "text": memory_by_id[item_id]["text"],
                "confidence": memory_by_id[item_id]["confidence"],
                "evidence_ids": sorted(memory_by_id[item_id]["evidence_ids"]),
            }
            for item_id in sorted(set(memory_ids))
        ],
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _score(candidate: dict[str, Any]) -> int:
    version_score = {"exact": 100, "close": 50, "unknown": 0}[candidate["match_quality"]]
    auth_score = {"none": 20, "unknown": 10, "required": 0}[candidate["authentication"]]
    return version_score + auth_score - (20 * int(candidate.get("failures", 0)))


def _eligibility(candidate: dict[str, Any], current_basis: str) -> tuple[bool, str]:
    if candidate.get("status") == "quarantined" or int(candidate.get("failures", 0)) >= MAX_FAILURES:
        return False, "quarantined after three failed validations"
    if candidate.get("status") == "validated":
        return False, "already validated"
    attempts = candidate.get("attempts", [])
    if attempts and attempts[-1].get("basis_fingerprint") == current_basis:
        return False, "already attempted against unchanged evidence"
    if attempts and attempts[-1].get("outcome") == "failed":
        return True, "reconsidered because referenced evidence or facts changed"
    if attempts:
        return True, "new evidence basis is available"
    return True, "not yet attempted"


def register_candidate(
    case_dir: str | Path,
    key: str,
    title: str,
    service: str,
    version_match: str,
    authentication: str,
    evidence_ids: list[str] | None = None,
    memory_ids: list[str] | None = None,
    rationale: str = "",
) -> tuple[dict[str, Any], bool]:
    key = key.strip()
    title = title.strip()
    service = service.strip().lower()
    rationale = rationale.strip()
    if not KEY_RE.fullmatch(key):
        raise CandidateError("Candidate key must be 1-80 characters using letters, numbers, '.', '_', ':' or '-'.")
    if not title or len(title) > 180:
        raise CandidateError("Candidate title must contain 1-180 characters.")
    if not service or len(service) > 80:
        raise CandidateError("Service must contain 1-80 characters.")
    if version_match not in MATCH_QUALITY:
        raise CandidateError("Version match must be exact, close or unknown.")
    if authentication not in AUTHENTICATION:
        raise CandidateError("Authentication must be none, required or unknown.")
    if len(rationale) > 1200:
        raise CandidateError("Rationale is limited to 1200 characters.")
    _reject_secret_text(title, "Candidate title")
    _reject_secret_text(rationale, "Candidate rationale")

    evidence_ids = list(dict.fromkeys(evidence_ids or []))
    memory_ids = list(dict.fromkeys(memory_ids or []))
    state_file, data = load_case(case_dir)
    basis = _basis_snapshot(data, evidence_ids, memory_ids)
    candidates = _items(data)
    existing = next((item for item in candidates if item.get("key") == key), None)
    if existing:
        same = (
            existing["title"] == title
            and existing["service"] == service
            and existing["match_quality"] == version_match
            and existing["authentication"] == authentication
            and existing["evidence_ids"] == evidence_ids
            and existing["memory_ids"] == memory_ids
            and existing["rationale"] == rationale
        )
        if same:
            return existing, False
        raise CandidateError(f"Candidate key already exists with different metadata: {key}")

    stamp = now_utc()
    candidate = {
        "id": _next_candidate_id(candidates),
        "key": key,
        "title": title,
        "service": service,
        "match_quality": version_match,
        "authentication": authentication,
        "evidence_ids": evidence_ids,
        "memory_ids": memory_ids,
        "rationale": rationale,
        "status": "ready",
        "failures": 0,
        "attempts": [],
        "last_attempt_at": None,
        "created_at": stamp,
        "updated_at": stamp,
        "initial_basis_fingerprint": basis,
    }
    candidates.append(candidate)
    save_case(state_file, data)
    return candidate, True


def update_candidate_basis(
    case_dir: str | Path,
    candidate_id: str,
    evidence_ids: list[str] | None = None,
    memory_ids: list[str] | None = None,
) -> dict[str, Any]:
    state_file, data = load_case(case_dir)
    candidate = _candidate_by_id(_items(data), candidate_id)
    if candidate.get("status") in {"quarantined", "validated"}:
        raise CandidateError("Quarantined or validated candidates cannot be reopened.")
    new_evidence = list(dict.fromkeys(candidate["evidence_ids"] + (evidence_ids or [])))
    new_memory = list(dict.fromkeys(candidate["memory_ids"] + (memory_ids or [])))
    _basis_snapshot(data, new_evidence, new_memory)
    if new_evidence == candidate["evidence_ids"] and new_memory == candidate["memory_ids"]:
        raise CandidateError("No new evidence or facts were supplied; candidate basis is unchanged.")
    candidate["evidence_ids"] = new_evidence
    candidate["memory_ids"] = new_memory
    candidate["updated_at"] = now_utc()
    save_case(state_file, data)
    return candidate


def list_candidates(case_dir: str | Path) -> list[dict[str, Any]]:
    _, data = load_case(case_dir)
    candidates = _items(data)
    ranked = []
    for candidate in candidates:
        basis = _basis_snapshot(data, candidate["evidence_ids"], candidate["memory_ids"])
        eligible, reason = _eligibility(candidate, basis)
        ranked.append({
            **candidate,
            "score": _score(candidate),
            "eligible": eligible,
            "eligibility_reason": reason,
            "current_basis_fingerprint": basis,
        })
    ranked.sort(
        key=lambda item: (
            not item["eligible"],
            -item["score"],
            item["created_at"],
            item["id"],
        )
    )
    return ranked


def next_candidate(case_dir: str | Path) -> dict[str, Any]:
    ranked = list_candidates(case_dir)
    eligible = [item for item in ranked if item["eligible"]]
    if eligible:
        return {
            "status": "candidate_available",
            "candidate": {
                key: value for key, value in eligible[0].items()
                if key != "attempts"
            },
            "remaining_eligible": len(eligible),
        }

    state_payload = [
        {
            "id": item["id"],
            "status": item["status"],
            "failures": item["failures"],
            "basis": item["current_basis_fingerprint"],
        }
        for item in ranked
    ]
    digest = hashlib.sha256(
        json.dumps(state_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()[:16]
    task, created = add_task(
        case_dir,
        "Perform deeper service enumeration and collect new evidence before proposing more foothold hypotheses.",
        "enumeration",
        action_key=f"candidate-triage:enumeration:{digest}",
        requires_approval=True,
    )
    return {
        "status": "enumeration_required",
        "reason": "No candidate is eligible against the current evidence basis.",
        "task": task,
        "task_created": created,
        "candidate_count": len(ranked),
    }


def record_candidate_result(
    case_dir: str | Path,
    candidate_id: str,
    outcome: str,
    reason: str,
) -> dict[str, Any]:
    if outcome not in OUTCOMES:
        raise CandidateError("Outcome must be failed, inconclusive or validated.")
    reason = reason.strip()
    if not reason or len(reason) > 1000:
        raise CandidateError("Attempt reason must contain 1-1000 characters.")
    _reject_secret_text(reason, "Candidate attempt reason")

    state_file, data = load_case(case_dir)
    candidate = _candidate_by_id(_items(data), candidate_id)
    basis = _basis_snapshot(data, candidate["evidence_ids"], candidate["memory_ids"])
    eligible, eligibility_reason = _eligibility(candidate, basis)
    if not eligible:
        raise CandidateError(f"Candidate cannot be recorded: {eligibility_reason}.")

    stamp = now_utc()
    candidate["attempts"].append({
        "number": len(candidate["attempts"]) + 1,
        "outcome": outcome,
        "reason": reason,
        "basis_fingerprint": basis,
        "recorded_at": stamp,
    })
    candidate["last_attempt_at"] = stamp
    if outcome == "failed":
        candidate["failures"] += 1
        candidate["status"] = (
            "quarantined" if candidate["failures"] >= MAX_FAILURES else "failed"
        )
    elif outcome == "validated":
        candidate["status"] = "validated"
    else:
        candidate["status"] = "inconclusive"
    candidate["updated_at"] = stamp
    save_case(state_file, data)
    return {
        "candidate": candidate,
        "score": _score(candidate),
        "quarantined": candidate["status"] == "quarantined",
        "retry_requires_changed_basis": outcome != "validated",
    }
