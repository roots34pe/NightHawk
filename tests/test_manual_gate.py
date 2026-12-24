from pathlib import Path

import pytest

from nighthawk.engine import add_evidence, create_case, load_case, save_case
from nighthawk.manual_gate import ManualGateError, list_manual_decisions, record_manual_decision


def _case(tmp_path: Path):
    case = create_case("gate-test", "192.0.2.10", tmp_path)
    scope = case / "scope.yaml"
    scope.write_text("targets:\n  - id: assigned\n    hosts:\n      - 192.0.2.10\n", encoding="utf-8")
    (case / "evidence" / "audit.txt").write_text("read-only audit output", encoding="utf-8")
    evidence, _ = add_evidence(case, "audit.txt", "host audit")
    return case, scope, evidence["id"]


def test_manual_approval_records_hash_chained_approve_and_deny(tmp_path: Path):
    case, scope, evidence_id = _case(tmp_path)
    state_file, data = load_case(case)
    data["candidates"] = [{"id": "C001", "status": "ready"}]
    save_case(state_file, data)
    with pytest.raises(ManualGateError, match="interactive"):
        record_manual_decision(case, scope, "exploit", "approve", "Reviewed", candidate_id="C001",
                               evidence_ids=[evidence_id], interactive_confirmed=False)
    approved = record_manual_decision(case, scope, "exploit", "approve", "Reviewed",
                                      candidate_id="C001", evidence_ids=[evidence_id], interactive_confirmed=True)
    denied = record_manual_decision(case, scope, "priv-esc", "deny", "Not enough evidence",
                                    evidence_ids=[evidence_id])
    assert approved["decision"] == "approve"
    assert denied["decision"] == "deny"
    assert len(list_manual_decisions(case)) == 2


def test_manual_gate_rejects_out_of_scope_target(tmp_path: Path):
    case, scope, evidence_id = _case(tmp_path)
    scope.write_text("targets:\n  - id: other\n    hosts:\n      - 192.0.2.99\n", encoding="utf-8")
    with pytest.raises(ManualGateError, match="OUT OF SCOPE"):
        record_manual_decision(case, scope, "priv-esc", "approve", "Reviewed",
                               evidence_ids=[evidence_id], interactive_confirmed=True)


def test_manual_gate_rejects_quarantined_candidate(tmp_path: Path):
    case, scope, evidence_id = _case(tmp_path)
    state_file, data = load_case(case)
    data["candidates"] = [{"id": "C001", "status": "quarantined"}]
    save_case(state_file, data)
    with pytest.raises(ManualGateError, match="quarantined"):
        record_manual_decision(case, scope, "exploit", "deny", "Reviewed",
                               candidate_id="C001", evidence_ids=[evidence_id])
