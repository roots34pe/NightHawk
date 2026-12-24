from pathlib import Path

import pytest

from nighthawk.candidates import (
    CandidateError,
    list_candidates,
    next_candidate,
    record_candidate_result,
    register_candidate,
    update_candidate_basis,
)
from nighthawk.engine import add_evidence, add_memory, create_case


def make_case(tmp_path: Path):
    case = create_case("candidate-test", "192.0.2.10", tmp_path / "runs")
    (case / "evidence" / "scan.txt").write_text("tcp/80 nginx 1.24", encoding="utf-8")
    evidence, _ = add_evidence(case, "scan.txt", "Service fingerprint")
    memory, _ = add_memory(
        case, "fact", "TCP 80 runs nginx 1.24", source="E001", confidence="high",
        evidence_ids=[evidence["id"]],
    )
    return case, evidence, memory


def add_candidate(case, evidence, memory, key, quality="exact", auth="none"):
    return register_candidate(
        case, key, key.replace("-", " ").title(), "http",
        quality, auth, [evidence["id"]], [memory["id"]], "Evidence-backed service hypothesis.",
    )[0]


def test_exact_version_ranks_above_close_version(tmp_path: Path):
    case, evidence, memory = make_case(tmp_path)
    add_candidate(case, evidence, memory, "close", "close", "none")
    add_candidate(case, evidence, memory, "exact", "exact", "required")
    ranked = [item for item in list_candidates(case) if item["eligible"]]
    assert ranked[0]["key"] == "exact"


def test_unauthenticated_ranks_above_credentialed_with_same_version_match(tmp_path: Path):
    case, evidence, memory = make_case(tmp_path)
    add_candidate(case, evidence, memory, "credentialed", "exact", "required")
    add_candidate(case, evidence, memory, "unauth", "exact", "none")
    ranked = [item for item in list_candidates(case) if item["eligible"]]
    assert ranked[0]["key"] == "unauth"


def test_failed_candidate_is_not_retried_against_same_basis(tmp_path: Path):
    case, evidence, memory = make_case(tmp_path)
    candidate = add_candidate(case, evidence, memory, "candidate")
    record_candidate_result(case, candidate["id"], "failed", "Validation evidence did not match.")
    row = next(item for item in list_candidates(case) if item["id"] == candidate["id"])
    assert row["eligible"] is False
    assert row["eligibility_reason"] == "already attempted against unchanged evidence"


def test_new_evidence_allows_retry_before_quarantine(tmp_path: Path):
    case, evidence, memory = make_case(tmp_path)
    candidate = add_candidate(case, evidence, memory, "candidate")
    record_candidate_result(case, candidate["id"], "failed", "First validation did not confirm it.")
    (case / "evidence" / "banner.txt").write_text("nginx 1.24 build metadata", encoding="utf-8")
    new_evidence, _ = add_evidence(case, "banner.txt", "Additional service evidence")
    update_candidate_basis(case, candidate["id"], evidence_ids=[new_evidence["id"]])
    row = next(item for item in list_candidates(case) if item["id"] == candidate["id"])
    assert row["eligible"] is True
    assert "changed" in row["eligibility_reason"]


def test_three_failures_quarantine_candidate(tmp_path: Path):
    case, evidence, memory = make_case(tmp_path)
    candidate = add_candidate(case, evidence, memory, "candidate")
    for number in range(3):
        if number:
            (case / "evidence" / f"extra{number}.txt").write_text(
                f"new observation {number}", encoding="utf-8"
            )
            extra, _ = add_evidence(
                case, f"extra{number}.txt", f"Additional evidence {number}"
            )
            update_candidate_basis(case, candidate["id"], evidence_ids=[extra["id"]])
        result = record_candidate_result(
            case, candidate["id"], "failed", f"Validation failure {number + 1}."
        )
    assert result["quarantined"] is True
    row = next(item for item in list_candidates(case) if item["id"] == candidate["id"])
    assert row["eligible"] is False
    assert row["failures"] == 3


def test_exhausted_queue_creates_deeper_enumeration_task(tmp_path: Path):
    case, evidence, memory = make_case(tmp_path)
    candidate = add_candidate(case, evidence, memory, "candidate")
    record_candidate_result(case, candidate["id"], "failed", "No supporting behavior found.")
    result = next_candidate(case)
    assert result["status"] == "enumeration_required"
    assert result["task"]["phase"] == "enumeration"
    assert result["task"]["requires_approval"] is True


def test_validated_candidate_is_never_ranked_again(tmp_path: Path):
    case, evidence, memory = make_case(tmp_path)
    candidate = add_candidate(case, evidence, memory, "candidate")
    record_candidate_result(case, candidate["id"], "validated", "Independent evidence confirms the finding.")
    row = next(item for item in list_candidates(case) if item["id"] == candidate["id"])
    assert row["eligible"] is False
    assert row["eligibility_reason"] == "already validated"


def test_duplicate_key_cannot_silently_change_candidate_metadata(tmp_path: Path):
    case, evidence, memory = make_case(tmp_path)
    add_candidate(case, evidence, memory, "candidate")
    with pytest.raises(CandidateError, match="different metadata"):
        register_candidate(
            case, "candidate", "Changed title", "http", "exact", "none",
            [evidence["id"]], [memory["id"]], "Changed hypothesis.",
        )


def test_candidate_requires_existing_evidence_or_memory(tmp_path: Path):
    case = create_case("candidate-empty", "192.0.2.10", tmp_path / "runs")
    with pytest.raises(CandidateError, match="at least one evidence"):
        register_candidate(case, "candidate", "Candidate", "http", "exact", "none")


def test_candidate_cannot_retry_after_three_strikes_even_when_basis_changes(tmp_path: Path):
    case, evidence, memory = make_case(tmp_path)
    candidate = add_candidate(case, evidence, memory, "candidate")
    for number in range(3):
        if number:
            (case / "evidence" / f"change{number}.txt").write_text(str(number), encoding="utf-8")
            extra, _ = add_evidence(case, f"change{number}.txt", f"Changed evidence {number}")
            update_candidate_basis(case, candidate["id"], evidence_ids=[extra["id"]])
        record_candidate_result(case, candidate["id"], "failed", f"Failure {number + 1}.")
    (case / "evidence" / "change-after-quarantine.txt").write_text("new", encoding="utf-8")
    extra, _ = add_evidence(case, "change-after-quarantine.txt", "Post-quarantine evidence")
    with pytest.raises(CandidateError, match="cannot be reopened"):
        update_candidate_basis(case, candidate["id"], evidence_ids=[extra["id"]])
