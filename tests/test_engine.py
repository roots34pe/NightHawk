from pathlib import Path

import pytest

from nighthawk.engine import (
    WorkspaceError,
    add_evidence,
    add_htb_plan,
    add_memory,
    compact_summary,
    create_case,
    register_action,
    update_task,
)


def make_case(tmp_path: Path) -> Path:
    return create_case("htb-test", "10.10.11.23", tmp_path / "runs")


def test_htb_plan_is_idempotent(tmp_path: Path):
    case = make_case(tmp_path)
    first = add_htb_plan(case)
    second = add_htb_plan(case)
    assert len(first) == 9
    assert len(second) == 9
    assert len({task["id"] for task in second}) == 9


def test_dependencies_block_task_start(tmp_path: Path):
    case = make_case(tmp_path)
    tasks = add_htb_plan(case)
    with pytest.raises(WorkspaceError, match="Dependencies"):
        update_task(case, tasks[1]["id"], "in_progress")
    update_task(case, tasks[0]["id"], "in_progress")
    update_task(case, tasks[0]["id"], "completed")
    assert update_task(case, tasks[1]["id"], "in_progress")["status"] == "in_progress"


def test_duplicate_memory_is_reused(tmp_path: Path):
    case = make_case(tmp_path)
    one, created = add_memory(case, "fact", "Port 80 is open", confidence="high")
    two, created_again = add_memory(case, "fact", "  port 80 IS OPEN  ", confidence="low")
    assert created is True
    assert created_again is False
    assert one["id"] == two["id"]


def test_memory_rejects_secret_like_values(tmp_path: Path):
    case = make_case(tmp_path)
    with pytest.raises(WorkspaceError, match="secret"):
        add_memory(case, "fact", "password: SuperSecret123")


def test_action_registry_deduplicates_without_arguments(tmp_path: Path):
    case = make_case(tmp_path)
    first, created = register_action(case, "nmap", "Initial port discovery", {"ports": "top-1000"})
    second, created_again = register_action(case, "nmap", "Repeat scan", {"ports": "top-1000"})
    assert created is True
    assert created_again is False
    assert first["fingerprint"] == second["fingerprint"]
    assert "parameters" not in first


def test_action_fingerprint_changes_with_parameters(tmp_path: Path):
    case = make_case(tmp_path)
    first, _ = register_action(case, "nmap", "Scan", {"ports": "top-1000"})
    second, created = register_action(case, "nmap", "Scan", {"ports": "all"})
    assert created is True
    assert first["fingerprint"] != second["fingerprint"]


def test_evidence_hashing_and_deduplication(tmp_path: Path):
    case = make_case(tmp_path)
    evidence_file = case / "evidence" / "scan.xml"
    evidence_file.write_text("<scan/>", encoding="utf-8")
    first, created = add_evidence(case, "scan.xml", "Nmap XML")
    second, created_again = add_evidence(case, "scan.xml", "Same evidence")
    assert created is True
    assert created_again is False
    assert first["sha256"] == second["sha256"]
    assert first["size_bytes"] > 0


def test_evidence_must_stay_inside_evidence_directory(tmp_path: Path):
    case = make_case(tmp_path)
    outside = case / "outside.txt"
    outside.write_text("not evidence", encoding="utf-8")
    with pytest.raises(WorkspaceError, match="inside"):
        add_evidence(case, "../outside.txt", "Outside")


def test_summary_is_compact_and_lists_ready_tasks(tmp_path: Path):
    case = make_case(tmp_path)
    add_htb_plan(case)
    summary = compact_summary(case)
    assert summary["tasks"]["total"] == 9
    assert summary["ready_tasks"][0]["phase"] == "scope"


def test_case_id_rejects_path_traversal(tmp_path: Path):
    with pytest.raises(WorkspaceError, match="Case ID"):
        create_case("../outside", "10.10.11.23", tmp_path / "runs")
