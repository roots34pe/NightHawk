from pathlib import Path
import subprocess

import pytest

from nighthawk.engine import create_case
from nighthawk.flags import FlagCollectionError, collect_flags


def _prepare_case(tmp_path: Path):
    case = create_case("flag-test", "192.0.2.10", tmp_path)
    scope = case / "scope.yaml"
    scope.write_text(
        "targets:\n"
        "  - id: test-target\n"
        "    hosts:\n"
        "      - 192.0.2.10\n",
        encoding="utf-8",
    )
    return case, scope


def test_collect_flags_uses_fixed_paths_and_does_not_save_values(tmp_path: Path, monkeypatch):
    case, scope = _prepare_case(tmp_path)
    calls = []

    def fake_run(argv, **kwargs):
        calls.append(argv)
        value = b"user-flag-value\n" if len(calls) == 1 else b"root-flag-value\n"
        return subprocess.CompletedProcess(argv, 0, stdout=value, stderr=b"")

    monkeypatch.setattr("nighthawk.flags.subprocess.run", fake_run)
    result = collect_flags(
        case, scope, "192.0.2.20", "player", root_via_sudo=True
    )

    assert result["status"] == "complete"
    assert result["user_flag"]["value"] == "user-flag-value"
    assert result["root_flag"]["value"] == "root-flag-value"
    assert result["flag_values_saved_to_case"] is False
    joined = "\n".join(" ".join(argv) for argv in calls)
    assert "/home/player/user.txt" in joined
    assert "/root/root.txt" in joined
    assert "sudo -n cat" in joined
    evidence_file = case / result["evidence"]["path"]
    content = evidence_file.read_text(encoding="utf-8")
    assert "user-flag-value" not in content
    assert "root-flag-value" not in content
    assert result["user_flag"]["sha256"] in content


def test_collect_flags_reports_partial_when_root_is_not_readable(tmp_path: Path, monkeypatch):
    case, scope = _prepare_case(tmp_path)
    count = 0

    def fake_run(argv, **kwargs):
        nonlocal count
        count += 1
        if count == 1:
            return subprocess.CompletedProcess(argv, 0, stdout=b"user-flag\n", stderr=b"")
        return subprocess.CompletedProcess(argv, 1, stdout=b"", stderr=b"Permission denied")

    monkeypatch.setattr("nighthawk.flags.subprocess.run", fake_run)
    result = collect_flags(case, scope, "192.0.2.20", "player")
    assert result["status"] == "partial"
    assert result["user_flag"]["status"] == "collected"
    assert result["root_flag"]["status"] == "unavailable"


def test_collect_flags_rejects_out_of_scope_target(tmp_path: Path, monkeypatch):
    case, scope = _prepare_case(tmp_path)
    scope.write_text(
        "targets:\n  - id: other\n    hosts:\n      - 192.0.2.99\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(
        "nighthawk.flags.subprocess.run",
        lambda *args, **kwargs: pytest.fail("SSH must not run for an out-of-scope target"),
    )
    with pytest.raises(FlagCollectionError, match="scope allow-list"):
        collect_flags(case, scope, "192.0.2.20", "player")


@pytest.mark.parametrize("bad_user", ["", "player;id", "player name", "root&&whoami"])
def test_collect_flags_rejects_unsafe_target_user(tmp_path: Path, bad_user: str):
    case, scope = _prepare_case(tmp_path)
    with pytest.raises(FlagCollectionError, match="simple Unix account name"):
        collect_flags(case, scope, "192.0.2.20", bad_user)
