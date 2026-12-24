from pathlib import Path
import subprocess

import pytest

from nighthawk.engine import create_case
from nighthawk.hostaudit import HostAuditError, _build_ssh_argv, run_host_audit


def _case(tmp_path: Path):
    case = create_case("audit-test", "192.0.2.10", tmp_path)
    scope = case / "scope.yaml"
    scope.write_text("targets:\n  - id: assigned\n    hosts:\n      - 192.0.2.10\n", encoding="utf-8")
    return case, scope


def test_linux_audit_builds_fixed_read_only_two_hop_ssh():
    command = " ".join(_build_ssh_argv("192.0.2.20", "kali", "192.0.2.10", "player", "linux"))
    assert "StrictHostKeyChecking=yes" in command
    assert "sudo -n -l" in command
    assert "find /usr/bin" in command
    assert "curl " not in command


def test_windows_audit_uses_encoded_fixed_powershell_inventory():
    command = " ".join(_build_ssh_argv("192.0.2.20", "kali", "192.0.2.10", "player", "windows"))
    assert "powershell.exe" in command
    assert "-EncodedCommand" in command
    assert "AlwaysInstallElevated" not in command
    assert "StrictHostKeyChecking=yes" in command


def test_audit_blocks_out_of_scope_before_ssh(tmp_path: Path, monkeypatch):
    case, scope = _case(tmp_path)
    scope.write_text("targets:\n  - id: other\n    hosts:\n      - 192.0.2.99\n", encoding="utf-8")
    monkeypatch.setattr("nighthawk.hostaudit.subprocess.run", lambda *a, **k: pytest.fail("must not connect"))
    with pytest.raises(HostAuditError, match="OUT OF SCOPE"):
        run_host_audit(case, scope, "192.0.2.20", "player", "linux", approved=True)


def test_linux_audit_extracts_indicators_and_registers_evidence(tmp_path: Path, monkeypatch):
    case, scope = _case(tmp_path)
    output = (
        "uid=1000(player) gid=1000(player)\n"
        "    (root) NOPASSWD: /usr/bin/example\n"
        "4755 root:root /usr/bin/find\n"
        "/usr/bin/python cap_setuid,cap_setgid+ep\n"
        "777 root:root /etc/cron.d/backup\n"
        "### Systemd timers\n"
    )
    monkeypatch.setattr(
        "nighthawk.hostaudit.subprocess.run",
        lambda argv, **kwargs: subprocess.CompletedProcess(argv, 0, stdout=output.encode(), stderr=b""),
    )
    result = run_host_audit(case, scope, "192.0.2.20", "player", "linux", approved=True)
    keys = {item["key"] for item in result["findings"]}
    assert result["status"] == "completed"
    assert {"linux.sudo-nopasswd", "linux.suid-inventory", "linux.capabilities", "linux.writable-paths"} <= keys
    assert result["evidence"]["id"] == "E001"


def test_host_audit_requires_explicit_approval_and_safe_username(tmp_path: Path):
    case, scope = _case(tmp_path)
    with pytest.raises(HostAuditError, match="--approve"):
        run_host_audit(case, scope, "192.0.2.20", "player", "linux")
    with pytest.raises(HostAuditError, match="simple account"):
        run_host_audit(case, scope, "192.0.2.20", "player;id", "linux", approved=True)
