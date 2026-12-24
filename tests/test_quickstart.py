from pathlib import Path
import json
import sys

import pytest

from nighthawk.quickstart import QuickstartError, run_quickstart


def test_quickstart_creates_single_target_case_and_report(tmp_path: Path, monkeypatch):
    seen = {}

    def fake_autopilot(**kwargs):
        seen.update(kwargs)
        return {
            "mode": "bounded-ctf-recon-autopilot",
            "actions_completed": 1,
            "open_ports": [{"port": 80, "service": "http"}],
        }

    monkeypatch.setattr("nighthawk.quickstart.run_ctf_autopilot", fake_autopilot)
    result = run_quickstart("192.0.2.20", "192.0.2.10", root=tmp_path)

    case_dir = Path(result["case_directory"])
    scope = Path(result["scope_file"])
    case_data = json.loads((case_dir / "case.json").read_text(encoding="utf-8"))
    assert result["status"] == "reconnaissance_completed"
    assert case_data["target"] == "192.0.2.10"
    assert len(case_data["tasks"]) == 9
    assert scope.is_file()
    assert "192.0.2.10" in scope.read_text(encoding="utf-8")
    assert "192.0.2.20" not in scope.read_text(encoding="utf-8")
    assert Path(result["report"]).is_file()
    assert seen["runner"] == "ssh"
    assert seen["ssh_host"] == "192.0.2.20"
    assert seen["ssh_user"] == "kali"
    assert seen["confirm_authorized_ctf"] is True


def test_quickstart_rejects_non_ipv4_and_identical_addresses(tmp_path: Path):
    with pytest.raises(QuickstartError, match="valid IPv4"):
        run_quickstart("not-an-ip", "192.0.2.10", root=tmp_path)
    with pytest.raises(QuickstartError, match="different addresses"):
        run_quickstart("192.0.2.10", "192.0.2.10", root=tmp_path)


def test_quickstart_preserves_case_and_report_when_recon_fails(tmp_path: Path, monkeypatch):
    def fail_autopilot(**kwargs):
        raise RuntimeError("SSH connection failed")

    monkeypatch.setattr("nighthawk.quickstart.run_ctf_autopilot", fail_autopilot)
    with pytest.raises(QuickstartError, match="Case data is preserved"):
        run_quickstart("192.0.2.20", "192.0.2.10", root=tmp_path)
    cases = list(tmp_path.iterdir())
    assert len(cases) == 1
    assert (cases[0] / "case.json").is_file()
    assert (cases[0] / "report.md").is_file()


def test_bare_two_ip_cli_shortcut_calls_quickstart(monkeypatch, capsys):
    from nighthawk import cli

    captured = {}

    def fake_quickstart(kali_ip, target_ip):
        captured["args"] = (kali_ip, target_ip)
        return {"status": "ok"}

    monkeypatch.setattr(cli, "run_quickstart", fake_quickstart)
    monkeypatch.setattr(sys, "argv", ["nighthawk", "192.0.2.20", "192.0.2.10"])
    assert cli.main() == 0
    assert captured["args"] == ("192.0.2.20", "192.0.2.10")
    assert '"status": "ok"' in capsys.readouterr().out
