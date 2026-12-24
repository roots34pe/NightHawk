from pathlib import Path

import pytest
import yaml

from nighthawk.autopilot import AutopilotError, run_ctf_autopilot
from nighthawk.engine import add_htb_plan, add_evidence, create_case, load_case, ready_tasks


NMAP_XML = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <status state="up"/>
    <address addr="192.0.2.10" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="80"><state state="open"/><service name="http" product="nginx" version="1.24"/></port>
      <port protocol="tcp" portid="445"><state state="open"/><service name="microsoft-ds"/></port>
      <port protocol="tcp" portid="389"><state state="open"/><service name="ldap"/></port>
    </ports>
  </host>
</nmaprun>
"""


def _case_with_plan(tmp_path: Path) -> tuple[Path, Path]:
    case = create_case("auto-test", "192.0.2.10", tmp_path / "runs")
    add_htb_plan(case)
    scope = tmp_path / "scope.yaml"
    scope.write_text(
        "targets:\n  - id: test\n    hosts:\n      - '192.0.2.10'\n",
        encoding="utf-8",
    )
    return case, scope


def test_autopilot_requires_explicit_ctf_confirmation(tmp_path: Path):
    case, scope = _case_with_plan(tmp_path)
    with pytest.raises(AutopilotError, match="confirm-authorized-ctf"):
        run_ctf_autopilot(case, scope_path=scope)


def test_autopilot_runs_only_discovered_read_only_profiles(tmp_path: Path, monkeypatch):
    case, scope = _case_with_plan(tmp_path)
    calls = []

    def fake_execute_profile(**kwargs):
        profile = kwargs["profile"]
        calls.append((profile, kwargs.get("target_override")))
        evidence_dir = case / "evidence"
        name = f"fake-{len(calls)}.txt"
        output = NMAP_XML if profile == "nmap-top1000" else f"{profile} output"
        (evidence_dir / name).write_text(output, encoding="utf-8")
        evidence, _ = add_evidence(case, name, f"{profile} test output")
        return {
            "profile": profile,
            "exit_code": 0,
            "output": output,
            "evidence": evidence,
        }

    monkeypatch.setattr("nighthawk.autopilot.execute_profile", fake_execute_profile)
    result = run_ctf_autopilot(
        case,
        scope_path=scope,
        runner="ssh",
        ssh_host="kali-lab",
        confirm_authorized_ctf=True,
    )

    assert [item[0] for item in calls] == [
        "nmap-top1000", "smb-anonymous", "ldap-rootdse", "http-headers", "whatweb"
    ]
    assert calls[-2][1] == "http://192.0.2.10:80/"
    assert len(result["open_ports"]) == 3
    assert result["actions_completed"] == 5

    _, data = load_case(case)
    statuses = {task["phase"]: task["status"] for task in data["tasks"]}
    assert statuses["scope"] == "completed"
    assert statuses["discovery"] == "completed"
    assert statuses["enumeration"] == "completed"
    assert statuses["web"] == "completed"
    assert any(task["phase"] == "hypotheses" for task in ready_tasks(data))


def test_autopilot_refuses_target_outside_scope(tmp_path: Path, monkeypatch):
    case, scope = _case_with_plan(tmp_path)
    scope.write_text("targets:\n  - id: other\n    hosts:\n      - '192.0.2.11'\n", encoding="utf-8")
    monkeypatch.setattr(
        "nighthawk.autopilot.execute_profile",
        lambda **kwargs: pytest.fail("Runner must not be called for an out-of-scope target"),
    )
    with pytest.raises(AutopilotError, match="not in the local scope"):
        run_ctf_autopilot(case, scope_path=scope, confirm_authorized_ctf=True)


def test_autopilot_caps_web_enumeration_at_three_ports(tmp_path: Path, monkeypatch):
    case, scope = _case_with_plan(tmp_path)
    calls = []
    multi_port_xml = NMAP_XML.replace(
        "</ports>",
        '<port protocol="tcp" portid="443"><state state="open"/><service name="https"/></port>'
        '<port protocol="tcp" portid="8080"><state state="open"/><service name="http-proxy"/></port>'
        '<port protocol="tcp" portid="8443"><state state="open"/><service name="https-alt"/></port>'
        "</ports>",
    )

    def fake_execute_profile(**kwargs):
        profile = kwargs["profile"]
        calls.append(profile)
        name = f"fake-{len(calls)}.txt"
        output = multi_port_xml if profile == "nmap-top1000" else f"{profile} output"
        (case / "evidence" / name).write_text(output, encoding="utf-8")
        evidence, _ = add_evidence(case, name, f"{profile} test output")
        return {"profile": profile, "exit_code": 0, "output": output, "evidence": evidence}

    monkeypatch.setattr("nighthawk.autopilot.execute_profile", fake_execute_profile)
    result = run_ctf_autopilot(
        case, scope_path=scope, confirm_authorized_ctf=True, max_web_ports=3
    )
    assert len([item for item in result["results"] if item["phase"] == "web"]) == 6
    assert result["actions_completed"] == 9
