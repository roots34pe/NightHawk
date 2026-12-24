import pytest

from nighthawk.engine import add_htb_plan, create_case
from nighthawk.executor import ExecutionError, _build_argv, _profile_arguments, _redact_output, execute_profile, PROFILES


def test_nmap_profile_builds_connect_scan():
    spec, args, scope_target = _profile_arguments("nmap-top1000", "10.10.11.23")
    assert spec.executable == "nmap"
    assert "-sT" in args
    assert "-oX" in args
    assert scope_target == "10.10.11.23"


def test_web_profile_rejects_embedded_credentials():
    with pytest.raises(ExecutionError):
        _profile_arguments("http-headers", "https://user:pass@example.lab/")


def test_ssh_runner_uses_fixed_executable_and_safe_host_alias():
    spec, args, _ = _profile_arguments("http-headers", "example.lab")
    argv = _build_argv("ssh", spec, args, "kali-lab", None)
    assert argv[0] == "ssh"
    assert argv[-2] == "kali-lab"
    with pytest.raises(ExecutionError):
        _build_argv("ssh", spec, args, "--bad-host", None)


def test_ssh_runner_accepts_direct_kali_ip_and_explicit_user():
    spec, args, _ = _profile_arguments("nmap-top1000", "192.0.2.10")
    argv = _build_argv("ssh", spec, args, "192.0.2.20", None, "kali")
    assert argv[argv.index("-l") + 1] == "kali"
    assert argv[-2] == "192.0.2.20"
    assert argv[-1].startswith("nmap ")

    with pytest.raises(ExecutionError, match="username"):
        _build_argv("ssh", spec, args, "192.0.2.20", None, "-oProxyCommand=bad")


def test_docker_runner_is_hardened_and_pinned_to_local_image():
    spec, args, _ = _profile_arguments("nmap-top1000", "192.0.2.10")
    argv = _build_argv("docker", spec, args, None, "nighthawk-kali:local")
    assert "--read-only" in argv
    assert "--cap-drop=ALL" in argv
    with pytest.raises(ExecutionError):
        _build_argv("docker", spec, args, None, "untrusted/image:latest")


def test_sensitive_http_headers_are_redacted_before_storage():
    output = "HTTP/1.1 200 OK\r\nSet-Cookie: sid=secret\r\nServer: nginx\r\n"
    redacted = _redact_output("http-headers", output)
    assert "sid=secret" not in redacted
    assert "[redacted]" in redacted
    assert "nginx" in redacted


def test_ad_profiles_are_read_only_queries():
    _, smb_args, smb_host = _profile_arguments("smb-anonymous", "192.0.2.10")
    _, ldap_args, ldap_host = _profile_arguments("ldap-rootdse", "192.0.2.10")
    assert smb_host == ldap_host == "192.0.2.10"
    assert "-N" in smb_args
    assert "-x" in ldap_args


def test_execution_requires_explicit_approval(tmp_path):
    case = create_case("approval-test", "192.0.2.10", tmp_path / "runs")
    with pytest.raises(ExecutionError, match="--approve"):
        execute_profile(case, "unused.yaml", "nmap-top1000", "ssh", "T001", False)


def test_execution_requires_approved_in_progress_task(tmp_path):
    case = create_case("task-test", "192.0.2.10", tmp_path / "runs")
    tasks = add_htb_plan(case)
    with pytest.raises(ExecutionError, match="in_progress"):
        execute_profile(case, "unused.yaml", "nmap-top1000", "ssh", tasks[1]["id"], True, "kali-lab")


def test_only_known_profiles_exist():
    assert set(PROFILES) == {
        "nmap-top1000", "http-headers", "whatweb", "smb-anonymous", "ldap-rootdse"
    }
    with pytest.raises(ExecutionError):
        _profile_arguments("shell", "10.0.0.1")


def test_web_target_override_cannot_change_case_host(tmp_path):
    from nighthawk.engine import update_task

    case = create_case("override-test", "192.0.2.10", tmp_path / "runs")
    tasks = add_htb_plan(case)
    update_task(case, tasks[0]["id"], "in_progress")
    update_task(case, tasks[0]["id"], "completed")
    update_task(case, tasks[1]["id"], "in_progress")

    scope = tmp_path / "scope.yaml"
    scope.write_text(
        "targets:\n  - id: test\n    hosts:\n      - '192.0.2.10'\n",
        encoding="utf-8",
    )

    with pytest.raises(ExecutionError, match="exact case target"):
        execute_profile(
            case,
            scope,
            "http-headers",
            "ssh",
            tasks[1]["id"],
            True,
            ssh_host="kali-lab",
            target_override="http://192.0.2.11:80/",
        )
