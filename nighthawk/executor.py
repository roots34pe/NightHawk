from __future__ import annotations

import re
import shlex
import subprocess
import tempfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from nighthawk.engine import add_evidence, load_case, register_action, update_action
from nighthawk.scope import ScopeError, is_in_scope, load_scope


@dataclass(frozen=True)
class ToolProfile:
    name: str
    executable: str
    description: str
    output_format: str


PROFILES = {
    "nmap-top1000": ToolProfile(
        name="nmap-top1000",
        executable="nmap",
        description="TCP connect scan of the top 1000 ports with version detection",
        output_format="xml",
    ),
    "http-headers": ToolProfile(
        name="http-headers",
        executable="curl",
        description="Fetch HTTP response headers only",
        output_format="text",
    ),
    "whatweb": ToolProfile(
        name="whatweb",
        executable="whatweb",
        description="Identify web technologies using WhatWeb",
        output_format="text",
    ),
    "smb-anonymous": ToolProfile(
        name="smb-anonymous",
        executable="smbclient",
        description="Read-only anonymous SMB share listing attempt",
        output_format="text",
    ),
    "ldap-rootdse": ToolProfile(
        name="ldap-rootdse",
        executable="ldapsearch",
        description="Unauthenticated LDAP RootDSE query",
        output_format="text",
    ),
}
HOST_RE = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?$")
SSH_ALIAS_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
SSH_USER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,31}$")
OUTPUT_LIMIT = 1024 * 1024


class ExecutionError(RuntimeError):
    """Raised when a controlled tool invocation cannot be completed."""


def _profile_arguments(profile: str, target: str):
    if profile not in PROFILES:
        raise ExecutionError(f"Unknown profile. Available profiles: {', '.join(PROFILES)}")
    spec = PROFILES[profile]

    if profile == "nmap-top1000":
        if not HOST_RE.fullmatch(target):
            raise ExecutionError("Nmap target must be a single IP address or hostname.")
        args = [
            "-sT", "-Pn", "-n", "-sV", "--top-ports", "1000",
            "--max-retries", "2", "--host-timeout", "10m", "-oX", "-", target,
        ]
        return spec, args, target

    if profile in {"smb-anonymous", "ldap-rootdse"}:
        if not HOST_RE.fullmatch(target):
            raise ExecutionError("Target must be a single IP address or hostname.")
        if profile == "smb-anonymous":
            args = ["-L", f"//{target}", "-N"]
        else:
            args = ["-x", "-H", f"ldap://{target}", "-s", "base", "-b", ""]
        return spec, args, target

    url = target if "://" in target else f"http://{target}"
    try:
        parsed = urlsplit(url)
        port = parsed.port
    except ValueError as exc:
        raise ExecutionError("Web target URL has an invalid port or authority.") from exc
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.fragment
    ):
        raise ExecutionError("Web target must be an http(s) URL or hostname without embedded credentials.")
    if not HOST_RE.fullmatch(parsed.hostname):
        raise ExecutionError("Web target hostname is invalid.")
    if port is not None and not (1 <= port <= 65535):
        raise ExecutionError("Web target port is invalid.")

    if profile == "http-headers":
        args = [
            "--silent", "--show-error", "--head", "--max-time", "20",
            "--max-redirs", "3", "--proto", "=http,https", "--", url,
        ]
    else:
        args = ["--aggression=1", "--follow-redirect=never", "--color=never", "--no-errors", url]
    return spec, args, parsed.hostname


def _build_argv(
    runner: str,
    profile: ToolProfile,
    arguments: list[str],
    ssh_host: str | None,
    docker_image: str | None,
    ssh_user: str | None = None,
) -> list[str]:
    if runner == "ssh":
        if not ssh_host or not SSH_ALIAS_RE.fullmatch(ssh_host):
            raise ExecutionError("SSH runner requires a safe SSH config alias via --ssh-host.")
        if ssh_user is not None and not SSH_USER_RE.fullmatch(ssh_user):
            raise ExecutionError("SSH username must be a simple account name.")
        remote_command = shlex.join([profile.executable, *arguments])
        argv = [
            "ssh", "-T",
            "-o", "BatchMode=yes",
            "-o", "StrictHostKeyChecking=yes",
            "-o", "ConnectTimeout=10",
            "-o", "ServerAliveInterval=15",
            "-o", "ServerAliveCountMax=2",
        ]
        if ssh_user is not None:
            argv.extend(["-l", ssh_user])
        argv.extend([ssh_host, remote_command])
        return argv

    if runner == "docker":
        image = docker_image or "nighthawk-kali:local"
        if image != "nighthawk-kali:local":
            raise ExecutionError("Only the locally built nighthawk-kali:local image is permitted.")
        return [
            "docker", "run", "--rm",
            "--network", "host",
            "--read-only",
            "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m",
            "--cap-drop=ALL",
            "--security-opt", "no-new-privileges",
            "--pids-limit", "128",
            "--memory", "768m",
            "--cpus", "1.0",
            image, profile.executable, *arguments,
        ]
    raise ExecutionError("Runner must be ssh or docker.")


def _redact_output(profile: str, output: str) -> str:
    if profile != "http-headers":
        return output
    sensitive = {"set-cookie", "authorization", "proxy-authorization"}
    result = []
    for line in output.splitlines():
        if ":" in line:
            name, _ = line.split(":", 1)
            if name.strip().lower() in sensitive:
                result.append(f"{name}: [redacted]")
                continue
        result.append(line)
    return "\n".join(result) + ("\n" if output.endswith("\n") else "")


def execute_profile(
    case_dir: str | Path,
    scope_path: str | Path,
    profile: str,
    runner: str,
    task_id: str,
    approved: bool,
    ssh_host: str | None = None,
    docker_image: str | None = None,
    timeout_seconds: int = 300,
    refresh: bool = False,
    target_override: str | None = None,
    ssh_user: str | None = None,
) -> dict[str, object]:
    if not approved:
        raise ExecutionError("Execution is disabled unless --approve is supplied for this invocation.")
    if not 5 <= timeout_seconds <= 1800:
        raise ExecutionError("Timeout must be between 5 and 1800 seconds.")

    _, case_data = load_case(case_dir)
    task = next((item for item in case_data["tasks"] if item["id"] == task_id), None)
    if task is None:
        raise ExecutionError(f"Unknown task ID: {task_id}")
    if task["status"] != "in_progress" or not task["requires_approval"]:
        raise ExecutionError(
            "The task must be in_progress and marked approval-required before execution."
        )
    task_by_id = {item["id"]: item for item in case_data["tasks"]}
    if any(task_by_id[dep]["status"] not in {"completed", "skipped"} for dep in task["depends_on"]):
        raise ExecutionError("Complete or skip task dependencies before running this profile.")

    effective_target = target_override or case_data["target"]
    spec, arguments, scope_target = _profile_arguments(profile, effective_target)
    case_target = str(case_data["target"]).strip().lower().rstrip(".")
    if scope_target.strip().lower().rstrip(".") != case_target:
        raise ExecutionError("Target override must refer to the exact case target; cross-host redirects/pivots are not allowed.")
    try:
        entries = load_scope(scope_path)
    except ScopeError as exc:
        raise ExecutionError(f"Cannot load authorized target scope: {exc}") from exc
    if not is_in_scope(scope_target, entries):
        raise ExecutionError(f"Target is not present in the local scope allow-list: {scope_target}")

    argv = _build_argv(runner, spec, arguments, ssh_host, docker_image, ssh_user)
    fingerprint_parameters = {
        "profile": profile,
        "runner": runner,
        "ssh_host": ssh_host or "",
        "ssh_user": ssh_user or "",
        "docker_image": docker_image or "",
        "timeout": str(timeout_seconds),
        "profile_version": "1",
        "target_override": effective_target,
    }
    action, created = register_action(
        case_dir,
        tool=f"{runner}-{profile}",
        purpose=spec.description,
        parameters=fingerprint_parameters,
    )
    if not created and not refresh:
        raise ExecutionError(
            "This action fingerprint already exists. Inspect the previous result; "
            "use --refresh only when a repeat is justified."
        )
    update_action(case_dir, action["fingerprint"], "planned")

    try:
        with tempfile.TemporaryFile() as output_stream:
            completed = subprocess.run(
                argv,
                stdin=subprocess.DEVNULL,
                stdout=output_stream,
                stderr=subprocess.STDOUT,
                text=False,
                timeout=timeout_seconds,
                check=False,
                shell=False,
            )
            output_stream.seek(0)
            raw = output_stream.read(OUTPUT_LIMIT + 1)
    except FileNotFoundError as exc:
        update_action(case_dir, action["fingerprint"], "failed", "Runner executable not found.")
        raise ExecutionError(f"Required local executable is missing: {argv[0]}") from exc
    except subprocess.TimeoutExpired as exc:
        update_action(case_dir, action["fingerprint"], "failed", "Execution timed out.")
        raise ExecutionError(f"Execution timed out after {timeout_seconds}s.") from exc

    truncated = len(raw) > OUTPUT_LIMIT
    raw = raw[:OUTPUT_LIMIT]
    output = _redact_output(profile, raw.decode("utf-8", errors="replace"))
    stamp = datetime.now(timezone.utc)
    filename = f"{stamp.strftime('%Y%m%dT%H%M%S%fZ')}-{profile}-{runner}.txt"
    case_path = Path(case_dir).expanduser().resolve()
    evidence_dir = case_path / "evidence"
    evidence_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    output_path = evidence_dir / filename
    output_path.write_text(output, encoding="utf-8", errors="replace")
    try:
        output_path.chmod(0o600)
    except OSError:
        pass

    evidence, _ = add_evidence(case_dir, filename, f"{profile} output")
    status = "completed" if completed.returncode == 0 else "failed"
    summary = (
        f"exit={completed.returncode}; evidence={evidence['id']}; "
        f"bytes={len(raw)}; truncated={str(truncated).lower()}"
    )
    update_action(case_dir, action["fingerprint"], status, summary)
    return {
        "profile": profile,
        "runner": runner,
        "task_id": task_id,
        "target": effective_target,
        "exit_code": completed.returncode,
        "output": output,
        "output_truncated": truncated,
        "evidence": evidence,
        "action_fingerprint": action["fingerprint"],
    }
