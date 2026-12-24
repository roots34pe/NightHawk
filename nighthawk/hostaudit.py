from __future__ import annotations

import base64
import hashlib
import ipaddress
import re
import shlex
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from nighthawk.engine import add_evidence, add_memory, load_case, register_action, update_action
from nighthawk.scope import ScopeError, is_in_scope, load_scope

ACCOUNT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,31}$")
HOST_RE = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?$")
OUTPUT_LIMIT = 96 * 1024

LINUX_AUDIT_SCRIPT = r"""
printf '\n### Identity\n'; id
printf '\n### Operating system\n'; uname -a
if [ -r /etc/os-release ]; then sed -n '1,24p' /etc/os-release; fi
printf '\n### Sudo policy (non-interactive only)\n'; sudo -n -l 2>&1
printf '\n### SUID inventory (standard binary directories)\n'
find /usr/bin /usr/sbin /bin /sbin -xdev -type f -perm -4000 -printf '%m %u:%g %p\n' 2>/dev/null | head -n 120
printf '\n### Linux capabilities (standard binary directories)\n'
if command -v getcap >/dev/null 2>&1; then getcap -r /usr/bin /usr/sbin /bin /sbin 2>/dev/null | head -n 120; else echo 'getcap unavailable'; fi
printf '\n### Writable scheduled-task and application paths\n'
find /etc/cron.d /etc/cron.daily /etc/cron.hourly /usr/local/bin /opt -maxdepth 2 -type f -writable -printf '%m %u:%g %p\n' 2>/dev/null | head -n 120
printf '\n### Systemd timers\n'
if command -v systemctl >/dev/null 2>&1; then systemctl list-timers --all --no-pager 2>/dev/null | head -n 50; else echo 'systemctl unavailable'; fi
"""

WINDOWS_AUDIT_SCRIPT = r"""
$ErrorActionPreference = 'Continue'
Write-Output '### Identity and token privileges'
whoami /all
Write-Output '### Operating system'
Get-CimInstance Win32_OperatingSystem | Select-Object Caption,Version,BuildNumber,OSArchitecture | Format-List
Write-Output '### Service inventory (first 100)'
Get-CimInstance Win32_Service | Select-Object -First 100 Name,StartName,StartMode,State,PathName | Format-List
Write-Output '### Scheduled task inventory (first 60)'
if (Get-Command Get-ScheduledTask -ErrorAction SilentlyContinue) {
  Get-ScheduledTask | Select-Object -First 60 TaskName,TaskPath,State | Format-Table -AutoSize
} else { Write-Output 'Get-ScheduledTask unavailable' }
Write-Output '### AlwaysInstallElevated policy (HKLM)'
reg.exe query 'HKLM\Software\Policies\Microsoft\Windows\Installer' /v AlwaysInstallElevated
Write-Output '### AlwaysInstallElevated policy (HKCU)'
reg.exe query 'HKCU\Software\Policies\Microsoft\Windows\Installer' /v AlwaysInstallElevated
Write-Output '### Local Administrators membership'
if (Get-Command Get-LocalGroupMember -ErrorAction SilentlyContinue) {
  Get-LocalGroupMember -Group Administrators | Select-Object -First 80 Name,ObjectClass,PrincipalSource | Format-Table -AutoSize
} else { Write-Output 'Get-LocalGroupMember unavailable' }
"""


class HostAuditError(RuntimeError):
    """Raised when a read-only host audit cannot safely run."""


def _validate_kali_ip(value: str) -> str:
    try:
        return str(ipaddress.IPv4Address(value))
    except ipaddress.AddressValueError as exc:
        raise HostAuditError("Kali IP must be a valid IPv4 address.") from exc


def _target_host(value: str) -> str:
    value = value.strip()
    try:
        return str(ipaddress.IPv4Address(value))
    except ipaddress.AddressValueError:
        if not HOST_RE.fullmatch(value):
            raise HostAuditError("Case target must be a valid IPv4 address or hostname.")
        return value


def _build_ssh_argv(kali_ip: str, kali_user: str, target: str, target_user: str, os_family: str) -> list[str]:
    if os_family == "linux":
        remote = ["sh", "-lc", LINUX_AUDIT_SCRIPT]
    else:
        encoded = base64.b64encode(WINDOWS_AUDIT_SCRIPT.encode("utf-16le")).decode("ascii")
        remote = ["powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded]
    target_ssh = [
        "ssh", "-T", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
        "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=15",
        "-o", "ServerAliveCountMax=2", "-o", "LogLevel=ERROR",
        "-l", target_user, target, shlex.join(remote),
    ]
    return [
        "ssh", "-T", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
        "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=15",
        "-o", "ServerAliveCountMax=2", "-l", kali_user, kali_ip, shlex.join(target_ssh),
    ]


def _linux_findings(output: str) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []

    def add(key: str, title: str, detail: str, severity: str = "review") -> None:
        findings.append({"key": key, "title": title, "detail": detail[:500], "severity": severity})

    if re.search(r"\buid=0\(root\)", output):
        add("linux.already-root", "Session already has UID 0", "The SSH session reports root identity.")
    sudo = [line.strip() for line in output.splitlines() if "NOPASSWD" in line.upper()]
    if sudo:
        add("linux.sudo-nopasswd", "Passwordless sudo rules detected", "; ".join(sudo[:8]))
    suid_section = output.split("### SUID inventory", 1)[-1].split("### Linux capabilities", 1)[0]
    suid = [line.strip() for line in suid_section.splitlines() if re.search(r"/(?:usr/)?(?:s?bin)/|/opt/|/usr/local/", line)]
    if suid:
        add("linux.suid-inventory", "SUID binaries found", "; ".join(suid[:20]))
    cap_section = output.split("### Linux capabilities", 1)[-1].split("### Writable scheduled", 1)[0]
    caps = [line.strip() for line in cap_section.splitlines() if re.search(r"cap_(setuid|dac_override|sys_admin|sys_ptrace|dac_read_search)", line, re.I)]
    if caps:
        add("linux.capabilities", "High-impact Linux capabilities found", "; ".join(caps[:12]))
    writable_section = output.split("### Writable scheduled-task", 1)[-1].split("### Systemd timers", 1)[0]
    writable = [line.strip() for line in writable_section.splitlines() if line.strip().startswith(("600 ", "640 ", "644 ", "700 ", "750 ", "755 ", "775 ", "777 "))]
    if writable:
        add("linux.writable-paths", "Writable scheduled-task or application files found", "; ".join(writable[:16]))
    if not findings:
        add("linux.no-obvious-indicator", "No high-signal indicators detected", "Review the full evidence; absence of findings is not proof of security.", "info")
    return findings


def _windows_findings(output: str) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []

    def add(key: str, title: str, detail: str, severity: str = "review") -> None:
        findings.append({"key": key, "title": title, "detail": detail[:500], "severity": severity})

    privileges = (
        "SeImpersonatePrivilege", "SeAssignPrimaryTokenPrivilege", "SeDebugPrivilege",
        "SeBackupPrivilege", "SeRestorePrivilege", "SeTakeOwnershipPrivilege",
        "SeLoadDriverPrivilege", "SeTcbPrivilege",
    )
    for name in privileges:
        match = re.search(rf"^.*{re.escape(name)}.*Enabled.*$", output, re.I | re.M)
        if match:
            add(f"windows.privilege.{name}", f"{name} is enabled", match.group(0).strip())
    elevated = [line.strip() for line in output.splitlines() if "AlwaysInstallElevated" in line and re.search(r"0x1\b", line, re.I)]
    if elevated:
        add("windows.always-install-elevated", "AlwaysInstallElevated policy has value 1", "; ".join(elevated))
    service_paths = [
        line.strip() for line in output.splitlines()
        if re.search(r"^\s*PathName\s*:\s*.*Program Files", line, re.I)
        and not re.search(r"^\s*PathName\s*:\s*['\"]", line)
    ]
    if service_paths:
        add("windows.unquoted-service-path-review", "Potential unquoted service paths need review", "; ".join(service_paths[:12]))
    if not findings:
        add("windows.no-obvious-indicator", "No high-signal indicators detected", "Review the full evidence; absence of findings is not proof of security.", "info")
    return findings


def run_host_audit(
    case_dir: str | Path, scope_path: str | Path, kali_ip: str, target_user: str,
    os_family: str, kali_user: str = "kali", timeout_seconds: int = 90,
    approved: bool = False, refresh: bool = False,
) -> dict[str, Any]:
    """Run fixed, read-only OS inventory through preconfigured SSH access."""
    if not approved:
        raise HostAuditError("Host audit requires --approve for this invocation.")
    if os_family not in {"linux", "windows"}:
        raise HostAuditError("OS family must be linux or windows.")
    kali = _validate_kali_ip(kali_ip)
    if not ACCOUNT_RE.fullmatch(kali_user) or not ACCOUNT_RE.fullmatch(target_user):
        raise HostAuditError("SSH usernames must be simple account names.")
    if not 10 <= timeout_seconds <= 600:
        raise HostAuditError("Timeout must be between 10 and 600 seconds.")
    state_file, case_data = load_case(case_dir)
    case_path = state_file.parent
    target = _target_host(str(case_data["target"]))
    try:
        scope_entries = load_scope(scope_path)
    except ScopeError as exc:
        raise HostAuditError(f"Cannot load target scope: {exc}") from exc
    if not is_in_scope(target, scope_entries):
        raise HostAuditError(f"OUT OF SCOPE: {target}. No SSH request was sent.")

    action, created = register_action(
        case_path, tool=f"ssh-{os_family}-host-audit",
        purpose=f"Run fixed read-only {os_family} host inventory through preconfigured SSH access.",
        parameters={"kali_ip": kali, "kali_user": kali_user, "target_user": target_user,
                    "os_family": os_family, "timeout": str(timeout_seconds), "profile_version": "1"},
    )
    if not created and not refresh:
        raise HostAuditError("This audit action is already recorded; use --refresh for a justified repeat.")
    update_action(case_path, action["fingerprint"], "planned")
    argv = _build_ssh_argv(kali, kali_user, target, target_user, os_family)
    try:
        completed = subprocess.run(
            argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, timeout=timeout_seconds, check=False, shell=False,
        )
    except FileNotFoundError as exc:
        update_action(case_path, action["fingerprint"], "failed", "Local OpenSSH client not found.")
        raise HostAuditError("Local OpenSSH client was not found.") from exc
    except subprocess.TimeoutExpired as exc:
        update_action(case_path, action["fingerprint"], "failed", f"Timed out after {timeout_seconds}s.")
        raise HostAuditError(f"Host audit timed out after {timeout_seconds}s.") from exc

    raw = completed.stdout[:OUTPUT_LIMIT]
    truncated = len(completed.stdout) > OUTPUT_LIMIT
    output = raw.decode("utf-8", errors="replace")
    findings = _linux_findings(output) if os_family == "linux" else _windows_findings(output)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    evidence_name = f"{stamp}-{os_family}-host-audit.txt"
    evidence_dir = case_path / "evidence"
    evidence_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    evidence_path = evidence_dir / evidence_name
    evidence_path.write_text(output, encoding="utf-8")
    try:
        evidence_path.chmod(0o600)
    except OSError:
        pass
    evidence, _ = add_evidence(case_path, evidence_name, f"{os_family.title()} read-only host audit")
    for finding in findings:
        add_memory(
            case_path, "finding" if finding["severity"] != "info" else "fact",
            f"{finding['title']}: {finding['detail']}",
            source=f"Host audit evidence {evidence['id']}",
            confidence="medium" if finding["severity"] != "info" else "low",
            evidence_ids=[evidence["id"]],
        )
    status = "completed" if completed.returncode == 0 else "failed"
    update_action(case_path, action["fingerprint"], status,
                  f"exit={completed.returncode}; evidence={evidence['id']}; findings={len(findings)}; truncated={str(truncated).lower()}")
    return {
        "status": status, "os_family": os_family, "target": target,
        "evidence": evidence, "findings": findings, "output_preview": output[:5000],
        "output_truncated": truncated,
        "note": "Read-only inventory only. Findings are leads for human review, not proof of exploitability.",
    }
