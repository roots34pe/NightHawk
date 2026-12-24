from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import shlex
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from nighthawk.engine import add_evidence, load_case, register_action, update_action
from nighthawk.scope import ScopeError, is_in_scope, load_scope


KALI_USER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,31}$")
TARGET_USER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,31}$")
HOST_RE = re.compile(
    r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?$"
)
OUTPUT_LIMIT = 4096


class FlagCollectionError(RuntimeError):
    """Raised when flag collection cannot safely be started."""


def _validate_ipv4(value: str) -> str:
    try:
        return str(ipaddress.IPv4Address(value))
    except ipaddress.AddressValueError as exc:
        raise FlagCollectionError("Kali IP must be a valid IPv4 address.") from exc


def _target_host(value: str) -> str:
    value = value.strip()
    try:
        return str(ipaddress.IPv4Address(value))
    except ipaddress.AddressValueError:
        if not HOST_RE.fullmatch(value):
            raise FlagCollectionError("The case target must be a valid IPv4 address or hostname.")
        return value


def _ssh_argv(
    kali_ip: str,
    kali_user: str,
    target: str,
    target_user: str,
    remote_path: str,
    use_sudo: bool,
) -> list[str]:
    read_command = ["cat", "--", remote_path]
    if use_sudo:
        read_command = ["sudo", "-n", "cat", "--", remote_path]

    target_ssh = [
        "ssh", "-T",
        "-o", "BatchMode=yes",
        "-o", "StrictHostKeyChecking=yes",
        "-o", "ConnectTimeout=10",
        "-o", "ServerAliveInterval=15",
        "-o", "ServerAliveCountMax=2",
        "-o", "LogLevel=ERROR",
        "-l", target_user,
        target,
        shlex.join(read_command),
    ]
    return [
        "ssh", "-T",
        "-o", "BatchMode=yes",
        "-o", "StrictHostKeyChecking=yes",
        "-o", "ConnectTimeout=10",
        "-o", "ServerAliveInterval=15",
        "-o", "ServerAliveCountMax=2",
        "-l", kali_user,
        kali_ip,
        shlex.join(target_ssh),
    ]


def _read_flag(
    *,
    kali_ip: str,
    kali_user: str,
    target: str,
    target_user: str,
    remote_path: str,
    timeout_seconds: int,
    use_sudo: bool,
) -> dict[str, Any]:
    argv = _ssh_argv(
        kali_ip, kali_user, target, target_user, remote_path, use_sudo
    )
    try:
        completed = subprocess.run(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout_seconds,
            check=False,
            shell=False,
        )
    except FileNotFoundError:
        return {"status": "unavailable", "reason": "Local OpenSSH client was not found."}
    except subprocess.TimeoutExpired:
        return {"status": "timeout", "reason": f"SSH read timed out after {timeout_seconds}s."}

    if len(completed.stdout) > OUTPUT_LIMIT:
        return {"status": "invalid_content", "reason": "Flag file output exceeded the size limit."}
    if completed.returncode != 0:
        detail = completed.stderr.decode("utf-8", errors="replace").strip()
        return {
            "status": "unavailable",
            "reason": detail[:240] or f"SSH command exited with status {completed.returncode}.",
        }

    try:
        value = completed.stdout.decode("utf-8").strip()
    except UnicodeDecodeError:
        return {"status": "invalid_content", "reason": "Flag file was not valid UTF-8."}

    if not value or len(value) > 256 or not value.isprintable():
        return {
            "status": "invalid_content",
            "reason": "Flag file must contain one non-empty printable value of at most 256 characters.",
        }

    return {
        "status": "collected",
        "value": value,
        "sha256": hashlib.sha256(value.encode("utf-8")).hexdigest(),
    }


def collect_flags(
    case_dir: str | Path,
    scope_path: str | Path,
    kali_ip: str,
    target_user: str,
    kali_user: str = "kali",
    timeout_seconds: int = 30,
    root_via_sudo: bool = False,
    refresh: bool = False,
) -> dict[str, Any]:
    """Read standard HTB flags through preconfigured, key-based SSH access only."""
    kali = _validate_ipv4(kali_ip)
    if not KALI_USER_RE.fullmatch(kali_user):
        raise FlagCollectionError("Kali SSH username must be a simple Unix account name.")
    if not TARGET_USER_RE.fullmatch(target_user):
        raise FlagCollectionError("Target SSH username must be a simple Unix account name.")
    if not 5 <= timeout_seconds <= 1800:
        raise FlagCollectionError("Timeout must be between 5 and 1800 seconds.")

    state_file, case_data = load_case(case_dir)
    case_path = state_file.parent
    target = _target_host(str(case_data["target"]))
    try:
        scope_entries = load_scope(scope_path)
    except ScopeError as exc:
        raise FlagCollectionError(f"Cannot load target scope: {exc}") from exc
    if not is_in_scope(target, scope_entries):
        raise FlagCollectionError(f"Case target is not present in the scope allow-list: {target}")

    action, created = register_action(
        case_path,
        tool="ssh-flag-collector",
        purpose="Read the standard user.txt and root.txt files over preconfigured target SSH access.",
        parameters={
            "kali_ip": kali,
            "kali_user": kali_user,
            "target_user": target_user,
            "root_via_sudo": str(bool(root_via_sudo)).lower(),
            "user_path": f"/home/{target_user}/user.txt",
            "root_path": "/root/root.txt",
        },
    )
    if not created and not refresh:
        raise FlagCollectionError(
            "This flag-collection action is already recorded. Inspect the case evidence; "
            "use --refresh only when a repeat read is justified."
        )
    update_action(case_path, action["fingerprint"], "planned")

    user_flag = _read_flag(
        kali_ip=kali, kali_user=kali_user, target=target,
        target_user=target_user, remote_path=f"/home/{target_user}/user.txt",
        timeout_seconds=timeout_seconds, use_sudo=False,
    )
    root_flag = _read_flag(
        kali_ip=kali, kali_user=kali_user, target=target,
        target_user=target_user, remote_path="/root/root.txt",
        timeout_seconds=timeout_seconds, use_sudo=root_via_sudo,
    )

    collected = sum(item["status"] == "collected" for item in (user_flag, root_flag))
    status = "complete" if collected == 2 else "partial" if collected else "failed"
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    evidence_name = f"{stamp}-flag-collection.json"
    metadata = {
        "target": target,
        "kali_ip": kali,
        "kali_user": kali_user,
        "target_user": target_user,
        "root_via_sudo": bool(root_via_sudo),
        "collected_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "status": status,
        "user_flag": {"status": user_flag["status"], "sha256": user_flag.get("sha256")},
        "root_flag": {"status": root_flag["status"], "sha256": root_flag.get("sha256")},
        "note": "Flag values are intentionally excluded from this evidence file.",
    }
    evidence_dir = case_path / "evidence"
    evidence_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    metadata_path = evidence_dir / evidence_name
    metadata_path.write_text(
        json.dumps(metadata, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    try:
        metadata_path.chmod(0o600)
    except OSError:
        pass

    evidence, _ = add_evidence(case_path, evidence_name, "Flag collection metadata (values excluded)")
    update_action(
        case_path,
        action["fingerprint"],
        "completed" if status == "complete" else "failed",
        f"status={status}; collected={collected}/2; evidence={evidence['id']}",
    )

    return {
        "status": status,
        "target": target,
        "user_flag": user_flag,
        "root_flag": root_flag,
        "evidence": evidence,
        "flag_values_saved_to_case": False,
    }
