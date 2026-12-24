from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from nighthawk.autopilot import run_ctf_autopilot
from nighthawk.engine import add_htb_plan, create_case
from nighthawk.report import write_report


SSH_USER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,31}$")


class QuickstartError(RuntimeError):
    """Raised when the one-command Kali quickstart cannot finish."""


def _ipv4(value: str, label: str) -> str:
    try:
        return str(ipaddress.IPv4Address(value))
    except ipaddress.AddressValueError as exc:
        raise QuickstartError(f"{label} must be a valid IPv4 address: {value}") from exc


def run_quickstart(
    kali_ip: str,
    target_ip: str,
    root: str | Path = "runs",
    ssh_user: str = "kali",
    timeout_seconds: int = 300,
) -> dict[str, Any]:
    """Create a one-target case and run NIGHTHAWK's current Kali recon autopilot."""
    kali = _ipv4(kali_ip, "Kali IP")
    target = _ipv4(target_ip, "Target IP")
    if kali == target:
        raise QuickstartError("Kali IP and target IP must be different addresses.")
    if not SSH_USER_RE.fullmatch(ssh_user):
        raise QuickstartError("SSH username must be a simple Unix account name.")
    if not 30 <= timeout_seconds <= 1800:
        raise QuickstartError("Timeout must be between 30 and 1800 seconds.")

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    case_id = f"htb-{target.replace('.', '-')}-{stamp}"
    case_dir = create_case(case_id, target, root)
    scope_path = case_dir / "scope.yaml"
    scope_path.write_text(
        "targets:\n"
        "  - id: quickstart-single-target\n"
        "    description: Exact target supplied to the NIGHTHAWK quickstart command.\n"
        "    hosts:\n"
        f'      - "{target}"\n',
        encoding="utf-8",
    )
    try:
        scope_path.chmod(0o600)
    except OSError:
        pass

    add_htb_plan(case_dir)
    try:
        reconnaissance = run_ctf_autopilot(
            case_dir=case_dir,
            scope_path=scope_path,
            runner="ssh",
            ssh_host=kali,
            ssh_user=ssh_user,
            timeout_seconds=timeout_seconds,
            confirm_authorized_ctf=True,
        )
    except Exception as exc:
        try:
            report_path = write_report(case_dir)
        except Exception:
            report_path = case_dir / "report.md"
        raise QuickstartError(
            f"Quickstart stopped: {exc}. Case data is preserved at {case_dir}; "
            f"report path: {report_path}"
        ) from exc

    report_path = write_report(case_dir)
    return {
        "status": "reconnaissance_completed",
        "case_id": case_id,
        "case_directory": str(case_dir),
        "kali_ip": kali,
        "ssh_user": ssh_user,
        "target_ip": target,
        "reconnaissance": reconnaissance,
        "report": str(report_path),
        "next_phase": "Review evidence and build/validate service hypotheses.",
        "scope_file": str(scope_path),
        "note": (
            "This shorthand runs the existing single-target discovery and read-only enumeration "
            "workflow. It does not run exploits, establish a shell, escalate privileges or retrieve flags."
        ),
    }
