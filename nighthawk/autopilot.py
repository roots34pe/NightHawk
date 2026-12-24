from __future__ import annotations

from pathlib import Path
from typing import Any

from nighthawk.engine import (
    WorkspaceError,
    add_htb_plan,
    add_memory,
    load_case,
    ready_tasks,
    update_task,
)
from nighthawk.executor import ExecutionError, execute_profile
from nighthawk.parsers import ParseError, parse_nmap_xml
from nighthawk.scope import ScopeError, is_in_scope, load_scope


WEB_PORTS = {80, 443, 3000, 5000, 8000, 8080, 8081, 8443, 8888}


class AutopilotError(RuntimeError):
    """Raised when an autonomous CTF reconnaissance run cannot continue."""


def _phase_task(tasks: list[dict[str, Any]], phase: str) -> dict[str, Any]:
    task = next((item for item in tasks if item.get("phase") == phase), None)
    if task is None:
        raise AutopilotError(f"HTB plan is missing required phase: {phase}")
    return task


def _start_task(case_dir: str | Path, task: dict[str, Any]) -> dict[str, Any]:
    if task["status"] != "pending":
        raise AutopilotError(
            f"Autopilot expects a fresh pending task for phase '{task['phase']}'. "
            f"Current state is {task['status']}; inspect the case before restarting."
        )
    return update_task(case_dir, task["id"], "in_progress")


def _complete_task(case_dir: str | Path, task: dict[str, Any], summary: str) -> None:
    update_task(case_dir, task["id"], "completed", summary)


def _run(
    case_dir: str | Path,
    scope_path: str | Path,
    task: dict[str, Any],
    profile: str,
    runner: str,
    ssh_host: str | None,
    docker_image: str | None,
    timeout_seconds: int,
    target_override: str | None = None,
    ssh_user: str | None = None,
) -> dict[str, object]:
    try:
        result = execute_profile(
            case_dir=case_dir,
            scope_path=scope_path,
            profile=profile,
            runner=runner,
            task_id=task["id"],
            approved=True,
            ssh_host=ssh_host,
            docker_image=docker_image,
            timeout_seconds=timeout_seconds,
            refresh=False,
            target_override=target_override,
            ssh_user=ssh_user,
        )
    except (ExecutionError, WorkspaceError, ScopeError) as exc:
        raise AutopilotError(f"{profile} failed in phase {task['phase']}: {exc}") from exc
    if int(result["exit_code"]) != 0:
        raise AutopilotError(
            f"{profile} returned exit code {result['exit_code']}; "
            f"review evidence {result['evidence']['id']} before continuing."
        )
    return result


def run_ctf_autopilot(
    case_dir: str | Path,
    scope_path: str | Path = "config/scope.yaml",
    runner: str = "ssh",
    ssh_host: str | None = None,
    docker_image: str = "nighthawk-kali:local",
    timeout_seconds: int = 300,
    max_web_ports: int = 3,
    confirm_authorized_ctf: bool = False,
    ssh_user: str | None = None,
) -> dict[str, Any]:
    if not confirm_authorized_ctf:
        raise AutopilotError(
            "Autopilot requires --confirm-authorized-ctf for this exact HTB/CTF case."
        )
    if not 30 <= timeout_seconds <= 1800:
        raise AutopilotError("Autopilot timeout must be between 30 and 1800 seconds.")
    if not 0 <= max_web_ports <= 3:
        raise AutopilotError("max_web_ports must be between 0 and 3.")

    plan = add_htb_plan(case_dir)
    _, case_data = load_case(case_dir)
    target = case_data["target"]
    try:
        allowed = load_scope(scope_path)
    except ScopeError as exc:
        raise AutopilotError(f"Cannot load target scope: {exc}") from exc
    if not is_in_scope(target, allowed):
        raise AutopilotError(f"Case target is not in the local scope allow-list: {target}")

    tasks = plan
    scope_task = _phase_task(tasks, "scope")
    discovery_task = _phase_task(tasks, "discovery")
    enumeration_task = _phase_task(tasks, "enumeration")
    web_task = _phase_task(tasks, "web")

    # Refuse implicit restart. A failed/interrupted case must be reviewed and resumed manually.
    for item in (discovery_task, enumeration_task, web_task):
        if item["status"] != "pending":
            raise AutopilotError(
                f"Case is not at a fresh autopilot checkpoint: {item['phase']} is "
                f"{item['status']}. Review task/evidence state; do not blindly restart."
            )

    if scope_task["status"] == "pending":
        update_task(case_dir, scope_task["id"], "in_progress")
        _complete_task(
            case_dir,
            scope_task,
            "Operator explicitly confirmed this assigned HTB/CTF target; local scope allow-list matched.",
        )
    elif scope_task["status"] != "completed":
        raise AutopilotError(f"Scope task must be pending or completed; found {scope_task['status']}.")

    results: list[dict[str, Any]] = []
    open_ports: list[dict[str, Any]] = []

    # Stage 1: initial single-host service discovery.
    _start_task(case_dir, discovery_task)
    nmap_result = _run(
        case_dir, scope_path, discovery_task, "nmap-top1000", runner,
        ssh_host, docker_image, timeout_seconds, ssh_user=ssh_user,
    )
    try:
        parsed = parse_nmap_xml(str(nmap_result["output"]))
    except ParseError as exc:
        update_task(
            case_dir, discovery_task["id"], "blocked",
            f"Nmap output could not be parsed; review evidence {nmap_result['evidence']['id']}.",
        )
        raise AutopilotError(f"Could not parse Nmap XML: {exc}") from exc

    for host in parsed["hosts"]:
        open_ports.extend(host["open_ports"])
    for item in open_ports:
        port_text = (
            f"Open {item['protocol']}/{item['port']} service={item['service'] or 'unknown'} "
            f"product={item['product'] or 'unknown'} version={item['version'] or 'unknown'}."
        )
        add_memory(
            case_dir,
            "fact",
            port_text,
            source=f"Nmap evidence {nmap_result['evidence']['id']}",
            confidence="high",
            evidence_ids=[nmap_result["evidence"]["id"]],
        )
    _complete_task(
        case_dir,
        discovery_task,
        f"Nmap found {len(open_ports)} open TCP ports; evidence {nmap_result['evidence']['id']}.",
    )
    results.append({
        "phase": "discovery",
        "profile": "nmap-top1000",
        "evidence_id": nmap_result["evidence"]["id"],
        "open_port_count": len(open_ports),
    })

    # Stage 2: narrow, read-only SMB and LDAP checks only when those ports exist.
    _start_task(case_dir, enumeration_task)
    enumeration_profiles: list[str] = []
    open_port_numbers = {int(item["port"]) for item in open_ports}
    if open_port_numbers.intersection({139, 445}):
        enumeration_profiles.append("smb-anonymous")
    if open_port_numbers.intersection({389, 636, 3268, 3269}):
        enumeration_profiles.append("ldap-rootdse")

    for profile in enumeration_profiles:
        result = _run(
            case_dir, scope_path, enumeration_task, profile, runner,
            ssh_host, docker_image, timeout_seconds, ssh_user=ssh_user,
        )
        add_memory(
            case_dir,
            "fact",
            f"{profile} read-only enumeration completed; inspect evidence {result['evidence']['id']}.",
            source=f"{profile} evidence {result['evidence']['id']}",
            confidence="medium",
            evidence_ids=[result["evidence"]["id"]],
        )
        results.append({
            "phase": "enumeration",
            "profile": profile,
            "evidence_id": result["evidence"]["id"],
        })
    enumeration_summary = (
        f"Completed read-only profiles: {', '.join(enumeration_profiles)}."
        if enumeration_profiles
        else "No SMB or LDAP ports were discovered; no service-specific profile was needed."
    )
    _complete_task(case_dir, enumeration_task, enumeration_summary)

    # Stage 3: at most three discovered web ports; never follow redirects to other hosts.
    web_ports = sorted(
        [
            int(item["port"]) for item in open_ports
            if int(item["port"]) in WEB_PORTS
        ]
    )[:max_web_ports]
    if web_ports:
        _start_task(case_dir, web_task)
        for port in web_ports:
            scheme = "https" if port in {443, 8443} else "http"
            url = f"{scheme}://{target}:{port}/"
            for profile in ("http-headers", "whatweb"):
                result = _run(
                    case_dir, scope_path, web_task, profile, runner,
                    ssh_host, docker_image, timeout_seconds,
                    target_override=url,
                    ssh_user=ssh_user,
                )
                add_memory(
                    case_dir,
                    "fact",
                    f"{profile} observation collected for {scheme} service on tcp/{port}; "
                    f"review evidence {result['evidence']['id']}.",
                    source=f"{profile} evidence {result['evidence']['id']}",
                    confidence="medium",
                    evidence_ids=[result["evidence"]["id"]],
                )
                results.append({
                    "phase": "web",
                    "profile": profile,
                    "port": port,
                    "evidence_id": result["evidence"]["id"],
                })
        _complete_task(
            case_dir,
            web_task,
            f"Collected HTTP headers and low-aggression technology fingerprints on ports {web_ports}.",
        )
    else:
        update_task(
            case_dir,
            web_task["id"],
            "skipped",
            "No common web ports were discovered within the bounded autopilot profile.",
        )

    _, current = load_case(case_dir)
    ready = [
        {"id": task["id"], "phase": task["phase"], "title": task["title"]}
        for task in ready_tasks(current)
    ]
    add_memory(
        case_dir,
        "finding",
        "Autopilot reconnaissance completed. Review collected evidence and validate service-specific hypotheses before exploitation.",
        source="NIGHTHAWK CTF autopilot",
        confidence="high",
        evidence_ids=[
            item["evidence_id"] for item in results if item.get("evidence_id")
        ],
    )
    return {
        "case_id": case_data["case_id"],
        "target": target,
        "mode": "bounded-ctf-recon-autopilot",
        "actions_completed": len(results),
        "open_ports": open_ports,
        "results": results,
        "next_ready_tasks": ready,
        "note": (
            "Autopilot completed bounded reconnaissance and read-only service enumeration. "
            "Foothold exploitation and privilege escalation require separate review/approval."
        ),
    }
