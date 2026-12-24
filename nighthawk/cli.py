from __future__ import annotations

import argparse
import json
import ipaddress
import platform
import shutil
import sys
from pathlib import Path

from nighthawk import __version__
from nighthawk.autopilot import AutopilotError, run_ctf_autopilot
from nighthawk.benchmark import BenchmarkError, record_result, summarize
from nighthawk.candidates import (
    CandidateError,
    list_candidates,
    next_candidate,
    record_candidate_result,
    register_candidate,
    update_candidate_basis,
)
from nighthawk.engine import (
    WorkspaceError,
    add_evidence,
    add_htb_plan,
    add_memory,
    add_task,
    compact_summary,
    create_case,
    load_case,
    ready_tasks,
    register_action,
    update_action,
    update_task,
)
from nighthawk.executor import ExecutionError, PROFILES, execute_profile
from nighthawk.parsers import ParseError, parse_http_headers, parse_nmap_xml
from nighthawk.report import write_report
from nighthawk.quickstart import QuickstartError, run_quickstart
from nighthawk.flags import FlagCollectionError, collect_flags
from nighthawk.hostaudit import HostAuditError, run_host_audit
from nighthawk.manual_gate import ManualGateError, check_manual_scope, list_manual_decisions, record_manual_decision
from nighthawk.scope import ScopeError, is_in_scope, load_scope

KALI_TOOLS = ("nmap", "curl", "ffuf", "gobuster", "feroxbuster", "whatweb", "smbclient", "ldapsearch")


def doctor() -> int:
    print(f"NIGHTHAWK {__version__}")
    print(f"Python: {platform.python_version()}")
    print(f"OS: {platform.system()} {platform.release()}")
    print("Local tool availability:")
    for tool in KALI_TOOLS:
        print(f"  {tool}: {'found' if shutil.which(tool) else 'not found'}")
    print("Doctor checks local binaries only; it does not run scans.")
    return 0


def scope_check(target: str, scope_path: str) -> int:
    try:
        entries = load_scope(scope_path)
    except ScopeError as exc:
        print(f"Scope error: {exc}", file=sys.stderr)
        return 2
    if is_in_scope(target, entries):
        print(f"IN SCOPE (local allow-list match): {target}")
        print("Confirm current platform/owner authorization before testing.")
        return 0
    print(f"OUT OF SCOPE: {target}", file=sys.stderr)
    return 3


def _print_json(value: object) -> None:
    print(json.dumps(value, ensure_ascii=False, indent=2))


def _parameters(items: list[str]) -> dict[str, str]:
    result: dict[str, str] = {}
    for item in items:
        if "=" not in item:
            raise WorkspaceError("Each parameter must use key=value format.")
        key, value = item.split("=", 1)
        key = key.strip()
        if not key or key in result:
            raise WorkspaceError("Action parameter keys must be non-empty and unique.")
        result[key] = value
    return result


def main() -> int:
    # Two bare IPv4 arguments are the concise Kali/target quickstart form.
    raw_args = sys.argv[1:]
    if len(raw_args) == 2:
        try:
            ipaddress.IPv4Address(raw_args[0])
            ipaddress.IPv4Address(raw_args[1])
        except ipaddress.AddressValueError:
            pass
        else:
            try:
                _print_json(run_quickstart(raw_args[0], raw_args[1]))
                return 0
            except (QuickstartError, WorkspaceError, OSError) as exc:
                print(f"NIGHTHAWK quickstart error: {exc}", file=sys.stderr)
                return 2

    parser = argparse.ArgumentParser(prog="nighthawk")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)

    commands.add_parser("doctor", help="Check Python and local Kali tool availability")

    scope_parser = commands.add_parser("scope-check", help="Check target against local scope")
    scope_parser.add_argument("--target", required=True)
    scope_parser.add_argument("--scope", default="config/scope.yaml")

    case_parser = commands.add_parser("case-init", help="Create a local case after scope validation")
    case_parser.add_argument("--id", required=True)
    case_parser.add_argument("--target", required=True)
    case_parser.add_argument("--scope", default="config/scope.yaml")
    case_parser.add_argument("--root", default="runs")

    plan_parser = commands.add_parser("plan", help="Create the standard HTB task graph")
    plan_parser.add_argument("--case", required=True)
    plan_parser.add_argument("--profile", choices=["htb-basic"], default="htb-basic")

    task_list = commands.add_parser("task-list", help="List tasks and dependency state")
    task_list.add_argument("--case", required=True)

    task_add = commands.add_parser("task-add", help="Add a task to the case plan")
    task_add.add_argument("--case", required=True)
    task_add.add_argument("--title", required=True)
    task_add.add_argument("--phase", required=True)
    task_add.add_argument("--depends-on", action="append", default=[])
    task_add.add_argument("--action-key")
    task_add.add_argument("--approval", action="store_true")

    task_update = commands.add_parser("task-update", help="Update a task status")
    task_update.add_argument("--case", required=True)
    task_update.add_argument("--task-id", required=True)
    task_update.add_argument("--status", choices=["pending", "in_progress", "completed", "blocked", "skipped"], required=True)
    task_update.add_argument("--summary", default="")

    memory_add = commands.add_parser("memory-add", help="Store a compact structured observation")
    memory_add.add_argument("--case", required=True)
    memory_add.add_argument("--kind", choices=["fact", "hypothesis", "finding", "assumption"], required=True)
    memory_add.add_argument("--text", required=True)
    memory_add.add_argument("--source", default="manual")
    memory_add.add_argument("--confidence", choices=["low", "medium", "high"], default="medium")
    memory_add.add_argument("--evidence", action="append", default=[])

    memory_list = commands.add_parser("memory-list", help="List structured case memory")
    memory_list.add_argument("--case", required=True)

    action_add = commands.add_parser("action-register", help="Register an action fingerprint; never executes it")
    action_add.add_argument("--case", required=True)
    action_add.add_argument("--tool", required=True)
    action_add.add_argument("--purpose", required=True)
    action_add.add_argument("--parameter", action="append", default=[])

    action_update = commands.add_parser("action-update", help="Update a registered action outcome")
    action_update.add_argument("--case", required=True)
    action_update.add_argument("--fingerprint", required=True)
    action_update.add_argument("--status", choices=["planned", "completed", "failed", "skipped"], required=True)
    action_update.add_argument("--summary", default="")

    evidence_add = commands.add_parser("evidence-add", help="Register a file already inside case/evidence")
    evidence_add.add_argument("--case", required=True)
    evidence_add.add_argument("--file", required=True)
    evidence_add.add_argument("--label", required=True)

    run_parser = commands.add_parser("run", help="Run a built-in Kali profile after explicit approval")
    run_parser.add_argument("--case", required=True)
    run_parser.add_argument("--task-id", required=True)
    run_parser.add_argument("--scope", default="config/scope.yaml")
    run_parser.add_argument("--profile", choices=sorted(PROFILES), required=True)
    run_parser.add_argument("--runner", choices=["ssh", "docker"], default="ssh")
    run_parser.add_argument("--ssh-host")
    run_parser.add_argument("--ssh-user", help="Remote SSH username; defaults to the SSH config user")
    run_parser.add_argument("--docker-image", default="nighthawk-kali:local")
    run_parser.add_argument("--timeout", type=int, default=300)
    run_parser.add_argument("--approve", action="store_true", help="Explicitly approve this one invocation")
    run_parser.add_argument("--refresh", action="store_true", help="Allow repeating a previously registered action")
    run_parser.add_argument("--target-override", help="Same-host URL/port override for web profiles")

    autopilot_parser = commands.add_parser("autopilot", help="Run bounded autonomous CTF reconnaissance")
    autopilot_parser.add_argument("--case", required=True)
    autopilot_parser.add_argument("--scope", default="config/scope.yaml")
    autopilot_parser.add_argument("--runner", choices=["ssh", "docker"], default="ssh")
    autopilot_parser.add_argument("--ssh-host")
    autopilot_parser.add_argument("--ssh-user", help="Remote SSH username; defaults to the SSH config user")
    autopilot_parser.add_argument("--docker-image", default="nighthawk-kali:local")
    autopilot_parser.add_argument("--timeout", type=int, default=300)
    autopilot_parser.add_argument("--max-web-ports", type=int, default=3)
    autopilot_parser.add_argument("--confirm-authorized-ctf", action="store_true", help="Confirm this is your assigned HTB/CTF target and authorize the bounded built-in recon workflow")

    candidate_add = commands.add_parser("candidate-add", help="Register an evidence-backed validation candidate")
    candidate_add.add_argument("--case", required=True)
    candidate_add.add_argument("--key", required=True)
    candidate_add.add_argument("--title", required=True)
    candidate_add.add_argument("--service", required=True)
    candidate_add.add_argument("--version-match", choices=["exact", "close", "unknown"], required=True)
    candidate_add.add_argument("--authentication", choices=["none", "required", "unknown"], required=True)
    candidate_add.add_argument("--evidence", action="append", default=[])
    candidate_add.add_argument("--memory", action="append", default=[])
    candidate_add.add_argument("--rationale", default="")

    candidate_list = commands.add_parser("candidate-list", help="List candidates by evidence-backed priority")
    candidate_list.add_argument("--case", required=True)

    candidate_next = commands.add_parser("candidate-next", help="Select the next eligible candidate or request deeper enumeration")
    candidate_next.add_argument("--case", required=True)

    candidate_basis = commands.add_parser("candidate-basis", help="Add new evidence/facts to a candidate validation basis")
    candidate_basis.add_argument("--case", required=True)
    candidate_basis.add_argument("--candidate-id", required=True)
    candidate_basis.add_argument("--evidence", action="append", default=[])
    candidate_basis.add_argument("--memory", action="append", default=[])

    candidate_result = commands.add_parser("candidate-result", help="Record a reviewed candidate validation outcome")
    candidate_result.add_argument("--case", required=True)
    candidate_result.add_argument("--candidate-id", required=True)
    candidate_result.add_argument("--outcome", choices=["failed", "inconclusive", "validated"], required=True)
    candidate_result.add_argument("--reason", required=True)

    quickstart_parser = commands.add_parser(
        "quickstart", help="Create a fresh case and run the current Kali reconnaissance workflow"
    )
    quickstart_parser.add_argument("--kali-ip", required=True)
    quickstart_parser.add_argument("--target", required=True)
    quickstart_parser.add_argument("--ssh-user", default="kali")
    quickstart_parser.add_argument("--timeout", type=int, default=300)

    flags_parser = commands.add_parser(
        "flags", help="Read user.txt and root.txt through preconfigured target SSH access"
    )
    flags_parser.add_argument("--case", required=True)
    flags_parser.add_argument("--scope", required=True)
    flags_parser.add_argument("--kali-ip", required=True)
    flags_parser.add_argument("--target-user", required=True)
    flags_parser.add_argument("--kali-ssh-user", default="kali")
    flags_parser.add_argument("--timeout", type=int, default=30)
    flags_parser.add_argument(
        "--root-via-sudo", action="store_true",
        help="Use sudo -n for the single /root/root.txt read (requires existing passwordless sudo)"
    )
    flags_parser.add_argument("--refresh", action="store_true")

    host_audit_parser = commands.add_parser(
        "host-audit", help="Run fixed read-only Linux or Windows inventory over preconfigured SSH"
    )
    host_audit_parser.add_argument("--case", required=True)
    host_audit_parser.add_argument("--scope", required=True)
    host_audit_parser.add_argument("--kali-ip", required=True)
    host_audit_parser.add_argument("--target-user", required=True)
    host_audit_parser.add_argument("--kali-ssh-user", default="kali")
    host_audit_parser.add_argument("--os", choices=["linux", "windows"], required=True)
    host_audit_parser.add_argument("--timeout", type=int, default=90)
    host_audit_parser.add_argument("--approve", action="store_true")
    host_audit_parser.add_argument("--refresh", action="store_true")

    manual_approval_parser = commands.add_parser(
        "manual-approval", help="Record an operator approve/deny decision for a manual exploit or privilege review"
    )
    manual_approval_parser.add_argument("--case", required=True)
    manual_approval_parser.add_argument("--scope", required=True)
    manual_approval_parser.add_argument("--stage", choices=["exploit", "priv-esc"], required=True)
    manual_approval_parser.add_argument("--decision", choices=["approve", "deny"], required=True)
    manual_approval_parser.add_argument("--reason", required=True)
    manual_approval_parser.add_argument("--candidate-id")
    manual_approval_parser.add_argument("--evidence", action="append", required=True)
    manual_approval_parser.add_argument("--operator", default="local-operator")

    manual_decisions_parser = commands.add_parser(
        "manual-decisions", help="Verify and list the case manual approval/denial history"
    )
    manual_decisions_parser.add_argument("--case", required=True)

    summary_parser = commands.add_parser("summary", help="Print compact context summary")
    summary_parser.add_argument("--case", required=True)

    report_parser = commands.add_parser("report", help="Generate a Markdown case report")
    report_parser.add_argument("--case", required=True)
    report_parser.add_argument("--output")

    nmap_parse = commands.add_parser("parse-nmap", help="Parse an existing Nmap XML file")
    nmap_parse.add_argument("--file", required=True)

    headers_parse = commands.add_parser("parse-headers", help="Parse HTTP response headers")
    headers_parse.add_argument("--file", required=True)

    benchmark_record = commands.add_parser("benchmark-record", help="Record a measured lab benchmark result")
    benchmark_record.add_argument("--file", default="benchmarks/results.json")
    benchmark_record.add_argument("--machine", required=True)
    benchmark_record.add_argument("--configuration", default="nighthawk-1.0-single-orchestrator")
    benchmark_record.add_argument("--result", choices=["solved", "partial", "unsolved"], required=True)
    benchmark_record.add_argument("--duration-seconds", type=float, required=True)
    benchmark_record.add_argument("--input-tokens", type=int)
    benchmark_record.add_argument("--output-tokens", type=int)
    benchmark_record.add_argument("--max-rss-mb", type=float)
    benchmark_record.add_argument("--cpu-seconds", type=float)
    benchmark_record.add_argument("--notes", default="")

    benchmark_summary = commands.add_parser("benchmark-summary", help="Summarize measured lab results")
    benchmark_summary.add_argument("--file", default="benchmarks/results.json")

    args = parser.parse_args()
    try:
        if args.command == "doctor":
            return doctor()
        if args.command == "scope-check":
            return scope_check(args.target, args.scope)
        if args.command == "case-init":
            entries = load_scope(args.scope)
            if not is_in_scope(args.target, entries):
                print(f"OUT OF SCOPE: {args.target}", file=sys.stderr)
                return 3
            path = create_case(args.id, args.target, args.root)
            print(f"Created case: {path}")
            print("A local allow-list match is not proof of authorization; confirm assignment.")
            return 0
        if args.command == "plan":
            _print_json(add_htb_plan(args.case))
            return 0
        if args.command == "task-list":
            _, data = load_case(args.case)
            ready_ids = {task["id"] for task in ready_tasks(data)}
            for task in data["tasks"]:
                state = "READY" if task["id"] in ready_ids else task["status"].upper()
                approval = "approval-required" if task["requires_approval"] else "no-approval-flag"
                print(f"{task['id']} [{state}] ({task['phase']}) {task['title']} — {approval}")
                if task["depends_on"]:
                    print(f"  depends on: {', '.join(task['depends_on'])}")
            return 0
        if args.command == "task-add":
            task, created = add_task(
                args.case, args.title, args.phase, args.depends_on, args.action_key, args.approval
            )
            print(("Created" if created else "Already exists") + f": {task['id']} {task['title']}")
            return 0
        if args.command == "task-update":
            _print_json(update_task(args.case, args.task_id, args.status, args.summary))
            return 0
        if args.command == "memory-add":
            item, created = add_memory(
                args.case, args.kind, args.text, args.source, args.confidence, args.evidence
            )
            print(("Added" if created else "Duplicate; reused") + f" memory {item['id']}")
            return 0
        if args.command == "memory-list":
            _, data = load_case(args.case)
            _print_json(data["memory"])
            return 0
        if args.command == "action-register":
            item, created = register_action(
                args.case, args.tool, args.purpose, _parameters(args.parameter)
            )
            print(("Registered" if created else "Duplicate; reuse previous result") + f" action {item['id']}")
            print(f"Fingerprint: {item['fingerprint']}")
            print("No command was executed; only a hash and metadata were stored.")
            return 0
        if args.command == "action-update":
            _print_json(update_action(args.case, args.fingerprint, args.status, args.summary))
            return 0
        if args.command == "evidence-add":
            item, created = add_evidence(args.case, args.file, args.label)
            print(("Registered" if created else "Duplicate; reused") + f" evidence {item['id']}")
            _print_json(item)
            return 0
        if args.command == "run":
            result = execute_profile(
                args.case, args.scope, args.profile, args.runner, args.task_id, args.approve,
                args.ssh_host, args.docker_image, args.timeout, args.refresh, args.target_override,
                args.ssh_user,
            )
            compact = {key: value for key, value in result.items() if key != "output"}
            if args.profile == "nmap-top1000":
                try:
                    compact["parsed"] = parse_nmap_xml(str(result["output"]))
                except ParseError as exc:
                    compact["parse_warning"] = str(exc)
                    compact["output_tail"] = str(result["output"])[-2000:]
            elif args.profile == "http-headers":
                compact["parsed"] = parse_http_headers(str(result["output"]))
            else:
                compact["output_preview"] = str(result["output"])[:4000]
            _print_json(compact)
            return 0 if result["exit_code"] == 0 else 4
        if args.command == "autopilot":
            _print_json(run_ctf_autopilot(
                case_dir=args.case,
                scope_path=args.scope,
                runner=args.runner,
                ssh_host=args.ssh_host,
                docker_image=args.docker_image,
                timeout_seconds=args.timeout,
                max_web_ports=args.max_web_ports,
                confirm_authorized_ctf=args.confirm_authorized_ctf,
                ssh_user=args.ssh_user,
            ))
            return 0
        if args.command == "candidate-add":
            item, created = register_candidate(
                args.case, args.key, args.title, args.service, args.version_match,
                args.authentication, args.evidence, args.memory, args.rationale,
            )
            print(("Registered" if created else "Already exists") + f" candidate {item['id']}")
            _print_json(item)
            return 0
        if args.command == "candidate-list":
            _print_json(list_candidates(args.case))
            return 0
        if args.command == "candidate-next":
            _print_json(next_candidate(args.case))
            return 0
        if args.command == "candidate-basis":
            _print_json(update_candidate_basis(
                args.case, args.candidate_id, args.evidence, args.memory
            ))
            return 0
        if args.command == "candidate-result":
            _print_json(record_candidate_result(
                args.case, args.candidate_id, args.outcome, args.reason
            ))
            return 0
        if args.command == "quickstart":
            _print_json(run_quickstart(
                args.kali_ip, args.target, ssh_user=args.ssh_user, timeout_seconds=args.timeout
            ))
            return 0
        if args.command == "flags":
            flag_result = collect_flags(
                case_dir=args.case,
                scope_path=args.scope,
                kali_ip=args.kali_ip,
                target_user=args.target_user,
                kali_user=args.kali_ssh_user,
                timeout_seconds=args.timeout,
                root_via_sudo=args.root_via_sudo,
                refresh=args.refresh,
            )
            _print_json(flag_result)
            return 0 if flag_result["status"] in {"complete", "partial"} else 4
        if args.command == "host-audit":
            audit_result = run_host_audit(
                case_dir=args.case,
                scope_path=args.scope,
                kali_ip=args.kali_ip,
                target_user=args.target_user,
                os_family=args.os,
                kali_user=args.kali_ssh_user,
                timeout_seconds=args.timeout,
                approved=args.approve,
                refresh=args.refresh,
            )
            _print_json(audit_result)
            return 0 if audit_result["status"] == "completed" else 4
        if args.command == "manual-approval":
            target = check_manual_scope(args.case, args.scope)
            confirmed = False
            if args.decision == "approve":
                expected = f"APPROVE {args.stage.upper()} {target}"
                print(f"Manual operation requested: {args.stage} on {target}")
                print("NIGHTHAWK will not execute this operation.")
                try:
                    typed = input(f"Type '{expected}' to record your approval: ")
                except (EOFError, KeyboardInterrupt) as exc:
                    raise ManualGateError("Approval cancelled; no decision was recorded.") from exc
                if typed.strip() != expected:
                    raise ManualGateError("Confirmation did not match; approval was not recorded.")
                confirmed = True
            decision = record_manual_decision(
                case_dir=args.case,
                scope_path=args.scope,
                stage=args.stage,
                decision=args.decision,
                reason=args.reason,
                operator=args.operator,
                candidate_id=args.candidate_id,
                evidence_ids=args.evidence,
                interactive_confirmed=confirmed,
            )
            _print_json(decision)
            return 0
        if args.command == "manual-decisions":
            _print_json(list_manual_decisions(args.case))
            return 0
        if args.command == "summary":
            _print_json(compact_summary(args.case))
            return 0
        if args.command == "report":
            print(write_report(args.case, args.output))
            return 0
        if args.command == "parse-nmap":
            _print_json(parse_nmap_xml(Path(args.file).read_text(encoding="utf-8", errors="replace")))
            return 0
        if args.command == "parse-headers":
            _print_json(parse_http_headers(Path(args.file).read_text(encoding="utf-8", errors="replace")))
            return 0
        if args.command == "benchmark-record":
            _print_json(record_result(
                args.file, args.machine, args.result, args.duration_seconds,
                args.input_tokens, args.output_tokens, args.max_rss_mb, args.notes,
                args.configuration, args.cpu_seconds,
            ))
            return 0
        if args.command == "benchmark-summary":
            _print_json(summarize(args.file))
            return 0
    except (WorkspaceError, ScopeError, ExecutionError, AutopilotError, CandidateError, QuickstartError, FlagCollectionError, HostAuditError, ManualGateError, ParseError, BenchmarkError, OSError) as exc:
        print(f"NIGHTHAWK error: {exc}", file=sys.stderr)
        return 2
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
