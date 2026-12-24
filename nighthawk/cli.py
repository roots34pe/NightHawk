from __future__ import annotations

import argparse
import json
import platform
import shutil
import sys
from pathlib import Path

from nighthawk import __version__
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
from nighthawk.scope import ScopeError, is_in_scope, load_scope

KALI_TOOLS = ("nmap", "curl", "ffuf", "gobuster", "feroxbuster", "whatweb", "smbclient")


def doctor() -> int:
    print(f"NIGHTHAWK {__version__}")
    print(f"Python: {platform.python_version()}")
    print(f"OS: {platform.system()} {platform.release()}")
    print("Tool availability:")
    for tool in KALI_TOOLS:
        print(f"  {tool}: {'found' if shutil.which(tool) else 'not found'}")
    print("\nThis command only checks local availability; it does not execute scans.")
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
            raise WorkspaceError(f"Parameter must use key=value format: {item.split('=')[0]}")
        key, value = item.split("=", 1)
        key = key.strip()
        if not key or key in result:
            raise WorkspaceError("Action parameter keys must be non-empty and unique.")
        result[key] = value
    return result


def main() -> int:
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

    memory_add = commands.add_parser("memory-add", help="Store a compact structured case fact")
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

    summary_parser = commands.add_parser("summary", help="Print a compact context summary")
    summary_parser.add_argument("--case", required=True)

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
            task, created = add_task(args.case, args.title, args.phase, args.depends_on, args.action_key, args.approval)
            print(("Created" if created else "Already exists") + f": {task['id']} {task['title']}")
            return 0
        if args.command == "task-update":
            _print_json(update_task(args.case, args.task_id, args.status, args.summary))
            return 0
        if args.command == "memory-add":
            item, created = add_memory(args.case, args.kind, args.text, args.source, args.confidence, args.evidence)
            print(("Added" if created else "Duplicate; reused") + f" memory {item['id']}")
            return 0
        if args.command == "memory-list":
            _, data = load_case(args.case)
            _print_json(data["memory"])
            return 0
        if args.command == "action-register":
            item, created = register_action(args.case, args.tool, args.purpose, _parameters(args.parameter))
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
        if args.command == "summary":
            _print_json(compact_summary(args.case))
            return 0
    except (WorkspaceError, ScopeError) as exc:
        print(f"NIGHTHAWK error: {exc}", file=sys.stderr)
        return 2
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
