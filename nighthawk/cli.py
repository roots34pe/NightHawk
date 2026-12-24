from __future__ import annotations

import argparse
import platform
import shutil
import sys

from nighthawk import __version__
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


def main() -> int:
    parser = argparse.ArgumentParser(prog="nighthawk")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)
    subparsers.add_parser("doctor", help="Check Python and local Kali tool availability")
    scope_parser = subparsers.add_parser("scope-check", help="Check target against local scope")
    scope_parser.add_argument("--target", required=True)
    scope_parser.add_argument("--scope", default="config/scope.yaml")

    args = parser.parse_args()
    if args.command == "doctor":
        return doctor()
    if args.command == "scope-check":
        return scope_check(args.target, args.scope)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
