from __future__ import annotations

import ipaddress
from pathlib import Path
from typing import Any

import yaml


class ScopeError(ValueError):
    """Raised when a scope file is invalid or a target is out of scope."""


def load_scope(path: str | Path) -> list[str]:
    scope_path = Path(path)
    if not scope_path.is_file():
        raise ScopeError(f"Scope file not found: {scope_path}")

    try:
        document: Any = yaml.safe_load(scope_path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise ScopeError(f"Could not read scope file: {exc}") from exc

    if not isinstance(document, dict) or not isinstance(document.get("targets"), list):
        raise ScopeError("Scope file must contain a top-level 'targets' list.")

    entries: list[str] = []
    for item in document["targets"]:
        if not isinstance(item, dict):
            raise ScopeError("Each targets entry must be a mapping.")
        hosts = item.get("hosts", [])
        if not isinstance(hosts, list):
            raise ScopeError("'hosts' must be a list.")
        for host in hosts:
            if not isinstance(host, str) or not host.strip():
                raise ScopeError("Each host entry must be a non-empty string.")
            entries.append(host.strip().lower().rstrip("."))

    if not entries:
        raise ScopeError("No targets are configured. Add an authorized target first.")
    return entries


def is_in_scope(target: str, entries: list[str]) -> bool:
    candidate = target.strip().lower().rstrip(".")
    if not candidate:
        return False

    try:
        address = ipaddress.ip_address(candidate)
    except ValueError:
        address = None

    for entry in entries:
        try:
            network = ipaddress.ip_network(entry, strict=False)
            if address is not None and address in network:
                return True
            continue
        except ValueError:
            pass

        # Hostnames are exact-match only; no implicit wildcard expansion.
        if address is None and candidate == entry:
            return True

    return False
