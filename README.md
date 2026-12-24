# NIGHTHAWK

**Claude Code-first, scope-controlled CTF and authorized security-testing workspace.**

NIGHTHAWK is an original orchestration layer for HTB, TryHackMe, and explicitly authorized labs. Claude Code provides the reasoning interface; Kali Linux provides the tool environment. The initial release prioritizes scope validation, environment checks, reproducible notes, and skill workflows before autonomous execution.

## Status — 0.1.0 foundation

Implemented:
- Claude Code project skills for HTB workflow, reconnaissance planning, and Kali operations.
- Python CLI for environment checks and target-scope validation.
- Explicit scope file; targets must match an entry.
- Upstream integration and license register.

Not implemented yet: SSH/Docker command execution, exploit automation, credential handling, AD automation, autonomous agent spawning, HTB API integration, or VPN configuration.

## Requirements

- Claude Code
- Python 3.11+
- Kali Linux (VM or dedicated host) for security tooling
- Git

## Quick start

```bash
python -m venv .venv
# Windows PowerShell:
.venv\Scripts\Activate.ps1
# Linux/macOS:
source .venv/bin/activate

python -m pip install -e ".[dev]"
nighthawk doctor
```

Copy `config/scope.example.yaml` to `config/scope.yaml` and add only exact lab IPs, CIDRs, or hostnames assigned to your current authorized target. The local `scope.yaml` is git-ignored.

```bash
nighthawk scope-check --target 10.10.11.23 --scope config/scope.yaml
```

A successful scope check confirms only a local allow-list match. It does not establish authorization; independently confirm platform/lab rules and current target assignment.

## Claude Code workflow

Open Claude Code from the repository root:
1. `/htb` — establish target, objective, scope, and evidence directory.
2. `/recon` — plan a staged reconnaissance pass.
3. `/kali` — inspect Kali connectivity and available tools; commands remain user-executed in this release.

## Safety model

- Default deny: targets must match the explicit local scope file.
- No shell interpolation or hidden background execution.
- No automatic exploitation, persistence, destructive actions, or credential spraying.
- Human review is required before active scans and high-impact actions.
- Use only HTB/CTF/lab targets or systems for which you have explicit authorization.
- Keep VPN credentials, tokens, private keys, and real engagement data out of Git.

## Repository layout

```text
.claude/skills/       Claude Code workflows
config/               Example scope configuration
docs/                 Architecture, integration audit, license review
nighthawk/            Python CLI and validation logic
tests/                Unit tests
```

## Licensing

NIGHTHAWK is private and currently has no public redistribution license. Copyright in original NIGHTHAWK material is reserved unless a separate license is added. Third-party integrations remain subject to their respective upstream licenses; see `docs/UPSTREAM_LICENSES.md` and `NOTICE`.
