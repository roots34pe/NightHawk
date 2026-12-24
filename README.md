# NIGHTHAWK

**Claude Code-first, scope-controlled CTF and authorized security-testing workspace.**

NIGHTHAWK combines selected architecture patterns from CTF and penetration-testing projects into one lightweight workflow. It is not a wholesale code merge: upstream projects remain separately licensed, and third-party code/content is not bundled until audited.

## Version 0.2.0 — unified intelligence foundation

### Implemented
- One Claude Code orchestrator skill; specialist skills are loaded only when needed.
- Scope-gated local case initialization.
- Idempotent HTB task graph with dependency tracking.
- Structured memory for facts, hypotheses, findings and assumptions.
- Action fingerprint registry to identify duplicate planned operations.
- Evidence registry with SHA-256 and file-size metadata.
- Compact context summary for session handoff.
- Python CLI and unit tests.

### Not implemented yet
- Kali SSH/Docker command execution.
- Automatic scanning, exploitation, credential handling or agent spawning.
- Automatic parser ingestion from Nmap/Burp/Metasploit.
- HTB API or VPN integration.

## Requirements

- Python 3.11+
- Claude Code
- Kali Linux VM or dedicated host for security tooling

## Install

~~~bash
python -m venv .venv
# Windows PowerShell:
.venv\Scripts\Activate.ps1
# Linux/macOS:
source .venv/bin/activate
python -m pip install -e ".[dev]"
~~~

## Configure scope

Copy config/scope.example.yaml to config/scope.yaml. Add only exact IPs, CIDRs or hostnames assigned to your current authorized lab target. The local scope file is git-ignored.

~~~bash
nighthawk doctor
nighthawk scope-check --target 10.10.11.23 --scope config/scope.yaml
~~~

A local allow-list match is not proof of authorization.

## Start an HTB case

~~~bash
nighthawk case-init --id forest --target 10.10.11.23 --scope config/scope.yaml
nighthawk plan --case runs/forest --profile htb-basic
nighthawk summary --case runs/forest
nighthawk task-list --case runs/forest
~~~

Advance a task after completing its prerequisites:

~~~bash
nighthawk task-update --case runs/forest --task-id T001 --status completed --summary "Current machine assignment and scope confirmed."
~~~

Add compact memory:

~~~bash
nighthawk memory-add --case runs/forest --kind fact --confidence high --source "nmap XML E001" --text "TCP 80 is open and serves an HTTP application."
~~~

Register an action fingerprint (this does not execute anything):

~~~bash
nighthawk action-register --case runs/forest --tool nmap --purpose "Initial service discovery" --parameter ports=top-1000 --parameter mode=tcp
~~~

Store evidence files under runs/forest/evidence, then register them:

~~~bash
nighthawk evidence-add --case runs/forest --file scan.xml --label "Nmap XML scan"
~~~

## Claude Code

Open Claude Code at the repository root and use:
- /nighthawk — primary workflow coordinator
- /htb — HTB case setup
- /recon — reconnaissance planning
- /kali — Kali environment checks

The orchestrator uses local task and memory state rather than spawning separate AI agents for routine steps.

## Efficiency strategy

- One primary Claude context.
- On-demand specialist skills.
- Python for deterministic bookkeeping and validation.
- Compact structured memory rather than raw log repetition.
- Fingerprint-based duplicate action detection.
- One Kali execution environment, initially operated manually.

## Safety

Only use assigned HTB/CTF targets or systems with explicit authorization. Review active scans and high-impact operations. No persistence, destructive actions, data exfiltration or credential spraying. Do not store credentials or secrets in case memory. In 0.2, all Kali commands remain user-executed; the CLI does not run scans or shell commands.

## Design and licensing

See docs/ARCHITECTURE.md, docs/OPERATIONAL_MODEL.md, docs/UPSTREAM_AUDIT.md and docs/UPSTREAM_LICENSES.md. NIGHTHAWK remains private and has no public redistribution license. Upstream components keep their own licenses.
