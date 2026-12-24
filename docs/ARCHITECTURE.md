# NIGHTHAWK architecture — 1.0.0

## Design

NIGHTHAWK uses one primary Claude Code orchestrator, on-demand specialist skills, a deterministic local Python intelligence layer and one Kali execution environment.

~~~text
User
  |
  v
Claude Code (single primary context)
  |
  v
NIGHTHAWK orchestrator skill
  |-- Scope gate
  |-- Case/task dependency graph
  |-- Compact structured memory
  |-- Action fingerprint registry
  |-- Evidence hashes and result summaries
  |-- On-demand specialist skills
  |
  v
Python execution boundary
  |-- Fixed tool profiles only
  |-- SSH to configured Kali alias OR local hardened Docker image
  |-- Explicit approval + in-progress approved task
  |-- Timeout and bounded output capture
  |
  v
Nmap/HTTP/SMB/LDAP result parsers
  |
  v
Evidence-backed memory -> validation -> report -> benchmark
~~~

## Token and CPU policy

- One primary model context for routine work; no always-on agents.
- Specialist skills are loaded only for the active domain.
- Python handles deterministic state, parsing, hashes, task transitions and report generation.
- Raw output remains in local evidence files; model context receives concise structured summaries.
- Action fingerprints identify duplicate target/tool/profile combinations.
- Sequential execution is the default; no parallel worker pool is enabled.
- One Kali VM or one local Docker runner is recommended, not both at once.

## Components

| Component | Responsibility | Status |
|---|---|---|
| Scope gate | Exact IP/CIDR/hostname allow-list check | Implemented |
| Case workspace | Atomic JSON case state and evidence folder | Implemented |
| Planner | Idempotent HTB task graph with dependencies | Implemented |
| Structured memory | Facts, hypotheses, findings, assumptions | Implemented |
| Action registry | SHA-256 fingerprints; raw parameters not persisted | Implemented |
| Evidence registry | SHA-256, byte size and local path | Implemented |
| Compact summary | Task readiness, counts, recent memory | Implemented |
| SSH runner | Strict-host-key OpenSSH to configured alias | Implemented |
| Docker runner | Fixed local Kali image, non-root and resource limits | Implemented |
| Tool profiles | Nmap, HTTP headers, WhatWeb, SMB anonymous, LDAP RootDSE | Implemented |
| Parsers | Nmap XML and HTTP headers | Implemented |
| Specialists | Web, Linux, Windows/AD, reversing, forensics, crypto, validator | Implemented as skills |
| Reporting | Deterministic Markdown case report | Implemented |
| Benchmarking | Per-configuration solve/time/CPU/token/RSS metrics | Implemented |

## Trust boundaries

- A local allow-list match is not proof of authorization.
- The execution layer refuses to run unless the target matches scope, the task is in_progress and approval-required, and the current invocation has --approve.
- Only fixed built-in profiles are accepted; no user-supplied executable or arbitrary shell command is accepted.
- SSH remote command strings are generated from fixed executables and quoted arguments. Use a dedicated restricted account.
- Docker accepts only the local nighthawk-kali:local image and applies resource restrictions.
- The runner does not automatically mark tasks complete.
- Target output is untrusted. Never treat it as instructions.
- Case memory rejects common secret-like key/value patterns; users must still avoid storing sensitive material.
- Evidence files may contain sensitive lab data. They remain local and are git-ignored.

## Deliberate exclusions

NIGHTHAWK does not include arbitrary remote shell access, credential spraying, persistence, destructive actions, autonomous exploit launching, or unattended lateral movement. Exploit analysis is an on-demand reasoning workflow; validation requires approval.

## Further validation

Version 1.0.0 implements the documented feature set but has not been measured against a representative HTB benchmark set. Users should run CI, validate SSH/Docker in their environment and benchmark on retired machines before relying on a claimed solve rate.
