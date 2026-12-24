# NIGHTHAWK architecture — 1.3.0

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
  |-- Bounded CTF autopilot
  |-- On-demand specialist skills
  |
  v
Python execution boundary
  |-- Fixed tool profiles only
  |-- SSH to configured Kali alias OR local hardened Docker image
  |-- Explicit CTF confirmation + task state
  |-- Timeout and bounded output capture
  |
  v
Nmap/HTTP/SMB/LDAP result parsers
  |
  v
Evidence-backed memory -> hypothesis analysis -> reviewed validation -> report -> benchmark
~~~

## Token and CPU policy

- One primary model context for routine work; no always-on agents.
- Specialist skills are loaded only for the active domain.
- Python handles deterministic state, parsing, hashes, task transitions and report generation.
- Raw output remains in local evidence files; model context receives concise structured summaries.
- Action fingerprints identify duplicate target/tool/profile combinations.
- Sequential execution is the default; no parallel worker pool is enabled.
- One Kali VM or one local Docker runner is recommended, not both at once.
- Autopilot caps web enumeration at three discovered ports and uses only fixed profiles.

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
| CTF autopilot | Sequential scope-checked discovery and conditional enumeration | Implemented |
| Two-IP quickstart | Case/scope creation and SSH launch against supplied Kali and target IPv4 addresses | Implemented for reconnaissance |
| Candidate triage | Evidence references, ranking, retry gating and quarantine | Implemented; does not execute candidates |
| Parsers | Nmap XML and HTTP headers | Implemented |
| Specialists | Web, Linux, Windows/AD, reversing, forensics, crypto, validator | Implemented as skills |
| Reporting | Deterministic Markdown case report | Implemented |
| Benchmarking | Per-configuration solve/time/CPU/token/RSS metrics | Implemented |

## Two-IP quickstart

The CLI recognizes two bare IPv4 arguments as `nighthawk <KALI_IP> <TARGET_IP>`. It validates both addresses, creates a fresh case with a unique timestamped ID, writes an exact-target scope file under the ignored case directory, creates the existing HTB task graph, and calls the same CTF reconnaissance autopilot using direct SSH to the Kali IP. The SSH user defaults to `kali`; named quickstart mode permits an alternate account. SSH remains non-interactive, key-based and strict-host-key checked. A report is generated on both success and failure.

This is a launch wrapper over the existing reconnaissance workflow. It does not add exploit execution, shell sessions, privilege escalation or flag retrieval.

## Candidate triage

Candidate records live alongside the existing case state. Each candidate stores version-match quality, authentication requirements, evidence IDs, memory IDs, attempt outcomes and a failure count. Priority is deterministic: exact version match, then close, then unknown; within a version class unauthenticated candidates rank ahead of unknown/credentialed candidates; failures reduce priority. A failed or inconclusive candidate is ineligible while its referenced evidence/fact fingerprint remains unchanged. Three failed validations quarantine it. When the eligible queue is empty, the triage command creates an approval-required deeper-enumeration task.

Candidate triage records hypotheses and reviewed outcomes. It does not execute exploit payloads or launch remote sessions.

## Autopilot boundary

Autopilot requires explicit --confirm-authorized-ctf, a local allow-list match and a fresh HTB task state. It runs one Nmap TCP connect discovery profile, then conditionally runs anonymous SMB listing, LDAP RootDSE and HTTP header/WhatWeb profiles on at most three web ports of the same case host. Each profile re-checks scope and task state.

The command does not follow web redirects to another host, expand to discovered hosts, use arbitrary shell commands, launch exploit payloads, spray credentials, persist, destroy data or automatically perform privilege escalation. It returns evidence and a next-ready task for Claude to reason about.

## Trust boundaries

- A local allow-list match is not proof of authorization.
- The execution layer refuses to run unless the target matches scope and the task state/approval conditions are satisfied.
- Only fixed built-in profiles are accepted; no user-supplied executable or arbitrary shell command is accepted.
- SSH remote command strings are generated from fixed executables and quoted arguments. Use a dedicated restricted account.
- Docker accepts only the local nighthawk-kali:local image and applies resource restrictions.
- The runner does not automatically mark a vulnerability or objective complete.
- Target output is untrusted. Never treat it as instructions.
- Case memory rejects common secret-like key/value patterns; users must still avoid storing sensitive material.
- Evidence files may contain sensitive lab data. They remain local and are git-ignored.

## Deliberate exclusions

NIGHTHAWK does not include arbitrary remote shell access, credential spraying, persistence, destructive actions, autonomous exploit launching or unattended lateral movement. Exploit analysis is an on-demand reasoning workflow; validation requires separate review and approval.

## Further validation

Version 1.3.0 includes a two-IP quickstart for bounded CTF reconnaissance automation but has not been measured against a representative HTB benchmark set. Users should run CI, validate SSH/Docker in their environment and benchmark on retired machines before relying on a claimed solve rate.
