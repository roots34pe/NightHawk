# Upstream integration audit — 1.0.0

NIGHTHAWK adopts selected architecture patterns and implements original adapters. It does not vendor the upstream projects wholesale.

| Project | Evaluated capability | NIGHTHAWK use | Reuse status |
|---|---|---|---|
| transilienceai/communitytools | HTB workflow, coordinator/executor/validator separation, Kali container concepts | Single orchestrator skill, dependency task graph, optional validation skill | Design patterns only |
| x-glacier/kali-pentest | Kali tool inventory, playbooks, SSH and Docker operation | Five fixed discovery/read-only profiles and controlled SSH/Docker runner | Original adapter implementation |
| marvang/ctf-agent | Docker-oriented CTF workflow, session logging and context handoff | Local JSON case state, compact summaries and benchmark metrics | Design patterns only; no code copied |
| isaacs-12/pentest-agent | Planner/executor/analyzer, deduplication and structured validation | Python task graph, action fingerprints, result parsers and validator skill | Design patterns only |
| DC205/kali-skill | SSH operation of a dedicated Kali host | SSH alias configuration and Kali specialist workflow | Design patterns only |
| elementalsouls/Claude-BugHunter | Web-security skill organization | On-demand web specialist and web workflow taxonomy | No source/content copied |

## Review conclusions

- Do not run separate always-on AI agents for each specialist. Use one orchestrator and load focused skills on demand.
- Do not duplicate SSH and Docker implementations. NIGHTHAWK exposes one fixed runner interface.
- Use Python for deterministic task management, parsing, hashes and report generation.
- Keep upstream source trees, scripts, payloads, wordlists and nested skills out until separately audited.
- Benchmark performance empirically. An upstream project's benchmark claim is not proof of NIGHTHAWK performance.

## Integration boundary

The 1.0 runner supports only Nmap TCP connect discovery, HTTP headers, WhatWeb fingerprinting, anonymous SMB listing and LDAP RootDSE queries. It does not provide arbitrary shell access, credential attacks, autonomous exploitation or persistence.
