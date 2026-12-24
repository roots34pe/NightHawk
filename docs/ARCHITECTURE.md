# NIGHTHAWK architecture — 0.2

## Core design

NIGHTHAWK uses a single Claude Code orchestrator, an on-demand skill library, a deterministic local Python intelligence layer, and one Kali execution environment.

~~~text
User
  |
  v
Claude Code (one primary context)
  |
  v
NIGHTHAWK orchestrator skill
  |-- Scope gate
  |-- Task planner / dependency graph
  |-- Compact structured memory
  |-- Action fingerprint registry
  |-- Evidence metadata and result summaries
  |-- On-demand specialist skills
  |
  v
Kali VM (one execution environment; user-operated in 0.2)
  |
  v
Evidence files -> parser/summary -> validation -> report
~~~

## Token and CPU efficiency

- No always-running agents or background workers.
- One primary model context for routine work.
- Specialist skills load only when relevant.
- Local JSON state avoids additional model calls for planning, deduplication and memory.
- Store hashes, metadata and concise findings instead of duplicating raw terminal output in prompts.
- Python performs deterministic validation and bookkeeping.
- Default to sequential work; parallelize only independent, resource-bounded tasks.
- Reuse action fingerprints to avoid repeating equivalent scans. A fingerprint is not a guarantee that the target has not changed; operators must consider freshness and context before reuse.

## Components

| Component | Responsibility | Status |
|---|---|---|
| Scope gate | Local IP/CIDR/exact-host allow-list | Implemented |
| Case workspace | Local case state and evidence directory | Implemented |
| Planner | Idempotent HTB task graph and dependencies | Implemented |
| Structured memory | Facts, hypotheses, findings and assumptions | Implemented |
| Action registry | SHA-256 parameter fingerprints; no raw args persisted | Implemented |
| Evidence registry | SHA-256, size, local relative path | Implemented |
| Compact summary | Ready tasks, counts, last eight memory records | Implemented |
| Kali SSH/Docker execution | Controlled adapter, approvals, limits | Planned |
| Specialist skills | Web, Linux, Windows/AD, reversing, forensics | Planned |

## Trust boundaries

- Claude's plan is advisory; local scope validation and human approval are separate controls.
- Target output is untrusted and must never be treated as prompt instructions.
- Case state must not contain passwords, tokens, keys or session cookies.
- Evidence paths must remain inside the case evidence directory.
- An action fingerprint identifies equal target/tool/parameter tuples; it does not prove a previous action is still fresh.
- The 0.2 action registry records intent only. It does not execute commands or connect to Kali.
- Do not expose unrestricted shell access to a future model-controlled adapter.

## Roadmap

- 0.1: Claude skills, scope validation, CLI doctor.
- 0.2: local planner, task DAG, compact memory, action/evidence registries.
- 0.3: controlled Kali SSH adapter with command allow-list, argument arrays, timeout, output cap and explicit approval.
- 0.4: service-specific specialist skills and deterministic parsers.
- 0.5: bounded validation workflows and evidence-backed reporting.
- 0.6: benchmark suite on local intentionally vulnerable labs and retired/authorized CTF targets.
- 1.0: measured autonomy only for bounded workflows with tested stop conditions and audit logs.
