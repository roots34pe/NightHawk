# NIGHTHAWK upstream capability integration matrix

NIGHTHAWK uses an adapter-and-pattern approach rather than merging entire repositories or runtimes.

| Upstream | Capability to adopt | NIGHTHAWK implementation boundary | Decision |
|---|---|---|---|
| Community Tools | HTB workflow and coordinator/validator separation | One Claude orchestrator plus local task graph; independent validation only when useful | Adopt design patterns |
| Kali Pentest | Tool inventory, playbook taxonomy, Kali connection patterns | One future Kali adapter; do not duplicate SSH and Docker runtimes | Evaluate selected patterns |
| Pentest-Agent | Planning, deduplication, structured results and validation | Python task engine, fingerprints and compact memory | Adopt compatible patterns |
| CTF-Agent | Session handoff and long-run continuity | Local case state and compact summaries; no separate LLM gateway | Adopt continuity patterns |
| Kali Skill | Kali host operational checks | Future optional SSH adapter configuration | Avoid duplicate runtime |
| Claude-BugHunter | Web-security knowledge organization | Optional web specialist skills loaded on demand | Selective knowledge review |

## What "unified" means

- One case format and one target/scope model.
- One task graph and status vocabulary.
- One evidence registry with content hashes.
- One action fingerprint format.
- One compact summary for session handoff.
- One execution adapter interface when Kali control is added.
- Specialist skills contribute domain-specific reasoning without creating separate always-on agents.

## What it does not mean

- It does not mean six AI agents running at once.
- It does not mean copying every source file, script, payload or wordlist.
- It does not mean a benchmark result from one project predicts HTB solve performance.
- It does not enable autonomous command execution in version 0.2.

All upstream code and skill content remains excluded from the repository until file-level licensing, attribution, dependency and security review is complete.
