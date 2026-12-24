# NIGHTHAWK operating model — 1.0.0

## One orchestrator

Claude Code is the primary reasoning surface. The orchestrator skill coordinates local case state. Specialist skills are loaded only when relevant; they are not independent always-on agents.

## Local case layout

~~~text
runs/<case-id>/
  case.json
  evidence/
    <timestamp>-<profile>-<runner>.txt
  report.md
~~~

case.json stores case metadata, task graph and dependencies, structured facts/hypotheses/findings, action fingerprints and evidence references. Raw output is kept in evidence files rather than case memory. The run and evidence directories are git-ignored.

## Task model

Tasks move through pending, in_progress, completed, blocked or skipped. A task can become in_progress/completed only after dependencies are completed or skipped. Active runner tasks must be marked in_progress and approval-required.

The baseline HTB plan is idempotent: rerunning plan does not append a second copy.

## Action deduplication

Action fingerprints are SHA-256 hashes of target, tool/profile and normalized runner parameters. Raw command parameter values are not stored. Equivalent registrations return the existing record. Use --refresh only when a repeat is justified.

A fingerprint is not a freshness guarantee. Consider elapsed time, target changes, scan options and engagement phase before reusing results.

## Evidence

Evidence is already present in the case evidence folder before it is registered. NIGHTHAWK computes SHA-256 and size and records a relative path. It does not upload evidence. HTTP cookie and authorization headers are redacted before saved output. Avoid recording secrets in manual memory or benchmark notes.

## Resource policy

- One Kali VM or a single local Docker runner.
- No always-on AI agents.
- Sequential tasks by default.
- Local parsing and summarization before model-context ingestion.
- Fixed timeout and bounded evidence output on built-in profiles.
- Benchmark token, CPU and memory metrics only when actually measured.

## Runners

SSH uses an alias in the user's OpenSSH config, key-based authentication, strict host-key checking and a dedicated Kali account. Docker uses only the locally built NIGHTHAWK image, host networking, a read-only filesystem, dropped capabilities, a non-root UID and CPU/memory/PID limits.

## Version 1.0 limitations

The runner provides built-in discovery/read-only profiles, not a general shell or exploit launcher. It does not automatically exploit a finding, mark a vulnerability confirmed, or mark a task complete. Those decisions require human review and evidence.
