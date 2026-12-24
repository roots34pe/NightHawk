# NIGHTHAWK operating model

## One orchestrator, not an agent swarm

Claude Code remains the only routine reasoning orchestrator. Specialist skills are focused instruction sets and are loaded on demand. A separate subagent is reserved for work that benefits from independent context, such as a second-opinion validation or a large isolated code review.

## Local state

Each case stores one case.json file and an evidence directory:

~~~text
runs/<case-id>/
  case.json
  evidence/
    scan.xml
    http-response.txt
~~~

case.json stores case metadata, task graph and dependencies, structured facts/hypotheses/findings, action fingerprints and evidence references. Do not store raw scan output in case.json; keep it in evidence files.

## Action deduplication

Action fingerprints are SHA-256 hashes of target, tool identifier and sorted parameters. NIGHTHAWK stores the hash but not the parameter values. Equivalent registrations return the existing record.

This avoids duplicate planned work, but it is not a scan cache with guaranteed freshness. Before reusing an old result, consider target changes, elapsed time, changed scan options and engagement phase.

## Task state

Tasks move through pending, in_progress, completed, blocked or skipped. A task can become in_progress/completed only after dependencies are completed or skipped. The HTB baseline plan is idempotent: rerunning plan does not append a second copy.

## Evidence handling

Evidence files must already exist under the case evidence directory. Registering evidence calculates SHA-256 and size; it does not copy, upload, execute or parse the file.

## Resource policy

- One Kali VM or dedicated host.
- No always-on model agents.
- Start sequentially.
- At most two independent tasks may be considered for parallel execution in a future adapter; the 0.2 CLI does not launch parallel jobs.
- Use tool output filters and structured parsers before passing findings to Claude.
- Keep large raw output out of model context.

## Current limitation

Version 0.2 is a planning, memory and evidence foundation. The user still runs commands manually in Kali. The action registry does not execute commands. The SSH and Docker adapters are future work.
