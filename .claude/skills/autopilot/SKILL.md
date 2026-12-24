---
name: autopilot
description: Run NIGHTHAWK's bounded autonomous reconnaissance workflow on an explicitly assigned HTB/CTF target.
disable-model-invocation: true
---

# NIGHTHAWK CTF autopilot

This skill automates the scoped reconnaissance stage, not unrestricted exploitation.

## Preconditions

- Confirm the user states this exact target is their currently assigned HTB/CTF/lab target.
- Confirm the exact target is in the local config/scope.yaml file.
- Confirm Kali SSH alias or local Docker runner is configured.
- Do not infer authorization from an IP being present in the scope file alone.

## Run

Use the existing case and task plan. Explain that this run performs an Nmap top-1000 TCP connect scan and conditionally executes read-only SMB, LDAP and web discovery profiles.

Example:

~~~bash
nighthawk autopilot --case runs/<case-id> --scope config/scope.yaml \
  --runner ssh --ssh-host kali-lab --confirm-authorized-ctf
~~~

For Docker on a supported Linux host, use --runner docker instead.

## Behavior

- One exact case target only. No discovered-host expansion or pivoting.
- Nmap initial service discovery.
- SMB anonymous share listing only if 139/445 is open.
- LDAP RootDSE query only if 389/636/3268/3269 is open.
- HTTP headers and low-aggression WhatWeb checks on at most three common web ports.
- One primary runner, sequential execution, bounded timeout and captured output.
- Store evidence hashes and concise observations; update the task graph.
- Return the next ready task (usually hypotheses) for Claude to reason about.

## Stop conditions

Stop on an out-of-scope target, runner error, parsing failure, task-state mismatch or ambiguous case state. Do not automatically retry failed actions or silently reuse stale output.

## Exploitation boundary

Do not autonomously execute exploit payloads, arbitrary shell commands, password attacks, persistence, destructive operations or privilege escalation. Analyze evidence and propose a narrow validation plan. Any exploit or state-changing step requires separate, explicit user approval and a suitable authorized lab playbook.
