---
name: autopilot
description: Run NIGHTHAWK's bounded autonomous CTF reconnaissance workflow and hand findings to the agentic research coordinator.
disable-model-invocation: true
---

# NIGHTHAWK CTF reconnaissance

## Preconditions
- Confirm the user states this exact target is their currently assigned HTB/CTF/lab target.
- Confirm the exact target is in the local scope file and matches the active case.
- Confirm the Kali SSH alias or supported local Docker runner is configured.
- Do not infer authorization from an IP being present in the scope file alone.

## Run
Use the existing case and task plan. The current command executes only bounded single-target reconnaissance:

~~~bash
nighthawk autopilot --case runs/<case-id> --scope config/scope.yaml \
  --runner ssh --ssh-host kali-lab --confirm-authorized-ctf
~~~

Use `--runner docker` only on a supported Linux Docker host with the local image built.

## Current behavior
- Nmap TCP connect discovery against the exact case target.
- Anonymous SMB share listing only when SMB ports are open.
- LDAP RootDSE query only when LDAP ports are open.
- HTTP headers and low-aggression WhatWeb checks on at most three common web ports.
- Bounded sequential execution, evidence hashes and task updates.

## After reconnaissance
1. Inspect the recorded evidence and task state.
2. Invoke `/agentic-research` to delegate service and vulnerability research to the specialist subagents.
3. Reconcile findings, register evidence-backed candidates and select the next supported read-only research task.
4. Report remaining unknowns and any need for authenticated host audit.

## Stop conditions
Stop on an out-of-scope target, runner error, parsing failure, task-state mismatch or ambiguous case state. Do not silently retry failed actions or reuse stale output.

## Boundary
Autopilot remains reconnaissance-only. Agentic research adds research delegation and evidence correlation; it does not add arbitrary shell access, exploit execution, credential attacks, persistence, lateral movement or automated privilege escalation.
