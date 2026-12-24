# NIGHTHAWK bounded autonomous CTF mode

## Overview

NIGHTHAWK 1.1 adds a one-command CTF reconnaissance autopilot. It executes a fixed, sequential set of single-target discovery profiles and updates the local task graph and evidence registry.

It is intentionally not an unrestricted autonomous exploitation agent.

## Example

~~~bash
nighthawk case-init --id forest --target 10.10.11.23 --scope config/scope.yaml
nighthawk plan --case runs/forest --profile htb-basic

nighthawk autopilot --case runs/forest --scope config/scope.yaml \
  --runner ssh --ssh-host kali-lab --confirm-authorized-ctf
~~~

Use --runner docker only on a supported Linux Docker host with the local nighthawk-kali:local image built.

## What it does

1. Requires explicit --confirm-authorized-ctf and a local exact-target scope match.
2. Completes the scope-confirmation task.
3. Executes Nmap TCP connect service discovery against the case target.
4. Runs anonymous SMB listing only when ports 139/445 are open.
5. Runs an LDAP RootDSE query only when ports 389/636/3268/3269 are open.
6. Runs HTTP header and low-aggression WhatWeb checks on at most three common web ports discovered on that same host.
7. Stores evidence, hashes, concise service observations and task outcomes.
8. Returns the next ready task for Claude Code to analyze (normally foothold hypotheses).

All operations are sequential, bounded by the configured timeout and output capture limit, and use the same case target. Web target overrides must match the exact host in the case. Web profiles do not follow redirects to other hosts.

## What it does not do

- No arbitrary shell or user-supplied executable.
- No subnet sweep, discovered-host pivot, or cross-host redirect following.
- No credential spraying or password attacks.
- No exploit payload execution, persistence, destructive action, data exfiltration or automatic privilege escalation.
- No automatic claim that a vulnerability, foothold or flag has been verified.
- No silent retry or stale action-result reuse. If a previous run is interrupted, inspect the case state and evidence first.

## Approval model

The user confirms the assigned CTF/lab target once with --confirm-authorized-ctf for this bounded reconnaissance pass. This does not authorize targets outside the case host or authorize other future exploit/state-changing actions. The command re-checks local scope immediately before each profile execution.

## Resume policy

Autopilot currently expects a fresh pending discovery/enumeration/web task set. It refuses to restart a partially completed or interrupted run automatically. Review the state with nighthawk summary and nighthawk task-list; do not blindly rerun scans. A later release can add safe per-stage resume from evidence hashes.

## Next ready task

After reconnaissance, Claude Code should inspect the evidence, use only the applicable specialist skill and produce ranked, testable hypotheses. Exploit execution remains a separate reviewed step.
