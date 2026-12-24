---
name: htb
description: Start or continue an authorized Hack The Box machine workflow.
disable-model-invocation: true
---

# HTB workflow

1. Confirm the machine is currently assigned/active and the target IP is supplied by the user.
2. Confirm the engagement is HTB, an official CTF, or another explicitly authorized lab.
3. Create a case directory under `runs/<case-id>/` only after the user approves the case name. Never store VPN keys, passwords, tokens, or private keys.
4. Add the exact target IP/hostname to the ignored `config/scope.yaml`. Do not broaden scope without explicit authorization.
5. Run `nighthawk scope-check --target <target> --scope config/scope.yaml`.
6. Build a staged plan: service discovery, service enumeration, web/application review, foothold hypotheses, privilege-escalation review, validation, and notes.
7. Ask before active scans with meaningful load, exploitation, password attacks, or actions that may modify target state.
8. Record evidence and hypotheses separately. Never claim a flag or vulnerability is confirmed without direct evidence.
9. Stop when the objective is met, the target leaves scope, or authorization is unclear.

Do not perform persistence, destructive actions, data exfiltration, or testing against unrelated systems.
