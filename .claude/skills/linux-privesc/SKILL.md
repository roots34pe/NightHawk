---
name: linux-privesc
description: Research Linux local privilege-misconfiguration hypotheses from NIGHTHAWK read-only audit evidence.
disable-model-invocation: true
---

# Linux privilege posture research

Use only after a read-only host audit is available for the exact authorized case target.

1. Delegate the audit evidence to `nighthawk-linux-privesc-researcher`.
2. Analyze identity/groups, sudo policy output, SUID/SGID inventory, file capabilities, scheduled jobs, systemd timers, writable paths and OS/kernel metadata when present.
3. Require exact evidence IDs for every proposed finding.
4. Research applicable vendor advisories and trusted technical references, including version/build and mitigation details.
5. Distinguish an interesting permission from a confirmed privilege path.
6. Ask `nighthawk-hypothesis-validator` to review high-impact claims.
7. Store concise, evidence-backed hypotheses in NIGHTHAWK case memory and candidate tracking.

Report likely impact, prerequisites, conflicting evidence, confidence and additional read-only checks. Never claim root access without independent evidence showing the effective identity.

Do not provide or execute exploit commands, payloads, scripts or a step-by-step path to abuse sudo, SUID/SGID, capabilities, cron, systemd, writable paths, credentials or kernel flaws to obtain elevated privileges.
