---
name: htb
description: Start or continue an authorized Hack The Box machine workflow using NIGHTHAWK 1.1.
disable-model-invocation: true
---

# HTB workflow

1. Confirm the machine is assigned/active and the user supplied the target.
2. Confirm this is an authorized HTB/CTF/lab target.
3. Add only the exact target to ignored config/scope.yaml and validate it.
4. Initialize a local case with nighthawk case-init.
5. Generate the idempotent task graph with nighthawk plan --profile htb-basic.
6. For an explicitly authorized machine, run /autopilot to automate bounded single-target reconnaissance.
7. Use nighthawk summary to restore compact context after a break.
8. Follow READY tasks in dependency order; use the matching specialist skill only when needed.
9. Review evidence and ask for separate approval before exploit or state-changing validation steps.
10. Verify the objective directly and stop when authorization becomes unclear.

Autopilot performs discovery and read-only enumeration only. Arbitrary shell commands, automated exploit execution, credential attacks and persistence are not part of this release.
