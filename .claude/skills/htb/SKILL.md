---
name: htb
description: Start or continue an authorized Hack The Box machine workflow using NIGHTHAWK's unified planner.
disable-model-invocation: true
---

# HTB workflow

1. Confirm the machine is assigned/active and the user supplied the target.
2. Confirm this is an authorized HTB/CTF/lab target.
3. Add only the exact target to the ignored config/scope.yaml and validate it.
4. Initialize a local case with nighthawk case-init.
5. Generate the idempotent task graph with nighthawk plan --profile htb-basic.
6. Use nighthawk summary to restore context after a break or compaction.
7. Follow READY tasks in dependency order; ask before actions marked approval-required.
8. Register action fingerprints to avoid repeating equivalent checks. Registration never executes commands.
9. Store concise evidence-backed facts; keep raw logs in the local evidence folder.
10. Verify the objective directly and stop when complete or when authorization becomes unclear.

Do not perform persistence, destructive actions, data exfiltration, or testing against unrelated systems.
