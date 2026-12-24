---
name: htb
description: Start or continue an authorized Hack The Box machine workflow using NIGHTHAWK 1.0.
disable-model-invocation: true
---

# HTB workflow

1. Confirm the machine is assigned/active and the user supplied the target.
2. Confirm this is an authorized HTB/CTF/lab target.
3. Add only the exact target to ignored config/scope.yaml and validate it.
4. Initialize a local case with nighthawk case-init.
5. Generate the idempotent task graph with nighthawk plan --profile htb-basic.
6. Use nighthawk summary to restore compact context after a break.
7. Follow READY tasks in dependency order; use the matching specialist skill only when needed.
8. For a built-in profile, choose a task already marked approval-required, complete its dependencies, mark it in_progress, and run with --task-id and --approve.
9. Store concise evidence-backed facts; keep raw output in the local evidence folder.
10. Verify the objective directly and stop when complete or authorization becomes unclear.

Only built-in discovery profiles are executable. Arbitrary shell commands and automated exploitation are not part of this release.
