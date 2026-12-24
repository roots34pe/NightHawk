---
name: htb
description: Start or continue an authorized Hack The Box machine workflow with NIGHTHAWK's agentic research coordinator.
disable-model-invocation: true
---

# HTB workflow

1. Confirm the machine is assigned/active and the user supplied the exact target.
2. Confirm the exact target is in the local scope file and the case target matches.
3. Initialize or resume the local case and generate the idempotent `htb-basic` task graph.
4. Run `/autopilot` for the existing bounded single-target reconnaissance profiles when the user confirms the assignment.
5. Run `/agentic-research` to delegate evidence-backed service, CVE, Linux and Windows privilege-misconfiguration research to the project subagents.
6. Use `nighthawk summary`, `memory-list`, `candidate-list` and `task-list` to restore compact state after a break.
7. Continue research and supported read-only evidence collection without asking the user to choose every research step.
8. Produce a final report that separates observed facts, candidate hypotheses, validated findings and unresolved questions.

The agentic research workers have read/search access only. Existing target-facing automation is limited to the documented bounded reconnaissance profiles and fixed read-only host audits. Exploit/payload execution, reverse-shell handling and automated privilege escalation are not part of this workflow.
