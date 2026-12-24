# NIGHTHAWK agentic research preview

## Purpose

This preview adopts selected CAI architecture patterns—specialist agents, delegation, independent review, and iterative reasoning—using original NIGHTHAWK instructions and its existing case/evidence model.

It does not import or vendor CAI source code and does not add CAI as a dependency.

## What is included

- `.claude/agents/nighthawk-vulnerability-researcher.md`: service/CVE research from recorded evidence.
- `.claude/agents/nighthawk-linux-privesc-researcher.md`: analysis of read-only Linux host-audit results.
- `.claude/agents/nighthawk-windows-privesc-researcher.md`: analysis of read-only Windows host-audit results.
- `.claude/agents/nighthawk-hypothesis-validator.md`: independent challenge of claims and false-positive review.
- `.claude/skills/agentic-research/SKILL.md`: coordinator workflow for delegation, reconciliation and case updates.

The workers use read/search tools only. They cannot run shell commands or target-facing tools. The coordinator continues to use NIGHTHAWK's case records, evidence IDs, candidate ranking and existing read-only profiles.

## Workflow

1. NIGHTHAWK collects the existing bounded reconnaissance evidence.
2. The coordinator delegates service research to one or more vulnerability researchers.
3. Once authenticated access already exists, NIGHTHAWK can collect its existing fixed read-only Linux or Windows host audit.
4. The corresponding privilege-research agent analyzes the audit results and public advisories.
5. The validator independently reviews high-impact hypotheses.
6. The coordinator records evidence-backed candidates and next safe investigation tasks in the case.
7. NIGHTHAWK produces the final report with remaining uncertainties and operator-facing validation notes.

## CAI design mapping

| CAI design concept | NIGHTHAWK implementation |
|---|---|
| Specialized agents | Project subagents under `.claude/agents/` |
| Handoffs / delegation | Coordinator assigns focused evidence sets to specialists |
| Agent-as-tool pattern | Specialists return structured findings to the coordinator |
| ReAct-style iteration | Coordinator observes evidence, researches, updates case state, and selects the next safe task |
| Tracing / memory | Existing case memory, evidence registry, action fingerprints and report |
| Human oversight | Existing approval records remain available for manual steps |

## Important distinction

This is an **agentic research and analysis layer**, not an autonomous exploitation engine. It does not launch proof-of-concept code, create shells, execute arbitrary target commands, or perform privilege escalation. It can research exploitability, affected versions, prerequisites, mitigations, evidence gaps and safe validation questions, but execution remains outside this preview.

## Loading

Open the repository root in Claude Code. Project subagents in `.claude/agents/` are available for delegation. Invoke the workflow using:

```text
/agentic-research
```

Claude Code's custom subagent format is documented at https://code.claude.com/docs/en/sub-agents.
