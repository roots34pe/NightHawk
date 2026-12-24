# NIGHTHAWK architecture

## Design goals

1. Claude Code is the primary interaction and reasoning surface.
2. Kali Linux is the tool runtime, isolated from the host where practical.
3. Every workflow is target-scoped, evidence-driven, and interruptible.
4. The orchestration layer is original; upstream projects are optional sources of ideas or adapters.
5. Start with human-reviewed commands. Add controlled execution only after threat modelling and tests.

## Logical components

```text
User
  |
  v
Claude Code project skills (.claude/skills/)
  |
  v
NIGHTHAWK workflow coordinator
  |-- Scope gate (local allow-list + explicit authorization confirmation)
  |-- Planner (phase/task/evidence/stop condition)
  |-- Specialist prompts (recon, web, Linux, Windows/AD, forensics, reversing)
  |-- Evidence and notes model
  |
  v
Execution adapter (future; disabled in 0.1.0)
  |-- Kali VM over SSH OR disposable Kali container
  |-- Command allow-list, argument arrays, timeout/output limits
  |-- Human approval gate for active/high-impact actions
  |
  v
Structured results + validation + report
```

## Trust boundaries

- Claude's plan is advisory; the scope gate and human approval are independent controls.
- Target output is untrusted input and must not be treated as prompt instructions.
- Credentials are never stored in repository files or case notes.
- A local allow-list match is not proof of legal authorization.
- Future execution adapters must not expose unrestricted shell access to the model.

## Planned specialist skills

| Skill | Responsibility | Initial state |
|---|---|---|
| HTB coordinator | Case setup, phase orchestration, evidence | Implemented |
| Recon | Network/service discovery planning | Implemented |
| Kali operator | Environment checks and command review | Implemented |
| Web | HTTP/application enumeration | Planned |
| Linux | Linux foothold and privilege escalation reasoning | Planned |
| Windows/AD | Windows and Active Directory enumeration | Planned |
| Reversing | Binary triage and reverse engineering | Planned |
| Forensics | PCAP, disk, memory, artifact triage | Planned |
| Validator | Reproduce findings, verify flags/evidence | Planned |

## Execution roadmap

- 0.1: skills, scope validation, CLI doctor, tests.
- 0.2: case workspace and evidence metadata; no remote execution.
- 0.3: optional SSH adapter with command allow-list, timeout, output cap, explicit approval.
- 0.4: Docker/Kali adapter and reproducible tool profiles.
- 0.5: specialist workflows and structured result schema.
- 0.6: benchmark harness using intentionally vulnerable local labs and retired/authorized CTF targets.
- 1.0: autonomy only for bounded tasks with tested controls and user-visible logs.
