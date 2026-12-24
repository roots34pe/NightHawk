# Upstream integration audit

Audit date: 2026-12-24. This is a repository-level first pass, not a file-by-file dependency audit. Re-check default branches, licenses, and dependencies before each integration.

| Project | Observed value | Proposed NIGHTHAWK use | Decision |
|---|---|---|---|
| transilienceai/communitytools | Claude Code skills, coordinator/executor/validator roles, documented `/hackthebox` workflow, Kali Docker setup | Study orchestration and HTB workflow design; optional adapter/integration | Reference first; no bulk copy |
| x-glacier/kali-pentest | Kali SSH/Docker skill, tool categories and playbooks, approval gates | Evaluate as optional Kali adapter/playbook source | Reference first; Apache-2.0 compliance required if vendored |
| marvang/ctf-agent | Docker/Kali CTF agent; README documents HTB/VPN mode, Docker Compose and mounted workspace | Study container isolation, session logging and context handoff | Hold; root `LICENSE` not found; no reuse until clarified |
| isaacs-12/pentest-agent | Planner/executor/analyzer pattern, MIT repository license, XBOW benchmark claim | Study task decomposition and validation; do not equate XBOW results with HTB | Reference first |
| DC205/kali-skill | Claude skill for SSH access to a dedicated Kali host; MIT license | Compare SSH workflow and tool inventory | Reference first |
| elementalsouls/Claude-BugHunter | Web/bug-bounty skill bundle; MIT code and CC BY 4.0 content, with upstream attribution notes | Selective inspiration for web workflows; content requires attribution and compatible reuse | Do not bulk copy |

## Audit rules

Before copying any file:
1. Record exact source URL, commit SHA, author/copyright, and applicable license.
2. Check root license plus file-level headers and bundled third-party content.
3. Preserve copyright and license text; add Apache NOTICE material where required.
4. For CC BY 4.0 content, retain attribution, license link, indication of changes, and source link.
5. Inspect scripts, dependencies, installation hooks, telemetry, network calls, and command execution.
6. Prefer an adapter, submodule, or documented optional installation over copying.
7. Maintain a component-level inventory in `UPSTREAM_LICENSES.md`.

A root `LICENSE` does not automatically prove that every vendored payload, wordlist, generated dataset, or nested dependency has the same license. Repository marketing claims and benchmark results are not independently validated here.
