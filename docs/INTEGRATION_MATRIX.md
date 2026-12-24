# NIGHTHAWK upstream capability integration matrix — 1.0

NIGHTHAWK combines selected capabilities and design patterns. It does not merge the upstream repositories wholesale.

| Upstream | Capability | NIGHTHAWK implementation | Status |
|---|---|---|---|
| transilienceai/communitytools | HTB workflow and coordinator/validator separation | One Claude orchestrator and local task graph | Design adopted |
| x-glacier/kali-pentest | Tool inventory, playbooks, Kali connection patterns | Restricted SSH and Docker runners with five built-in profiles | Selected integration patterns |
| isaacs-12/pentest-agent | Planning, deduplication, structured results and validation | Python task graph, fingerprints, parsers and validator skill | Design adopted |
| marvang/ctf-agent | Long-session context handoff and session accounting | Local case memory, compact summary and benchmark recorder | Design adopted; no code copied |
| DC205/kali-skill | Dedicated Kali SSH operation | SSH config alias runner and Kali workflow skill | Selected integration pattern |
| elementalsouls/Claude-BugHunter | Web-security knowledge organization | On-demand web specialist skill | Workflow-inspired; no content copied |

## Unified interfaces

- One case format and target/scope model.
- One task graph and status vocabulary.
- One evidence registry with content hashes.
- One action fingerprint format.
- One compact summary for session handoff.
- One controlled execution boundary.
- Specialist skills provide domain-specific reasoning without creating separate always-on agents.

NIGHTHAWK's Python modules and skills are original implementations; upstream source files, payload libraries, wordlists and bundled content are not redistributed. This keeps the runtime smaller and avoids six competing execution paths.

A root license does not automatically cover every nested skill, payload, generated dataset or dependency. Any future vendoring requires commit-pinned, file-level review.
