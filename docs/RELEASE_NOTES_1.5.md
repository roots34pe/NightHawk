# NIGHTHAWK 1.5.0

## Read-only host auditing and manual execution gates

- Added fixed Linux and Windows host audits through preconfigured key-based SSH from Kali to the exact case target.
- Added heuristic review for Linux sudo policy, SUID inventory, Linux capabilities and writable scheduled-task/application paths.
- Added heuristic review for Windows token privileges, AlwaysInstallElevated policy, potential unquoted service paths and local Administrators membership.
- Added per-invocation approval for host audits, strict scope checks before SSH, bounded output/timeouts and evidence registration.
- Added manual exploit and privilege-escalation approve/deny records. Approval requires an interactive typed confirmation and evidence references; out-of-scope targets are always rejected.
- Added a hash-chained decision history and report integration.
- Exploit execution, payload deployment, shell creation and privilege-escalation execution remain outside NIGHTHAWK.
- Added tests for scope enforcement, audit analysis, approval prompts, deny decisions and decision-chain verification.
