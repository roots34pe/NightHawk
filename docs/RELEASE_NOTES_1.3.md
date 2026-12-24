# NIGHTHAWK 1.3.0

## Two-IP Kali quickstart

- Added the bare CLI form: `nighthawk <KALI_IPV4> <TARGET_IPV4>`.
- Added named form: `nighthawk quickstart --kali-ip ... --target ... [--ssh-user kali]`.
- Added direct-IP SSH login with configurable username, defaulting to `kali`.
- The launcher creates a timestamped case and an exact-target, case-local scope file.
- The launcher creates the existing HTB plan, invokes the existing bounded reconnaissance autopilot, and generates a Markdown report.
- Failed SSH/recon runs preserve the case and attempt to write a report.
- Added tests for direct-IP SSH argument construction, input validation, one-target scoping, report creation and CLI shorthand.

This release makes the existing reconnaissance workflow one-command to start. It does not add exploit execution, reverse-shell handling, privilege escalation or flag retrieval.
