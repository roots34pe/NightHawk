# NIGHTHAWK 1.1.0 release notes

- Added bounded autonomous CTF reconnaissance mode.
- Added conditional SMB and LDAP read-only enumeration based on discovered ports.
- Added same-host HTTP/HTTPS target overrides for discovered web ports.
- Added a dedicated /autopilot Claude Code skill.
- Autopilot stores evidence, structured observations and task outcomes, then returns the next ready task.
- Autopilot requires explicit --confirm-authorized-ctf, exact local target scope and a fresh case task state.
- Added unit tests for confirmation, scope enforcement, profile selection and web-port caps.

Autopilot is not unrestricted exploitation. It does not execute arbitrary commands, exploit payloads, credential attacks, persistence, destructive actions or privilege escalation.
