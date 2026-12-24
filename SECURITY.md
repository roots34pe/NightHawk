# Security policy

NIGHTHAWK is for assigned HTB/TryHackMe machines, authorized CTFs, local intentionally vulnerable labs and systems with explicit written authorization.

## Supported execution boundary

Version 1.3 supports fixed discovery/read-only profiles through a preconfigured SSH alias or the locally built nighthawk-kali:local Docker image. Manual profile invocations require an in-scope target, an in-progress task marked approval-required, and an explicit --approve flag. The bounded CTF autopilot instead requires --confirm-authorized-ctf, a fresh task graph, and a matching local scope entry; it runs only single-target discovery and read-only SMB, LDAP, and web enumeration. The two-IP quickstart creates an exact one-target local scope and invokes this same bounded autopilot through strict, non-interactive SSH to the supplied Kali IPv4 address.

NIGHTHAWK does not expose arbitrary shell execution, credential spraying, persistence, destructive actions, data exfiltration or unattended exploit execution.

## Data handling

- Do not commit scope files, VPN profiles, SSH keys, passwords, tokens, session cookies, customer data or case evidence.
- HTTP cookie and authorization headers are redacted in stored output.
- Keep case evidence local and review it before sharing.

## Reporting a vulnerability in NIGHTHAWK

Do not publish exploit details or vulnerability reports in public issues. Private vulnerability reporting has not been confirmed as enabled for this repository; until it is configured, contact the repository owner privately through GitHub.
