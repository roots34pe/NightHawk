# Security policy

NIGHTHAWK is for assigned HTB/TryHackMe machines, authorized CTFs, local intentionally vulnerable labs and systems with explicit written authorization.

## Supported execution boundary

Version 1.0 runs only fixed discovery/read-only profiles through a preconfigured SSH alias or the locally built nighthawk-kali:local Docker image. Each invocation requires an in-scope target, an in-progress task marked approval-required, and an explicit --approve flag.

NIGHTHAWK does not expose arbitrary shell execution, credential spraying, persistence, destructive actions, data exfiltration or unattended exploit execution.

## Data handling

- Do not commit scope files, VPN profiles, SSH keys, passwords, tokens, session cookies, customer data or case evidence.
- HTTP cookie and authorization headers are redacted in stored output.
- Keep case evidence local and review it before sharing.

## Reporting a vulnerability in NIGHTHAWK

Use the repository's private security reporting mechanism once configured. Do not publish exploit details in public issues.
