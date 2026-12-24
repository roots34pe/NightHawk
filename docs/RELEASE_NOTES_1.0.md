# NIGHTHAWK 1.0.0 release notes

## Included capabilities

- Single Claude Code orchestrator and on-demand specialist skill set.
- Local case/task graph, dependency checks and compact state summary.
- Structured memory, duplicate action fingerprints and evidence hashing.
- SSH runner using strict host-key checking and preconfigured SSH aliases.
- Hardened local Docker runner using the nighthawk-kali:local image.
- Fixed profiles: Nmap TCP connect top-1000, HTTP headers, WhatWeb, anonymous SMB listing, LDAP RootDSE.
- Nmap XML and HTTP header parsers.
- HTTP cookie and authorization header redaction in stored output.
- Deterministic Markdown reports.
- Per-configuration benchmark recording for solve rate, elapsed time, CPU, tokens and RSS.
- GitHub Actions tests for Python 3.11 and 3.12.

## Safety and operating boundaries

- Every active profile requires the target to be present in the local scope file, a task already in_progress and marked approval-required, and explicit --approve.
- No arbitrary shell command, automatic exploit execution, credential spraying, persistence, destructive action or data exfiltration functionality is included.
- SSH assumes a trusted SSH config and known_hosts file. Docker assumes a trusted locally built image.
- No claim of HTB solve rate is made; benchmark results must be collected empirically.

## Release validation

The repository includes unit tests and a CI workflow. Environment-specific SSH and Docker integration must be verified on the operator's Kali host before use.
