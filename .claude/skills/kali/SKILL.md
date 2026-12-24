---
name: kali
description: Configure and troubleshoot the dedicated Kali Linux runner used by NIGHTHAWK.
disable-model-invocation: true
---

# Kali runner workflow

- Prefer one dedicated Kali VM and one SSH connection alias.
- Use key-based SSH authentication and strict known_hosts verification; never put passwords or private keys in the repository.
- Start with nighthawk doctor for local tool availability.
- For SSH, configure the host alias in the user's SSH config and verify connectivity manually.
- For Docker, build the supplied local image with docker/Dockerfile; use only nighthawk-kali:local.
- NIGHTHAWK 1.0 offers only built-in Nmap TCP connect, HTTP headers, WhatWeb, anonymous SMB listing and LDAP RootDSE profiles.
- Each invocation requires a scope match, an in-progress approval-required task and explicit --approve.
- No arbitrary shell runner, exploit runner, credential attack or persistence operation is available.
