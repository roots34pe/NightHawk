---
name: kali
description: Help inspect and operate the user's Kali Linux environment for authorized CTF work.
disable-model-invocation: true
---

# Kali environment workflow

- Start with `nighthawk doctor` from the NIGHTHAWK repository.
- For remote Kali, ask the user to verify SSH connectivity manually; do not request or store passwords or private keys in chat.
- Prefer a dedicated Kali VM or container with a disposable snapshot.
- Keep target VPN interface and routes isolated from unrelated networks.
- Do not assume a tool is installed because it appears in a playbook; check with `command -v <tool>` on Kali.
- In this release, provide reviewed commands for the user to run. No remote shell or arbitrary command-execution adapter is enabled.
