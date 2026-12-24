---
name: windows-ad
description: Assess Windows hosts and Active Directory paths in an explicitly authorized lab.
disable-model-invocation: true
---

# Windows and Active Directory specialist

- Confirm the case scope includes the domain controller, member hosts and relevant subnets before proposing network activity.
- Build a directory map from observed domain, DNS, LDAP, SMB, Kerberos and host information.
- Distinguish anonymous information, authenticated user visibility and privileged directory access.
- Track users, groups, computers, SPNs, sessions, delegation settings, ACLs and trust relationships as separate evidence-backed records.
- For each attack-path hypothesis, identify the specific misconfiguration and evidence that supports it.
- Prefer read-only enumeration and low-impact validation. Ask for approval before password authentication attempts or actions that change directory/host state.
- Do not conduct password spraying, persistence, destructive changes or testing outside the authorized domain/lab.
- Never put passwords, hashes, tickets, tokens or private keys into case memory.
