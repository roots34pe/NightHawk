---
name: windows-ad
description: Research Windows local privilege and Active Directory misconfiguration hypotheses from NIGHTHAWK evidence.
disable-model-invocation: true
---

# Windows and Active Directory research

- Confirm the case scope includes the relevant host/domain and that the evidence belongs to the exact target.
- Build a directory map only from observed domain, DNS, LDAP, SMB, Kerberos and host information.
- Delegate local Windows host-audit evidence to `nighthawk-windows-privesc-researcher`.
- Track identities, groups, computers, SPNs, sessions, delegation settings, ACLs, service context, scheduled tasks, token privileges and installer policy as separate evidence-backed observations.
- Research applicable Microsoft documentation, vendor advisories and patch/build details.
- Distinguish a policy indicator or unusual privilege from a confirmed attack path.
- Use `nighthawk-hypothesis-validator` to challenge material claims.
- Record supporting evidence, missing facts, confidence and safe read-only follow-up checks in case memory.

Do not conduct password spraying, execute exploits, abuse tokens/ACLs/delegation, establish shells, persist, make destructive changes or test outside the authorized domain/lab. Do not claim SYSTEM or administrator access without independent evidence of the effective identity.
