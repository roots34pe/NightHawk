# NIGHTHAWK 1.3 two-IP quickstart

## Command

~~~bash
nighthawk <KALI_IPV4> <TARGET_IPV4>
~~~

Example:

~~~bash
nighthawk 192.0.2.20 198.51.100.23
~~~

The first address is the Kali SSH host; the second is the single target. The default SSH account is `kali`.

## What the launcher does

1. Validates that both inputs are IPv4 addresses and are different.
2. Creates a uniquely named case under `runs/`.
3. Writes an exact one-target `scope.yaml` inside that case (the file remains local and ignored by Git).
4. Creates the existing HTB task graph.
5. Uses non-interactive SSH with strict host-key checking to run the current Kali reconnaissance autopilot.
6. Runs the existing Nmap TCP connect scan and conditional SMB, LDAP, HTTP-header and WhatWeb checks.
7. Writes `report.md` and preserves the case if SSH or reconnaissance fails.

The named form is also available:

~~~bash
nighthawk quickstart --kali-ip 192.0.2.20 --target 198.51.100.23 --ssh-user kali
~~~

## Prerequisites

- OpenSSH client on the machine running NIGHTHAWK.
- Kali SSH server reachable from that machine.
- Key-based, non-interactive login for the selected Kali user.
- Kali host key already present in known_hosts; host-key checking is not disabled.
- Kali has the tools required by the discovered services: nmap, curl, whatweb, smbclient and ldapsearch.

The quickstart does not prompt for passwords. Set up SSH access before running it. A non-default Kali account can be passed with the named form and `--ssh-user`.

## Current scope

This launcher invokes the existing bounded discovery and read-only enumeration workflow. It does not add exploit execution, shell establishment, privilege escalation, or user.txt/root.txt retrieval. Its report records reconnaissance findings and the next planner phase rather than claiming a completed machine.
