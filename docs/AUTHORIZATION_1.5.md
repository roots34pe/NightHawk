# NIGHTHAWK 1.5 authorization and manual execution gates

## Scope is always authoritative

Every host-audit and manual-review operation re-reads the case target and scope file. An out-of-scope target is rejected before any SSH request or approval prompt. Approval cannot override scope. Hostnames are exact matches; CIDR entries are supported for IPs.

## Automated read-only host audits

After a foothold or target SSH account already exists, run:

~~~bash
nighthawk host-audit --case runs/<case-id> --scope runs/<case-id>/scope.yaml \
  --kali-ip <KALI_IPV4> --target-user <TARGET_USER> --os linux --approve

nighthawk host-audit --case runs/<case-id> --scope runs/<case-id>/scope.yaml \
  --kali-ip <KALI_IPV4> --target-user <TARGET_USER> --os windows --approve
~~~

The command uses key-based SSH from the operator machine to Kali, then to the exact case target. Linux checks identity, OS release, non-interactive sudo policy, SUID inventory in standard binary directories, file capabilities in standard binary directories, writable scheduled-task/application paths and systemd timers. Windows checks token privileges, OS metadata, a bounded service inventory, scheduled tasks, AlwaysInstallElevated policy values and local Administrators membership. All target operations are read-only.

The target SSH key and host key must already be configured on Kali. Windows requires OpenSSH Server with a usable PowerShell command environment. Many HTB machines expose only an interactive shell and do not offer SSH; for those, collect authorized read-only output manually and register it as evidence.

Audit output is bounded and stored as local evidence with restrictive file permissions. Heuristic findings are leads for review, not proof of exploitability.

## Human approval log for manual stages

Exploit and privilege-escalation execution remain outside NIGHTHAWK. Record the operator decision before performing those actions manually.

Exploit candidate:

~~~bash
nighthawk manual-approval --case runs/<case-id> \
  --scope runs/<case-id>/scope.yaml --stage exploit --decision approve \
  --candidate-id C001 --evidence E001 --reason "Reviewed evidence and target assignment."
~~~

Privilege-escalation review:

~~~bash
nighthawk manual-approval --case runs/<case-id> \
  --scope runs/<case-id>/scope.yaml --stage priv-esc --decision approve \
  --evidence E002 --reason "Reviewed host-audit indicators for manual validation."
~~~

Approval requires typing the exact phrase, for example `APPROVE EXPLOIT 10.10.11.23` or `APPROVE PRIV-ESC 10.10.11.23`. Denial is recorded without that prompt:

~~~bash
nighthawk manual-approval --case runs/<case-id> \
  --scope runs/<case-id>/scope.yaml --stage priv-esc --decision deny \
  --evidence E002 --reason "Insufficient evidence."
~~~

Decision records are hash chained in case state and included in the report. This is an operator audit trail only: it does not launch a payload, grant OS privileges, or authorize an automated executor. A local scope-file match is not proof of platform authorization; verify the current HTB assignment and rules.

## Inspect decisions

~~~bash
nighthawk manual-decisions --case runs/<case-id>
nighthawk report --case runs/<case-id>
~~~
