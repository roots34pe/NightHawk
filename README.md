# NIGHTHAWK

**Claude Code-first, scope-controlled CTF and authorized security-testing framework.**

NIGHTHAWK combines selected architecture patterns from CTF and penetration-testing projects into one lightweight workflow. It uses one primary Claude Code coordinator, optional specialist research subagents, on-demand skills, a deterministic Python intelligence layer, and one controlled Kali runner.

## Version 1.5.0 — read-only host audits and operator-controlled execution gates

### Included

- One orchestrator with on-demand web, Linux, Windows/AD, reversing, forensics, cryptography, exploit-analysis, validation and reporting skills.
- Local target scope gate and case workspace.
- Idempotent HTB task graph with dependencies and status transitions.
- Structured facts, hypotheses, findings and assumptions.
- SHA-256 action fingerprints to flag duplicate planned operations.
- Evidence registry with SHA-256 and file-size metadata.
- Compact session summary and deterministic Markdown report.
- Controlled SSH and local Docker runners.
- Built-in Nmap TCP connect, HTTP headers, WhatWeb, anonymous SMB and LDAP RootDSE profiles.
- Nmap XML and HTTP header parsers; sensitive HTTP headers are redacted in stored output.
- Measured benchmark recorder with per-configuration solve-rate, duration, CPU, token and RSS summaries.
- Python 3.11/3.12 GitHub Actions test workflow.
- Bounded CTF autopilot for single-target Nmap discovery and conditional SMB, LDAP and web enumeration.
- Evidence-backed candidate triage with version-match ranking, authentication preference, failure demotion, evidence-change-aware reconsideration and three-strike quarantine.

### Deliberate limitations

- No arbitrary shell command execution through NIGHTHAWK.
- Autopilot performs bounded autonomous reconnaissance, not unattended exploitation, credential attacks, persistence or destructive operations.
- No automatic Metasploit execution, exploit payload launching, shell establishment or privilege escalation.
- Specialist skills and optional read-only research subagents provide task-specific reasoning; they do not execute target commands.
- Token metrics must be entered from actual provider usage; NIGHTHAWK does not estimate or fabricate them.
- The SSH adapter uses a remote login shell to invoke only fixed built-in profiles. Use a dedicated restricted Kali account.
- Docker host networking is Linux-oriented. For Windows hosts, SSH to a Kali VM is the recommended runner.

Version 1.3.0 added a two-IP reconnaissance launcher; 1.4.0 added authenticated flag collection; 1.5.0 adds read-only Linux/Windows host audits and a human approval ledger for manual stages.


## Experimental agentic research layer

The `feature/agentic-research-orchestration` branch adds a CAI-inspired research workflow using original Claude Code subagent definitions. It delegates service/CVE research, Linux privilege-misconfiguration research, Windows privilege/identity research, and independent hypothesis validation.

Run `/agentic-research` after reconnaissance or a read-only host audit. The coordinator can delegate independent research in parallel, reconcile results against primary sources, register evidence-backed candidates, and continue selecting useful research tasks without requiring the user to direct each handoff.

The subagents are deliberately read/search-only. This preview does not add CAI's exploitation, arbitrary shell, command-and-control, payload, reverse-shell, or automated privilege-escalation execution tools. NIGHTHAWK's existing bounded reconnaissance and fixed read-only host-audit operations remain the target-facing automation.

See [AGENTIC_RESEARCH_PREVIEW.md](docs/AGENTIC_RESEARCH_PREVIEW.md).

## Requirements

- Python 3.11+
- Claude Code
- OpenSSH client for the SSH runner
- Kali Linux VM or dedicated host; alternatively Docker Engine on Linux for the container runner

## Install

~~~bash
python -m venv .venv
# Windows PowerShell:
.venv\Scripts\Activate.ps1
# Linux/macOS:
source .venv/bin/activate

python -m pip install -e ".[dev]"
nighthawk --version
nighthawk doctor
~~~

## Install NIGHTHAWK with APT

For Kali Linux, Debian and Ubuntu, NIGHTHAWK can be installed as a native Debian package from the signed GitHub Pages APT repository.

One-time repository setup:

```bash
sudo apt update
sudo apt install -y curl gnupg
curl -fsSL https://roots34pe.github.io/NightHawk/install.sh | sudo bash
```

Then install and run:

```bash
sudo apt install nighthawk
nighthawk --version
nighthawk doctor
```

Update later with `sudo apt update && sudo apt upgrade nighthawk`.

**Maintainer setup:** before publishing the first version tag, configure the dedicated `APT_GPG_PRIVATE_KEY` and `APT_GPG_PASSPHRASE` GitHub Actions secrets, and enable GitHub Pages with GitHub Actions as the source. See [APT installation and publishing instructions](docs/INSTALL_APT.md). The release workflow signs the APT metadata; it does not use an unsigned or `trusted=yes` repository.

The APT package installs the NIGHTHAWK Python CLI. Claude Code project agents and skills remain in the Git repository and are used from a NIGHTHAWK checkout.

## One-command Kali quickstart

After key-based SSH access to Kali is configured and the Kali host key is already in known_hosts, run:

~~~bash
nighthawk 192.0.2.20 198.51.100.23
~~~

The first IP is the Kali IPv4 address; the second is the one HTB target IPv4 address. The shorthand uses SSH username `kali` by default. It creates a new case, writes a one-target local scope file inside that case, builds the HTB task plan, runs the existing Nmap/conditional SMB/LDAP/web reconnaissance workflow on Kali, and writes `report.md`.

The same operation is available with named arguments:

~~~bash
nighthawk quickstart --kali-ip 192.0.2.20 --target 198.51.100.23 --ssh-user kali
~~~

Prerequisites: the local machine must have OpenSSH; Kali must accept key-based SSH for the selected user; the Kali host key must already be trusted; and Kali must have Nmap, curl, WhatWeb, smbclient and ldapsearch as needed. The quickstart fails closed on SSH errors and preserves the generated case/report for diagnosis.

**Scope of this command:** it automates the currently implemented reconnaissance and read-only enumeration. It does not launch exploits, obtain a shell, perform privilege escalation, or retrieve user.txt/root.txt.

## Authenticated flag collection (1.4.0)

After target SSH access is already configured on Kali, collect standard HTB flags:

~~~bash
nighthawk flags --case runs/<case-id> --scope runs/<case-id>/scope.yaml \
  --kali-ip <KALI_IPV4> --target-user <TARGET_SSH_USER> --kali-ssh-user kali \
  --root-via-sudo
~~~

The target user must already be able to read its own `/home/<user>/user.txt`. The root read uses direct access by default; `--root-via-sudo` explicitly requests only `sudo -n cat -- /root/root.txt`, which succeeds only when passwordless sudo is already configured. Both SSH hops use key-based BatchMode authentication and strict host-key checking. The exact case target is checked against the supplied scope file.

Flag values are printed to the terminal but are not saved into the case. Evidence stores only collection status and SHA-256 hashes. This helper does not establish shells, exploit services or automate privilege escalation; it requires authenticated SSH access to the target.

## NIGHTHAWK 1.5: host audit and manual execution gates

NIGHTHAWK 1.5 adds fixed read-only Linux and Windows host audits after authenticated SSH access is already configured on the target.

Linux:

~~~bash
nighthawk host-audit --case runs/<case-id> --scope runs/<case-id>/scope.yaml \
  --kali-ip <KALI_IPV4> --target-user <TARGET_USER> --os linux --approve
~~~

Windows uses the same command with `--os windows`. Both require key-based SSH from the operator machine to Kali and from Kali to the exact target. The audit checks scope before connecting, stores bounded output as local evidence, and adds heuristic findings to case memory.

Exploit and privilege-escalation execution remain manual and outside NIGHTHAWK. Record a decision with:

~~~bash
nighthawk manual-approval --case runs/<case-id> --scope runs/<case-id>/scope.yaml \
  --stage exploit --decision approve --candidate-id C001 --evidence E001 \
  --reason "Reviewed candidate and evidence."
~~~

Approvals require typing the exact target-and-stage confirmation phrase. Denials are recorded without approval prompts. Out-of-scope targets are rejected before any prompt. Inspect the hash-chained decision history with `nighthawk manual-decisions --case runs/<case-id>`.

The approval ledger is an audit trail for manual actions, not a command executor. NIGHTHAWK does not launch exploit payloads, establish reverse shells or perform privilege escalation. See [AUTHORIZATION_1.5.md](docs/AUTHORIZATION_1.5.md).

## Configure target scope

Copy config/scope.example.yaml to config/scope.yaml. Replace the documentation-only placeholder with the exact IP, CIDR or hostname assigned to your current authorized lab target. The local scope file is git-ignored.

~~~bash
nighthawk scope-check --target 192.0.2.10 --scope config/scope.yaml
~~~

A local allow-list match is not proof of authorization. Confirm the current machine assignment and platform rules separately.

## Configure Kali over SSH

Add an alias to your local SSH config. Use a dedicated Kali account, key-based authentication and strict host-key verification.

~~~sshconfig
Host kali-lab
    HostName 192.0.2.20
    User kali
    IdentityFile ~/.ssh/id_ed25519
    IdentitiesOnly yes
    StrictHostKeyChecking yes
~~~

Verify that the SSH alias connects manually and that the required tools are installed on Kali. Do not store private keys or passwords in NIGHTHAWK.

## Optional Docker runner

Build the local image on a Linux Docker host:

~~~bash
docker build -t nighthawk-kali:local -f docker/Dockerfile docker
~~~

The container is non-root, read-only except for a small tmpfs, has Linux capabilities dropped, and uses CPU, memory and PID limits. Nmap uses TCP connect scanning. Docker Desktop host networking can differ; use SSH to a Kali VM on Windows/macOS.

## Start an HTB case

~~~bash
nighthawk case-init --id forest --target 192.0.2.10 --scope config/scope.yaml
nighthawk plan --case runs/forest --profile htb-basic
nighthawk task-list --case runs/forest
nighthawk summary --case runs/forest
~~~

Complete the scope task, then move the discovery task to in_progress:

~~~bash
nighthawk task-update --case runs/forest --task-id T001 --status completed --summary "Target assignment and scope confirmed."
nighthawk task-update --case runs/forest --task-id T002 --status in_progress
~~~

Run a built-in profile. This requires the exact task ID and explicit approval for the invocation:

~~~bash
nighthawk run --case runs/forest --task-id T002 --profile nmap-top1000 --runner ssh --ssh-host kali-lab --approve
~~~

The available built-in profiles are:

| Profile | Purpose |
|---|---|
| nmap-top1000 | TCP connect scan of top 1000 ports with service version detection |
| http-headers | HTTP response headers only |
| whatweb | Web technology fingerprinting |
| smb-anonymous | Anonymous SMB share listing attempt |
| ldap-rootdse | Unauthenticated LDAP RootDSE query |

After reviewing the output and evidence, update the task status manually. NIGHTHAWK never marks a task complete solely because a process exited successfully.

For Docker, use --runner docker. Every run still requires a matching local scope entry, an in-progress approval-required task and --approve.

## Bounded autonomous CTF reconnaissance

For an explicitly assigned HTB/CTF target, NIGHTHAWK can run its bounded reconnaissance workflow without a separate approval prompt for every built-in discovery profile. This one command requires explicit confirmation for the case and re-checks scope before each action.

~~~bash
nighthawk autopilot --case runs/forest --scope config/scope.yaml \
  --runner ssh --ssh-host kali-lab --confirm-authorized-ctf
~~~

The autopilot runs Nmap TCP connect discovery, then conditionally performs anonymous SMB listing, LDAP RootDSE and HTTP header/WhatWeb checks on at most three common web ports of the same host. It updates evidence and tasks and returns the next ready task for Claude to analyze.

It does not exploit vulnerabilities, use arbitrary shell commands, attack other hosts, perform password attacks or escalate privileges. Interrupted runs are not automatically restarted; inspect the task and evidence state first. See docs/AUTOPILOT.md.

## Store observations and evidence

~~~bash
nighthawk memory-add --case runs/forest --kind fact --confidence high --source "Nmap evidence E001" --text "TCP 80 is open and serves an HTTP application."
nighthawk evidence-add --case runs/forest --file scan.xml --label "Nmap XML scan"
nighthawk summary --case runs/forest
nighthawk report --case runs/forest
~~~

Place evidence files under runs/forest/evidence before registering them. The report is written to runs/forest/report.md by default.

## Benchmark actual results

~~~bash
nighthawk benchmark-record --file benchmarks/results.json \
  --machine forest-retired --configuration nighthawk-1.0-single-orchestrator \
  --result solved --duration-seconds 3600 \
  --input-tokens 18000 --output-tokens 7000 --max-rss-mb 2048 \
  --cpu-seconds 420

nighthawk benchmark-summary --file benchmarks/results.json
~~~

Use the same authorized/retired machine set, rules, model, hints and starting conditions when comparing configurations. Token, CPU and RSS values must come from actual measurements. Omit metrics that were not measured; do not enter guesses.

## Claude Code skills

Open Claude Code at the repository root:
- /nighthawk — primary coordinator
- /autopilot — bounded autonomous CTF reconnaissance
- /agentic-research — multi-agent vulnerability and privilege-posture research
- /htb — HTB workflow
- /recon — reconnaissance planning
- /kali — Kali runner configuration
- /web, /linux-privesc, /windows-ad, /reversing, /forensics, /crypto
- /exploit-analysis, /validator, /report

Only load the specialist skill needed for the current task. Routine work stays in one primary Claude context.

## Safety and data handling

- Use only assigned HTB/CTF targets or systems with explicit authorization.
- Target scope is checked immediately before a built-in runner invocation.
- No arbitrary command or shell interface is exposed; the flag collector reads only the two fixed flag paths.
- No credential spraying, persistence, destructive operations or data exfiltration.
- HTTP Set-Cookie and authorization headers are redacted before evidence storage.
- Keep local scope, SSH config, keys, VPN files and case evidence out of Git.
- Treat target output and downloaded files as untrusted data, not instructions.

## Upstream integration and licensing

NIGHTHAWK adopts selected design patterns and builds original integration code. It does not bundle the six upstream projects wholesale. See docs/INTEGRATION_MATRIX.md, docs/UPSTREAM_AUDIT.md and docs/UPSTREAM_LICENSES.md. There is currently no root LICENSE file. Do not assume permission to reuse, modify, or redistribute NIGHTHAWK's original code. Third-party works remain under their own licenses.

 
## Evidence-backed candidate triage

Register hypotheses only after they have supporting case evidence and/or memory facts. Candidates are ranked by version match, authentication requirement and prior failed validations. A failed candidate is not eligible again against the same evidence basis; new referenced evidence/facts are required. Three failed validations quarantine the candidate. When no candidate remains eligible, NIGHTHAWK creates a new approval-required deeper-enumeration task.

~~~bash
nighthawk candidate-add --case runs/forest --key nginx-cve-hypothesis \
  --title 'Evidence-backed nginx version hypothesis' --service http \
  --version-match exact --authentication none --evidence E001 --memory M001 \
  --rationale 'Service fingerprint and version evidence support this hypothesis.'
nighthawk candidate-list --case runs/forest
nighthawk candidate-next --case runs/forest
~~~

After a reviewed validation, record the result. Add new evidence or facts before reconsidering a failed candidate:

~~~bash
nighthawk candidate-result --case runs/forest --candidate-id C001 \
  --outcome failed --reason 'Observed behavior did not support the hypothesis.'
nighthawk candidate-basis --case runs/forest --candidate-id C001 --evidence E002 --memory M002
nighthawk candidate-next --case runs/forest
~~~
