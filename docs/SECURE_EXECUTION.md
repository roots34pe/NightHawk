# Controlled execution

## Supported runners

### SSH

Use an alias already configured in the user's SSH config. NIGHTHAWK invokes OpenSSH with BatchMode, strict host-key checking, connection timeout and keepalive options. Password prompts and host-key auto-acceptance are disabled. Private keys stay outside the repository.

Example:

~~~sshconfig
Host kali-lab
    HostName 192.0.2.20
    User kali
    IdentityFile ~/.ssh/id_ed25519
    IdentitiesOnly yes
    StrictHostKeyChecking yes
~~~

Use a dedicated non-root Kali account with only the tools and permissions required for the lab.

### Docker

Build the local image:

~~~bash
docker build -t nighthawk-kali:local -f docker/Dockerfile docker
~~~

The container uses host networking for reachability, a read-only root filesystem, a small tmpfs, dropped Linux capabilities, no-new-privileges, PID/memory/CPU limits and a non-root UID. Nmap uses TCP connect scanning (-sT).

## Built-in profiles

- nmap-top1000: TCP connect scan, top 1000 ports, service version detection, XML output.
- http-headers: HEAD request only; Set-Cookie and authorization headers are redacted before evidence storage.
- whatweb: low-aggression web technology fingerprinting with redirects disabled.
- smb-anonymous: anonymous SMB share listing attempt.
- ldap-rootdse: unauthenticated LDAP RootDSE query.

## Execution rules

- Only built-in profiles are accepted; there is no arbitrary shell command interface.
- Manual profile invocation requires --approve and an exact task ID.
- Autopilot requires --confirm-authorized-ctf and a fresh task graph; it is limited to single-target discovery and read-only enumeration.
- The task must already be in_progress and marked approval-required.
- The case target is checked against the local scope file immediately before execution.
- Web target overrides must refer to the exact case host; no cross-host pivot is allowed.
- SSH uses a fixed executable and safely quoted generated arguments.
- Docker uses only the locally built nighthawk-kali:local image and an argv array.
- Timeout is between 5 and 1800 seconds.
- Output is written through a temporary file and only the first 1 MiB is retained as case evidence.
- Actions are fingerprinted to prevent accidental repeats. --refresh deliberately allows a repeat after operator review.
- Execution records status and evidence; it does not mark an HTB task complete automatically.

## Known limitations

- SSH remote commands are interpreted by the remote login shell. NIGHTHAWK restricts executables to built-in profiles and quotes generated arguments, but a dedicated restricted SSH account remains recommended.
- Docker host networking is Linux-oriented; Docker Desktop networking on Windows/macOS can differ. SSH to a Kali VM is recommended for Windows hosts.
- The Docker base tag is mutable. For reproducible deployments, pin the base image by digest after verifying it.
- Timeout enforcement stops the local SSH/Docker client process; remote process termination behavior can vary by SSH server and connection failure mode. Review the remote host after an interrupted session.
- This is not a sandbox for arbitrary untrusted binaries. Do not mount sensitive host directories or run untrusted images.
