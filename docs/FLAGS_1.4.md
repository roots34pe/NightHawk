# NIGHTHAWK 1.4 flag collection

## Purpose

The flag collector reads the standard HTB paths from a target that is already reachable through SSH:

- User flag: `/home/<target-ssh-user>/user.txt`
- Root flag: `/root/root.txt`

It does not discover credentials, establish a shell, exploit a service, or attempt privilege escalation. The target SSH identity and host key must already be configured on Kali. The local machine must already have key-based SSH access to Kali.

## Configure access

From Kali, verify that the target SSH connection works non-interactively and that the target host key is trusted. The target account must be able to read its own `user.txt`. For `root.txt`, either connect with an account that already has root access or explicitly request passwordless sudo for the single read operation.

The collector never prompts for, stores, or transmits a password. It uses `BatchMode=yes` and strict host-key checking for both SSH hops.

## Command

~~~bash
nighthawk flags \
  --case runs/<case-id> \
  --scope runs/<case-id>/scope.yaml \
  --kali-ip <KALI_IPV4> \
  --target-user <TARGET_SSH_USER> \
  --kali-ssh-user kali \
  --root-via-sudo
~~~

Omit `--root-via-sudo` when the target SSH account is already root or can read `/root/root.txt` directly. With the option, the only privileged command attempted is `sudo -n cat -- /root/root.txt`; it will fail rather than prompt if passwordless sudo is not already authorized.

## Result handling

The command prints collected values to the terminal. It stores only collection status and SHA-256 hashes in case evidence; raw flag values are not written into `case.json`, evidence files, or the Markdown report. A result is `complete`, `partial`, or `failed`.

The collector checks the case target against the local scope allow-list and reads only the two fixed paths. It does not support arbitrary remote commands or arbitrary file paths.

## Limits

This is an authenticated SSH post-access helper. Many HTB machines expose only an interactive shell and do not offer SSH access. For those machines, use the shell you already established to read the flags manually; this version does not attach to reverse-shell, Metasploit, or other interactive session managers.
