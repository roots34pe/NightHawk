# NIGHTHAWK 1.4 quickstart and flag collection

## Reconnaissance

The existing two-IP command remains unchanged:

~~~bash
nighthawk <KALI_IPV4> <TARGET_IPV4>
~~~

Example values below are reserved documentation addresses:

~~~bash
nighthawk 192.0.2.20 198.51.100.23
~~~

This creates a one-target case, runs the bounded reconnaissance workflow from Kali and writes a report.

## Collect flags after SSH access is configured

NIGHTHAWK 1.4 adds a separate command for already-authenticated target access:

~~~bash
nighthawk flags \
  --case runs/<case-id> \
  --scope runs/<case-id>/scope.yaml \
  --kali-ip <KALI_IPV4> \
  --target-user <TARGET_SSH_USER> \
  --kali-ssh-user kali \
  --root-via-sudo
~~~

The target SSH key and host key must already be configured on Kali. Omit `--root-via-sudo` when the target account already has direct permission to read `/root/root.txt`. The command prints the values but persists only their SHA-256 hashes and collection status.

See [FLAGS_1.4.md](FLAGS_1.4.md) for access requirements and limitations.
