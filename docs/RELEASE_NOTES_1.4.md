# NIGHTHAWK 1.4.0

## Authenticated flag collection

- Added `nighthawk flags` to read the standard `user.txt` and `root.txt` paths over preconfigured, key-based SSH access from Kali to the exact case target.
- Added exact target scope validation before either SSH read.
- Added strict host-key checking, non-interactive BatchMode SSH, bounded timeouts and fixed file paths.
- Added optional `--root-via-sudo`, which only attempts `sudo -n cat -- /root/root.txt` when explicitly requested and only works when the account already has the required non-interactive sudo authorization.
- Added metadata evidence with collection status and SHA-256 hashes. Raw flag values are printed to the terminal but are not persisted in case files or reports.
- Added tests for complete/partial collection, path restrictions, scope enforcement and username validation.

This is a post-access SSH helper. It does not exploit services, create shells, discover credentials or automate privilege escalation. It requires target SSH access already configured on Kali.
