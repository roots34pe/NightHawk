# Installing NIGHTHAWK with APT

NIGHTHAWK can be distributed as a Debian package from a signed APT repository hosted on GitHub Pages. This enables the normal installation command:

```bash
sudo apt update
sudo apt install nighthawk
```

The repository is configured once per machine. The APT signing key is fingerprint-checked by the bootstrap script and then used through APT's `signed-by=` source option. Do not replace this with `trusted=yes`.

## Repository maintainer setup (one time)

### 1. Create a dedicated APT signing key

Create a dedicated key used only to sign the NIGHTHAWK APT repository. Do not reuse a personal, SSH, code-signing, or other production key.

```bash
gpg --quick-generate-key "NIGHTHAWK APT Archive" ed25519 sign 2y
gpg --list-secret-keys --keyid-format long
```

Record the full primary-key fingerprint. Export the private key in ASCII-armored form:

```bash
gpg --armor --export-secret-keys <FULL_FINGERPRINT> > nighthawk-apt-private.asc
```

Keep this file out of Git and delete the local export securely after adding it to GitHub Actions secrets. Protect the signing key and rotate it before expiry. A passphrase-protected key is recommended.

### 2. Add GitHub Actions secrets

In the NIGHTHAWK repository, open **Settings → Secrets and variables → Actions → New repository secret**.

Add:

| Secret | Value |
|---|---|
| `APT_GPG_PRIVATE_KEY` | Entire contents of `nighthawk-apt-private.asc` |
| `APT_GPG_PASSPHRASE` | Passphrase used when generating the key; use an empty value only if the key has no passphrase |

Never commit the private key or passphrase. The workflow imports them only in its ephemeral GitHub Actions runner.

### 3. Enable GitHub Pages

Open **Settings → Pages** and set **Build and deployment → Source** to **GitHub Actions**.

The repository must be `roots34pe/NightHawk` for the default Pages URL used by the workflow: `https://roots34pe.github.io/NightHawk`.

### 4. Publish a release

Merge the packaging changes to `main), then create and push a version tag matching the Python package version:

```bash
git checkout main
git pull
git tag v1.5.0
git push origin v1.5.0
```

The `Debian package and APT repository` workflow builds `nighthawk_<version>-1_all.deb`, attaches it to the GitHub Release, creates APT package indexes, signs the Release metadata, and deploys the repository to GitHub Pages.

The first publication requires both GitHub Pages and the two Actions secrets above. The release workflow fails with a clear error if the signing secret is missing.

## User installation (one time per machine)

On Kali Linux, Debian or Ubuntu:

```bash
sudo apt update
sudo apt install -y curl gnupg
curl -fsSL https://roots34pe.github.io/NightHawk/install.sh | sudo bash
sudo apt install nighthawk
```

The installer:
- downloads the public archive key;
- checks its full fingerprint against the value embedded by the release workflow;
- installs the key under `/usr/share/keyrings`;
- writes a scoped APT source using `signed-by=`;
- runs `apt-get update`.

After that, normal updates work:

```bash
sudo apt update
sudo apt upgrade nighthawk
```

## Verify

```bash
apt policy nighthawk
nighthawk --version
nighthawk doctor
```

## Package contents and current limitations

- The APT package installs the Python CLI under `/usr/lib/python3/dist-packages` and the `nighthawk` executable under `/usr/bin`.
- Runtime dependency: Debian's `python3-yaml` package.
- The package does not install Claude Code itself. The repository's `.claude/agents` and `.claude/skills` project configuration remains available when working from a Git checkout.
- The package is architecture-independent (`all`); the repository publishes amd64 and arm64 APT indexes.
- This packaging workflow distributes the NIGHTHAWK code in this repository. It does not include archived CAI code or dependencies.

## Troubleshooting

- **NO_PUBKEY / signature errors:** confirm the GitHub Actions signing key is configured and the deployed key fingerprint matches the installer's embedded fingerprint.
- **Package not found:** verify the tag was pushed, the release workflow succeeded, Pages deployment completed, and `sudo apt update` succeeded.
- **Unsupported architecture:** the current installer supports amd64 and arm64 clients.
- **Python requirement:** the package requires Python 3.11 or later and Debian's `python3-yaml`. Older Debian-based releases may not meet this requirement.
