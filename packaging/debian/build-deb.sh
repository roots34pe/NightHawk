#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT_DIR="${1:-$ROOT_DIR/dist}"
VERSION="$(sed -nE 's/^__version__ = "([^"]+)"$/\1/p' "$ROOT_DIR/nighthawk/__init__.py")"

if [[ -z "$VERSION" ]]; then
  echo "Unable to read NIGHTHAWK version from nighthawk/__init__.py" >&2
  exit 1
fi
if ! [[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+([.+~:-][A-Za-z0-9.+~:-]+)?$ ]]; then
  echo "Invalid Debian package version: $VERSION" >&2
  exit 1
fi
if ! command -v dpkg-deb >/dev/null 2>&1; then
  echo "dpkg-deb is required. Install it with: sudo apt install dpkg-dev" >&2
  exit 1
fi

mkdir -p "$OUT_DIR"
PKG_ROOT="$(mktemp -d)"
trap 'rm -rf "$PKG_ROOT"' EXIT

install -d "$PKG_ROOT/DEBIAN"
install -d "$PKG_ROOT/usr/bin"
install -d "$PKG_ROOT/usr/lib/python3/dist-packages"
install -d "$PKG_ROOT/usr/share/doc/nighthawk"

cp -a "$ROOT_DIR/nighthawk" "$PKG_ROOT/usr/lib/python3/dist-packages/"
find "$PKG_ROOT/usr/lib/python3/dist-packages/nighthawk" -type d -name __pycache__ -prune -exec rm -rf {} +
find "$PKG_ROOT/usr/lib/python3/dist-packages/nighthawk" -type f -name '*.pyc' -delete

cat > "$PKG_ROOT/usr/bin/nighthawk" <<'PYTHON'
#!/usr/bin/python3
from nighthawk.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
PYTHON
chmod 0755 "$PKG_ROOT/usr/bin/nighthawk"

cat > "$PKG_ROOT/DEBIAN/control" <<CONTROL
Package: nighthawk
Version: ${VERSION}-1
Section: utils
Priority: optional
Architecture: all
Depends: python3 (>= 3.11), python3-yaml
Maintainer: NIGHTHAWK contributors <noreply@github.com>
Homepage: https://github.com/roots34pe/NightHawk
Description: Scope-aware CTF workflow and evidence management CLI
 NIGHTHAWK provides case management, bounded reconnaissance profiles,
 evidence registration, candidate triage, host auditing and reporting.
CONTROL

install -m 0644 "$ROOT_DIR/README.md" "$PKG_ROOT/usr/share/doc/nighthawk/README.md"
install -m 0644 "$ROOT_DIR/docs/INSTALL_APT.md" "$PKG_ROOT/usr/share/doc/nighthawk/INSTALL_APT.md" 2>/dev/null || true

dpkg-deb --build --root-owner-group "$PKG_ROOT" "$OUT_DIR/nighthawk_${VERSION}-1_all.deb"
echo "Built: $OUT_DIR/nighthawk_${VERSION}-1_all.deb"
