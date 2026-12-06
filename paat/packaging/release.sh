#!/usr/bin/env bash
# Build a complete PAAT release for the "Check for updates" button into dist/release/<version>/:
#   paat-<v>-x64.msi, paat-<v>-x64-offline-py3.12.msi (Authenticode-signed), paat-src-<v>.tar.gz, release.json,
#   SHA256SUMS (every file) and SHA256SUMS.sig (Ed25519; `paat update` refuses a release without it).
#
#   PAAT_RELEASE_KEY=release-ed25519.pem PAAT_RELEASE_KEY_PASSFILE=pass        # Ed25519 key, outside every repo
#   PAAT_MSI_PFX=codesign.pfx PAAT_MSI_PFX_PASSFILE=pass                       # Authenticode (build-msi.sh)
#   packaging/release.sh [--no-msi]
# Then: gh release create paat-v<version> dist/release/<version>/* --repo firehuge/network-tools [--prerelease]
# Refuses a dirty tree. Runs in the private repo or in network-tools/paat.
set -euo pipefail
cd "$(dirname "$0")/.."
MSI=1
for a in "$@"; do case "$a" in --no-msi) MSI=0;; *) echo "unknown option $a" >&2; exit 2;; esac; done
VERSION=$(sed -n 's/^__version__ = "\(.*\)"/\1/p' src/panlab/__init__.py)
BUILD_DATE=$(sed -n 's/^__build_date__ = "\(.*\)"/\1/p' src/panlab/__init__.py)
[ -z "$(git status --porcelain -- .)" ] || { echo "working tree is dirty: commit first" >&2; exit 1; }
: "${PAAT_RELEASE_KEY:?set PAAT_RELEASE_KEY (Ed25519 release-signing key)}"
OUT="dist/release/$VERSION"; rm -rf "$OUT"; mkdir -p "$OUT"
SHA=$(git rev-parse --short HEAD)
if [ "$MSI" = 1 ]; then
  packaging/build-msi.sh "$OUT"
  PAAT_MSI_WHEELS=1 PAAT_MSI_PYVER=${PAAT_MSI_PYVER:-3.12} packaging/build-msi.sh "$OUT"
fi
# source tarball (Linux install.sh / container build): the same generic content as the MSI, plus the Linux bits
STAGE=$(mktemp -d); trap 'rm -rf "$STAGE"' EXIT
D="$STAGE/paat-src-$VERSION"; mkdir -p "$D"
PATHS=()
for p in src schema templates vendor deploy docker docker-compose.yml docker-compose.tls.yml Dockerfile install.sh \
         customers/example-pano customers/README.md customers/profile.example.yaml requests/example-rule-request.yaml \
         tests/fixtures/synthetic-panorama.xml docs/user-manual pyproject.toml requirements.txt README.md INSTALL.md \
         USAGE.md LEGAL.md NOTICE CHANGELOG.md packaging/keys; do
  [ -n "$(git ls-files -- "$p" | head -1)" ] && PATHS+=("$p")
done
git archive HEAD "${PATHS[@]}" | tar -x -C "$D"
rm -f "$D"/docs/user-manual/lab-*.md
printf 'PAAT_VERSION=%s\nPAAT_BUILD_DATE=%s\nPAAT_GIT_SHA=%s\n' "$VERSION" "$BUILD_DATE" "$SHA" > "$D/BUILD_INFO"
tar -C "$STAGE" --owner=0 --group=0 --sort=name -czf "$OUT/paat-src-$VERSION.tar.gz" "paat-src-$VERSION"
cp packaging/keys/paat-release-codesign.crt packaging/keys/paat-release-ed25519.pub "$OUT/"
python3 - "$OUT/release.json" "$VERSION" "$SHA" "$BUILD_DATE" <<'PY'
import json, sys
p, v, sha, d = sys.argv[1:]
json.dump({"name": "paat", "version": v, "git_sha": sha, "build_date": d, "prerelease": "-" in v}, open(p, "w"), indent=2)
PY
(cd "$OUT" && sha256sum $(ls | grep -v '^SHA256SUMS') > SHA256SUMS)
RELEASE_KEY_PASSFILE="${PAAT_RELEASE_KEY_PASSFILE:-}" python3 packaging/sign_sums.py sign --key "$PAAT_RELEASE_KEY" "$OUT/SHA256SUMS"
# the signature must verify against the key PAAT pins, or no one can install this release with the button
python3 packaging/sign_sums.py verify --pubfile packaging/keys/paat-release-ed25519.pub "$OUT/SHA256SUMS" "$OUT/SHA256SUMS.sig"
(cd "$OUT" && sha256sum -c --quiet SHA256SUMS)
ls -l "$OUT"
echo "release $VERSION ready: tag paat-v$VERSION in firehuge/network-tools and attach every file in $OUT"
