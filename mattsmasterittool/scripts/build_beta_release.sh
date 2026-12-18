#!/usr/bin/env bash
# build_beta_release.sh: one command to cut an MMIT release bundle for GitHub Releases (firehuge/network-tools, tag mmit-v<version>).
#   scripts/build_beta_release.sh                      # unsigned bundle + SHA256SUMS.txt (for review / lab testing)
#   MMIT_RELEASE_KEY=release-ed25519.pem [MMIT_RELEASE_KEY_PASSFILE=pass] scripts/build_beta_release.sh --sign
#       -> also SHA256SUMS + SHA256SUMS.sig via scripts/release.sh (the format "Check for updates" accepts)
# Output: dist/beta/<version>/ (rebuildable; not committed). Refuses a dirty tree and a failing public scrub audit.
# Verify (users, from the download folder, after unpacking the .tar.gz):
#   sha256sum -c --ignore-missing SHA256SUMS.txt ; sha256sum -c --ignore-missing SHA256SUMS
#   python3 mattsmasterittool-<version>/scripts/sign_sums.py --pubfile mmit-release-ed25519.pub verify SHA256SUMS SHA256SUMS.sig
#   (SHA256SUMS.txt = bundle .tar.gz/.zip + public key; signed SHA256SUMS = mmit-src + release.json + public key)
# Optional extra signatures: gpg --armor --detach-sign SHA256SUMS.txt   or   minisign -Sm SHA256SUMS.txt
set -euo pipefail
cd "$(dirname "$0")/.."
SIGN=0; [ "$#" -gt 0 ] && [ "$1" = "--sign" ] && SIGN=1
VERSION=$(tr -d ' \n' < VERSION)
grep -q "APP_VERSION = \"$VERSION\"" app/meta.py || { echo "VERSION and app/meta.py disagree" >&2; exit 1; }
if [ "${MMIT_SKIP_DOC_VERSION_CHECK:-0}" != "1" ]; then
  grep -Fq "$VERSION" README.md || { echo "README.md does not mention current VERSION ($VERSION): update README.md before release" >&2; exit 1; }
  grep -Eq "^##[[:space:]]+\[?${VERSION//./\.}\]?([[:space:]]|$)" CHANGELOG.md || { echo "CHANGELOG.md is missing a ## $VERSION heading: cut CHANGELOG.md before release" >&2; exit 1; }
fi
[ -z "$(git status --porcelain)" ] || { echo "working tree is dirty: commit first" >&2; exit 1; }
python3 tests/test_public_scrub.py >/dev/null || { echo "public scrub audit failed: fix before release" >&2; exit 1; }
SHA=$(git rev-parse --short HEAD); DATE=$(git log -1 --format=%cs)
OUT="dist/beta/$VERSION"; rm -rf "$OUT"; mkdir -p "$OUT"; ABS="$(pwd)/$OUT"
STAGE=$(mktemp -d); trap 'rm -rf "$STAGE"' EXIT
D="$STAGE/mattsmasterittool-$VERSION"; mkdir -p "$D"
git archive HEAD app agent ansible install deploy docs scripts LICENSE NOTICE THIRD_PARTY_LICENSES SECURITY.md VERSION README.md CHANGELOG.md | tar -x -C "$D"
mkdir -p "$D/data"; echo "$SHA" > "$D/data/DEPLOYED_COMMIT"; echo "$DATE" > "$D/data/BUILD_DATE"
tar -C "$STAGE" --owner=0 --group=0 --sort=name -czf "$OUT/mattsmasterittool-$VERSION.tar.gz" "mattsmasterittool-$VERSION"
(cd "$STAGE" && python3 -c "import shutil,sys; shutil.make_archive(sys.argv[1], 'zip', '.', sys.argv[2])" "$ABS/mattsmasterittool-$VERSION" "mattsmasterittool-$VERSION")
cp install/keys/mmit-release-ed25519.pub "$OUT/"
python3 scripts/gen_sbom.py --output "$OUT/mmit-$VERSION.cdx.json" --version "$VERSION" --git-sha "$SHA" --build-date "$DATE" --dep-check
(cd "$OUT" && sha256sum $(ls | grep -v '^SHA256SUMS') > SHA256SUMS.txt && sha256sum -c --quiet SHA256SUMS.txt)
if [ "$SIGN" = 1 ]; then scripts/release.sh; cp dist/release/"$VERSION"/* "$OUT/"; fi
ls -l "$OUT"; echo "bundle $VERSION ($SHA) ready in $OUT: create prerelease mmit-v$VERSION on firehuge/network-tools and attach every file"
