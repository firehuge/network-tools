#!/usr/bin/env bash
# Build an MMIT release the "Check for updates" button accepts, into dist/release/<version>/:
#   mmit-src-<v>.tar.gz, release.json, SHA256SUMS (every file) and SHA256SUMS.sig (Ed25519, checked against the key pinned
#   in app/updates.py; an unsigned release is refused by the button).
#   MMIT_RELEASE_KEY=release-ed25519.pem MMIT_RELEASE_KEY_PASSFILE=pass scripts/release.sh
# Then attach every file to an mmit-v<version> release (repo set by MMIT_UPDATE_REPO on the servers; default
# firehuge/network-tools). Refuses a dirty tree. The private key and pass file never go in a repository.
set -euo pipefail
cd "$(dirname "$0")/.."
VERSION=$(tr -d ' \n' < VERSION)
grep -q "APP_VERSION = \"$VERSION\"" app/meta.py || { echo "VERSION and app/meta.py disagree" >&2; exit 1; }
[ -z "$(git status --porcelain)" ] || { echo "working tree is dirty: commit first" >&2; exit 1; }
: "${MMIT_RELEASE_KEY:?set MMIT_RELEASE_KEY (Ed25519 release-signing key)}"
OUT="dist/release/$VERSION"; rm -rf "$OUT"; mkdir -p "$OUT"
SHA=$(git rev-parse --short HEAD); DATE=$(git log -1 --format=%cs)
STAGE=$(mktemp -d); trap 'rm -rf "$STAGE"' EXIT
D="$STAGE/mmit-src-$VERSION"; mkdir -p "$D"
git archive HEAD app agent install deploy ansible LICENSE NOTICE THIRD_PARTY_LICENSES SECURITY.md VERSION README.md CHANGELOG.md docs/UPGRADING.md | tar -x -C "$D"
mkdir -p "$D/data"; echo "$SHA" > "$D/data/DEPLOYED_COMMIT"; echo "$DATE" > "$D/data/BUILD_DATE"
tar -C "$STAGE" --owner=0 --group=0 --sort=name -czf "$OUT/mmit-src-$VERSION.tar.gz" "mmit-src-$VERSION"
cp install/keys/mmit-release-ed25519.pub "$OUT/"
python3 scripts/gen_sbom.py --output "$OUT/mmit-$VERSION.cdx.json" --version "$VERSION" --git-sha "$SHA" --build-date "$DATE" --dep-check
RELEASE_KEY_PASSFILE="${MMIT_RELEASE_KEY_PASSFILE:-}" python3 scripts/sign_sums.py sign --key "$MMIT_RELEASE_KEY" "$OUT/mmit-$VERSION.cdx.json"
python3 scripts/sign_sums.py verify --pubfile install/keys/mmit-release-ed25519.pub "$OUT/mmit-$VERSION.cdx.json" "$OUT/mmit-$VERSION.cdx.json.sig"
python3 - "$OUT/release.json" "$VERSION" "$SHA" "$DATE" <<'PY'
import json, sys
p, v, sha, d = sys.argv[1:]
json.dump({"name": "mmit", "version": v, "git_sha": sha, "build_date": d, "prerelease": "-" in v, "sbom": f"mmit-{v}.cdx.json"}, open(p, "w"), indent=2)
PY
(cd "$OUT" && sha256sum $(ls | grep -v '^SHA256SUMS') > SHA256SUMS)
RELEASE_KEY_PASSFILE="${MMIT_RELEASE_KEY_PASSFILE:-}" python3 scripts/sign_sums.py sign --key "$MMIT_RELEASE_KEY" "$OUT/SHA256SUMS"
python3 scripts/sign_sums.py verify --pubfile install/keys/mmit-release-ed25519.pub "$OUT/SHA256SUMS" "$OUT/SHA256SUMS.sig"
(cd "$OUT" && sha256sum -c --quiet SHA256SUMS)
ls -l "$OUT"
echo "release $VERSION ready: tag mmit-v$VERSION and attach every file in $OUT"
