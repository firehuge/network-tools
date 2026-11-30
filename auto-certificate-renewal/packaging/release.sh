#!/usr/bin/env bash
# Build a complete, signed ACR release into dist/release/<version>/:
#   DEB, RPM, MSI, source tarball, optional OCI image archive, release.json, SHA256SUMS,
#   SHA256SUMS.sig (Ed25519, checked by `acr update` against the pinned key) and SHA256SUMS.asc (GPG, for humans).
#
#   ACR_RELEASE_KEY=release-ed25519.pem [ACR_RELEASE_KEY_PASSFILE=pass]   # Ed25519 private key (outside the repo / CI secret)
#   [ACR_RELEASE_KEY_OLD=old.pem ACR_RELEASE_KEY_OLD_PASSFILE=pass]        # rotation overlap: also sign with the old key
#   ACR_SIGN_KEY=private.asc ACR_SIGN_KEYID=<fpr> NFPM_PASSPHRASE=... GPG_PINENTRY=...   # package signing (build-linux.sh)
#   ACR_MSI_PFX=codesign.pfx ACR_MSI_PFX_PASSFILE=pass [ACR_MSI_TSA=url]              # Authenticode (build-msi.sh)
#   packaging/release.sh [--no-msi] [--image]
# Refuses to run on a dirty tree, or if CHANGELOG.md has no entry for the version.
set -euo pipefail
cd "$(dirname "$0")/.."
MSI=1 IMAGE=0
for a in "$@"; do case "$a" in --no-msi) MSI=0;; --image) IMAGE=1;; *) echo "unknown option $a" >&2; exit 2;; esac; done
VERSION=$(python3 -c 'import re;print(re.search(r"VERSION = \"(.+?)\"", open("app/version.py").read())[1])')
[ -z "$(git status --porcelain)" ] || { echo "working tree is dirty: commit first" >&2; exit 1; }
grep -q "^## \[$VERSION\]" CHANGELOG.md || { echo "CHANGELOG.md has no '## [$VERSION]' entry" >&2; exit 1; }
: "${ACR_RELEASE_KEY:?set ACR_RELEASE_KEY (Ed25519 release-signing key)}"
OUT="dist/release/$VERSION"; rm -rf "$OUT"; mkdir -p "$OUT"
SHA=$(git rev-parse --short HEAD); DATE=$(git log -1 --format=%cs)

packaging/build-linux.sh "$OUT/pkg"
mv "$OUT"/pkg/*.deb "$OUT"/pkg/*.rpm "$OUT/"; rm -rf "$OUT/pkg"
# GitHub rewrites "~" in asset names, which would break the SHA256SUMS name match: use "-" (package metadata keeps ~)
for f in "$OUT"/*~*; do [ -e "$f" ] && mv "$f" "${f//\~/-}"; done
if [ "$MSI" = 1 ]; then packaging/build-msi.sh "$OUT"; fi

STAGE=$(mktemp -d); trap 'rm -rf "$STAGE"' EXIT
mkdir -p "$STAGE/acr-src-$VERSION"
git archive HEAD app deploy packaging requirements.txt .env.example README.md CHANGELOG.md docs | tar -x -C "$STAGE/acr-src-$VERSION"
printf 'ACR_BUILD_DATE=%s\nACR_GIT_SHA=%s\n' "$DATE" "$SHA" > "$STAGE/acr-src-$VERSION/BUILD_INFO"
tar -C "$STAGE" --owner=0 --group=0 --sort=name -czf "$OUT/acr-src-$VERSION.tar.gz" "acr-src-$VERSION"

if [ "$IMAGE" = 1 ]; then
  ENG=$(command -v podman || command -v docker)
  "$ENG" build --build-arg GIT_SHA="$SHA" --build-arg BUILD_DATE="$DATE" -t "auto-certificate-renewal:$VERSION" .
  "$ENG" save --format oci-archive -o "$OUT/auto-certificate-renewal-image-$VERSION.oci.tar" "auto-certificate-renewal:$VERSION" 2>/dev/null \
    || "$ENG" save -o "$OUT/auto-certificate-renewal-image-$VERSION.oci.tar" "auto-certificate-renewal:$VERSION"
fi

# public keys for manual verification (production keys; the lab keys are never attached to a release)
cp packaging/keys/acr-release-signing.pub.asc "$OUT/acr-signing.pub.asc"
cp packaging/keys/acr-release-codesign.crt "$OUT/acr-codesign.crt"
python3 - "$OUT/release.json" "$VERSION" "$SHA" "$DATE" <<'PY'
import json, sys
p, v, sha, d = sys.argv[1:]
json.dump({"name": "auto-certificate-renewal", "version": v, "git_sha": sha, "build_date": d,
           "prerelease": "-" in v, "notes": "CHANGELOG.md"}, open(p, "w"), indent=2)
PY
(cd "$OUT" && sha256sum $(ls | grep -v '^SHA256SUMS') > SHA256SUMS)
python3 packaging/sign_release.py sign --key "$ACR_RELEASE_KEY" "$OUT/SHA256SUMS"
if [ -n "${ACR_RELEASE_KEY_OLD:-}" ]; then
  ACR_RELEASE_KEY_PASSFILE="${ACR_RELEASE_KEY_OLD_PASSFILE:-}" python3 packaging/sign_release.py sign --append --key "$ACR_RELEASE_KEY_OLD" "$OUT/SHA256SUMS"
fi
if [ -n "${ACR_SIGN_KEYID:-}" ]; then
  gpg --batch --yes ${GPG_PINENTRY:-} --local-user "$ACR_SIGN_KEYID" --armor --detach-sign -o "$OUT/SHA256SUMS.asc" "$OUT/SHA256SUMS"
fi
# the key that signed must be one acr update trusts, or nobody can install this release
python3 packaging/sign_release.py verify "$OUT/SHA256SUMS" "$OUT/SHA256SUMS.sig"
(cd "$OUT" && sha256sum -c --quiet SHA256SUMS)
ls -l "$OUT"
echo "release $VERSION ready: create GitHub release tag acr-v$VERSION and attach every file in $OUT"
