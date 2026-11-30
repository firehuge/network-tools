#!/usr/bin/env bash
# Build signed auto-certificate-renewal_<ver>_all.deb / -<ver>-1.noarch.rpm plus a signed flat apt repo
# ("deb [signed-by=...] <url> ./"). Package name is not "acr": Ubuntu already has an unrelated "acr".
#   ACR_SIGN_KEY=/path/private.asc  NFPM_PASSPHRASE=...  ACR_SIGN_KEYID=<fpr>  packaging/build-linux.sh [outdir]
# Keys live outside the repo (release keys: docs/UPDATING.md "Release signing keys"; hardening: docs/PACKAGING.md).
set -euo pipefail
cd "$(dirname "$0")/.."
OUT=${1:-dist/pkg}; NFPM=${NFPM:-nfpm}
VERSION=$(python3 -c 'import re;print(re.search(r"VERSION = \"(.+?)\"", open("app/version.py").read())[1])')
: "${ACR_SIGN_KEY:?set ACR_SIGN_KEY to the armored private signing key (kept outside the repo)}"
STAGE=$(mktemp -d); trap 'rm -rf "$STAGE"' EXIT
git archive HEAD app deploy requirements.txt .env.example README.md | tar -x -C "$STAGE"
find "$STAGE" -name __pycache__ -prune -exec rm -rf {} +
printf 'ACR_BUILD_DATE=%s\nACR_GIT_SHA=%s\n' "$(git log -1 --format=%cs)" "$(git rev-parse --short HEAD)" > "$STAGE/BUILD_INFO"
mkdir -p "$OUT"
export VERSION STAGE ACR_SIGN_KEY
python3 -c 'import os,sys;print(os.path.expandvars(open(sys.argv[1]).read()))' packaging/linux/nfpm.yaml > "$STAGE.nfpm.yaml"
for p in deb rpm; do "$NFPM" package -f "$STAGE.nfpm.yaml" -p $p -t "$OUT/"; done; rm -f "$STAGE.nfpm.yaml"
# apt repository: apt verifies the signed InRelease (the normal way Debian/Ubuntu trust packages)
if [ -n "${ACR_SIGN_KEYID:-}" ]; then
  R="$OUT/apt"; mkdir -p "$R/pool" && cp "$OUT"/*.deb "$R/pool/"
  (cd "$R" && for d in pool/*.deb; do dpkg-deb -f "$d"; echo "Filename: $d"; echo "Size: $(stat -c%s "$d")"; echo "SHA256: $(sha256sum "$d" | cut -d' ' -f1)"; echo; done > Packages && gzip -9kf Packages &&
   { echo "Origin: ACR"; echo "Label: ACR"; echo "Architectures: all amd64 arm64";
     echo "Date: $(date -Ru)"; echo "SHA256:"; for f in Packages Packages.gz; do echo " $(sha256sum $f | cut -d' ' -f1) $(stat -c%s $f) $f"; done; } > Release &&
   gpg --batch --yes ${GPG_PINENTRY:-} --local-user "$ACR_SIGN_KEYID" --clearsign -o InRelease Release &&
   gpg --batch --yes ${GPG_PINENTRY:-} --local-user "$ACR_SIGN_KEYID" -abs -o Release.gpg Release)
fi
ls -l "$OUT"
