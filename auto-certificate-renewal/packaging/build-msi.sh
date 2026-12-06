#!/usr/bin/env bash
# Build and Authenticode-sign auto-certificate-renewal-<ver>-x64.msi on Linux (msitools wixl + osslsigncode).
#   ACR_MSI_PFX=/path/codesign.pfx ACR_MSI_PFX_PASSFILE=/path/pass [ACR_MSI_TSA=http://timestamp.digicert.com] packaging/build-msi.sh [outdir]
# The PFX lives outside the repo (release cert: docs/UPDATING.md "Release signing keys"; hardening: docs/PACKAGING.md).
set -euo pipefail
cd "$(dirname "$0")/.."
OUT=${1:-dist/pkg}; mkdir -p "$OUT"
VERSION=$(python3 -c 'import re;print(re.search(r"VERSION = \"(.+?)\"", open("app/version.py").read())[1])')
STAGE=$(mktemp -d); trap 'rm -rf "$STAGE"' EXIT
mkdir -p "$STAGE/src"; git archive HEAD app deploy requirements.txt .env.example README.md | tar -x -C "$STAGE/src"
find "$STAGE/src" -name __pycache__ -prune -exec rm -rf {} +
printf 'ACR_BUILD_DATE=%s\nACR_GIT_SHA=%s\n' "$(git log -1 --format=%cs)" "$(git rev-parse --short HEAD)" > "$STAGE/src/BUILD_INFO"
(cd "$STAGE" && find src -type f | sort | wixl-heat -p src/ --directory-ref INSTALLDIR --component-group CG.src --var var.SourceDir --win64 > files.wxs)
UNSIGNED="$STAGE/acr-unsigned.msi"; MSI="$OUT/auto-certificate-renewal-$VERSION-x64.msi"
MSIVER=${VERSION%%-*}   # MSI ProductVersion is numeric only; the file name keeps the full semver
wixl -a x64 -D Win64=yes -D SourceDir="$STAGE/src" -D Version="$MSIVER" -D FullVersion="$VERSION" -D BuildDate="$(git log -1 --format=%cs)" -o "$UNSIGNED" packaging/windows/acr.wxs "$STAGE/files.wxs"
if [ -n "${ACR_MSI_PFX:-}" ]; then
  TS=(); [ -n "${ACR_MSI_TSA:-}" ] && TS=(-ts "$ACR_MSI_TSA")
  osslsigncode sign -pkcs12 "$ACR_MSI_PFX" -readpass "$ACR_MSI_PFX_PASSFILE" -h sha256 -n "Auto-Certificate-Renewal" \
    -i https://github.com/firehuge/network-tools/tree/main/auto-certificate-renewal "${TS[@]}" -in "$UNSIGNED" -out "$MSI"
else
  cp "$UNSIGNED" "$MSI"; echo "WARNING: unsigned MSI (set ACR_MSI_PFX)" >&2
fi
ls -l "$MSI"
