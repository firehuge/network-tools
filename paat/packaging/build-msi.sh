#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Build and Authenticode-sign paat-<ver>-x64.msi on Linux (msitools wixl + osslsigncode).
# Same tooling and signing approach as the Auto-Certificate-Renewal MSI.
#   PAAT_MSI_PFX=/path/codesign.pfx PAAT_MSI_PFX_PASSFILE=/path/pass [PAAT_MSI_TSA=http://timestamp.digicert.com] \
#     [PAAT_MSI_WHEELS=1 PAAT_MSI_PYVER=3.12] packaging/build-msi.sh [outdir]
# PAAT_MSI_WHEELS=1 bundles Windows x64 wheels for that Python version (offline install; downloaded at BUILD time only).
# The PFX lives outside the repo (docs/user-manual/install-windows.md "Signing").
set -euo pipefail
cd "$(dirname "$0")/.."
OUT=${1:-dist/pkg}; mkdir -p "$OUT"
VERSION=$(sed -n 's/^__version__ = "\(.*\)"/\1/p' src/panlab/__init__.py)
BUILD_DATE=$(sed -n 's/^__build_date__ = "\(.*\)"/\1/p' src/panlab/__init__.py)
[ -n "$VERSION" ] && [ -n "$BUILD_DATE" ] || { echo "cannot read __version__/__build_date__" >&2; exit 1; }
STAGE=$(mktemp -d); trap 'rm -rf "$STAGE"' EXIT
mkdir -p "$STAGE/src"
# Only generic, synthetic content: lab customer profiles, lab scripts and the setup log are not shipped.
# The same script runs in the private repo and in the public network-tools/paat folder (paths that do not exist are skipped).
PATHS=()
for p in src schema templates vendor deploy/windows customers/example-pano customers/README.md customers/profile.example.yaml \
         requests/example-rule-request.yaml tests/fixtures/synthetic-panorama.xml docs/user-manual pyproject.toml \
         requirements.txt README.md INSTALL.md USAGE.md LEGAL.md NOTICE; do
  [ -n "$(git ls-files -- "$p" | head -1)" ] && PATHS+=("$p")
done
git archive HEAD "${PATHS[@]}" | tar -x -C "$STAGE/src"
[ -f "$STAGE/src/LEGAL.md" ] || { [ -f ../LEGAL.md ] && cp ../LEGAL.md "$STAGE/src/LEGAL.md"; } || true
find "$STAGE/src" -name __pycache__ -prune -exec rm -rf {} +
rm -f "$STAGE/src"/docs/user-manual/lab-*.md   # describe the maintainers' lab, not the product
printf 'PAAT_VERSION=%s\nPAAT_BUILD_DATE=%s\nPAAT_GIT_SHA=%s\nPAAT_LATEST=https://github.com/firehuge/network-tools/tree/main/paat\n' \
  "$VERSION" "$BUILD_DATE" "$(git rev-parse --short HEAD)" > "$STAGE/src/BUILD_INFO"
if [ "${PAAT_MSI_WHEELS:-0}" = 1 ]; then
  PYV=${PAAT_MSI_PYVER:-3.12}
  python3 -m pip download -q --dest "$STAGE/src/wheels" --only-binary=:all: --platform win_amd64 \
    --python-version "$PYV" --implementation cp 'setuptools>=68' wheel pip "$STAGE/src[web,offsite]" 2>&1 | grep -v "^$" || true
  ls "$STAGE/src/wheels"/*.whl >/dev/null || { echo "wheel download failed" >&2; exit 1; }
  rm -f "$STAGE/src/wheels"/panlab-*.whl   # the app itself is installed from the tree
  echo "$PYV" > "$STAGE/src/wheels/PYTHON_VERSION"
fi
(cd "$STAGE" && find src -type f | sort | wixl-heat -p src/ --directory-ref INSTALLDIR --component-group CG.src --var var.SourceDir --win64 > files.wxs)
SUFFIX=""; [ "${PAAT_MSI_WHEELS:-0}" = 1 ] && SUFFIX="-offline-py${PAAT_MSI_PYVER:-3.12}"
UNSIGNED="$STAGE/paat-unsigned.msi"; MSI="$OUT/paat-$VERSION-x64$SUFFIX.msi"; rm -f "$MSI"
MSIVER=${VERSION%%-*}   # MSI ProductVersion is numeric only; the file name keeps the full semver
wixl -a x64 -D Win64=yes -D SourceDir="$STAGE/src" -D Version="$MSIVER" -D FullVersion="$VERSION" -D BuildDate="$BUILD_DATE" -o "$UNSIGNED" packaging/windows/paat.wxs "$STAGE/files.wxs"
if [ -n "${PAAT_MSI_PFX:-}" ]; then
  TS=(); [ -n "${PAAT_MSI_TSA:-}" ] && TS=(-ts "$PAAT_MSI_TSA")
  osslsigncode sign -pkcs12 "$PAAT_MSI_PFX" -readpass "$PAAT_MSI_PFX_PASSFILE" -h sha256 -n "PAAT - Policy Automation and Analysis Tool" \
    -i https://github.com/firehuge/network-tools/tree/main/paat "${TS[@]}" -in "$UNSIGNED" -out "$MSI"
else
  cp "$UNSIGNED" "$MSI"; echo "WARNING: unsigned MSI (set PAAT_MSI_PFX)" >&2
fi
ls -l "$MSI"
