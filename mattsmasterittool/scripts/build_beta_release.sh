#!/usr/bin/env bash
# build_beta_release.sh: one command to cut an MMIT release bundle for GitHub Releases (firehuge/network-tools, tag mmit-v<version>).
#   scripts/build_beta_release.sh                                      # unsigned bundle + SHA256SUMS.txt (for review / lab testing)
#   MMIT_PUBLIC_TREE=/path/to/network-tools/mattsmasterittool \
#     MMIT_RELEASE_KEY=release-ed25519.pem [MMIT_RELEASE_KEY_PASSFILE=pass] scripts/build_beta_release.sh --sign
#       -> also SHA256SUMS + SHA256SUMS.sig via scripts/release.sh (the format "Check for updates" accepts)
# When MMIT_PUBLIC_TREE is set, archives are built directly from that scrubbed public tree and verified for exact parity.
# Otherwise, archives are staged from HEAD with held-back, handoff, and private-only files stripped and RELEASE_CHANNEL set to "Public Beta".
# Output: dist/beta/<version>/ (or $MMIT_OUT_DIR; rebuildable, not committed). Refuses a dirty tree and failing scrub/archive checks.
# Verify (users, from the download folder, after unpacking the .tar.gz):
#   sha256sum -c --ignore-missing SHA256SUMS.txt ; sha256sum -c --ignore-missing SHA256SUMS
#   python3 mattsmasterittool-<version>/scripts/sign_sums.py --pubfile mmit-release-ed25519.pub verify SHA256SUMS SHA256SUMS.sig
#   (SHA256SUMS and SHA256SUMS.txt are identical: both installer archives, mmit-src, SBOM, OpenAPI json, release.json,
#   the user guide PDF and the public key in a signed build. Signature files and the checksum files themselves are not listed.)
set -euo pipefail
cd "$(dirname "$0")/.."
SIGN=0; [ "$#" -gt 0 ] && [ "$1" = "--sign" ] && SIGN=1
VERSION=$(tr -d ' \n' < VERSION)
grep -q "APP_VERSION = \"$VERSION\"" app/meta.py || { echo "VERSION and app/meta.py disagree" >&2; exit 1; }
if [ "${MMIT_SKIP_DOC_VERSION_CHECK:-0}" != "1" ]; then
  grep -Fq "$VERSION" README.md || { echo "README.md does not mention current VERSION ($VERSION): update README.md before release" >&2; exit 1; }
  grep -Eq "^##[[:space:]]+\[?${VERSION//./\.}\]?([[:space:]]|$)" CHANGELOG.md || { echo "CHANGELOG.md is missing a ## $VERSION heading: cut CHANGELOG.md before release" >&2; exit 1; }
fi
if [ "${MMIT_ALLOW_DIRTY:-0}" != "1" ]; then
  [ -z "$(git status --porcelain)" ] || { echo "working tree is dirty: commit first" >&2; exit 1; }
fi
python3 tests/test_public_scrub.py >/dev/null || { echo "public scrub audit failed: fix before release" >&2; exit 1; }
# B-90: B-84 CI security regression gate (no '# nosec' under app/ or scripts/, Bandit baseline triaged, SBOM/VEX checks).
if [ -f tests/test_b84_ci_security.py ]; then
  python3 tests/test_b84_ci_security.py >/dev/null || { echo "B-84 CI security gate failed (tests/test_b84_ci_security.py): fix before release" >&2; exit 1; }
else
  echo "tests/test_b84_ci_security.py is missing: B-84 CI security gate cannot run" >&2; exit 1
fi
SHA=$(git rev-parse --short HEAD); DATE=$(git log -1 --format=%cs)
OUT="${MMIT_OUT_DIR:-dist/beta/$VERSION}"; rm -rf "$OUT"; mkdir -p "$OUT"; ABS="$(cd "$OUT" && pwd)"
STAGE=$(mktemp -d "${TMPDIR:-/tmp}/mmit-beta-stage.XXXXXX"); trap 'rm -rf "$STAGE"' EXIT
D="$STAGE/mattsmasterittool-$VERSION"; mkdir -p "$D"

PUBLIC_TREE="${MMIT_PUBLIC_TREE:-}"
RELEASE_PATHS=(app agent ansible install deploy docs scripts LICENSE NOTICE THIRD_PARTY_LICENSES SECURITY.md VERSION README.md CHANGELOG.md)

if [ -n "$PUBLIC_TREE" ]; then
  [ -d "$PUBLIC_TREE" ] || { echo "MMIT_PUBLIC_TREE is not a directory: $PUBLIC_TREE" >&2; exit 1; }
  PUB_VER=$(tr -d ' \n' < "$PUBLIC_TREE/VERSION")
  [ "$PUB_VER" = "$VERSION" ] || { echo "MMIT_PUBLIC_TREE VERSION ($PUB_VER) != repo VERSION ($VERSION)" >&2; exit 1; }
  python3 - "$PUBLIC_TREE" "$D" "${RELEASE_PATHS[@]}" <<'PY'
import pathlib, shutil, sys
src_root = pathlib.Path(sys.argv[1])
dst_root = pathlib.Path(sys.argv[2])
for rel in sys.argv[3:]:
    s = src_root / rel
    if not s.exists():
        continue
    d = dst_root / rel
    if s.is_file():
        d.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(s, d)
    else:
        shutil.copytree(s, d, ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo", ".git"))
PY
else
  git archive HEAD "${RELEASE_PATHS[@]}" | tar -x -C "$D"
  rm -rf \
    "$D/docs/handoff" "$D/handoff" \
    "$D/app/p4/iosxe.py" \
    "$D/scripts/public_tree_check.py" \
    "$D/tests/test_public_tree_check.py" \
    "$D/tests/test_iosxe.py" "$D/tests/test_iosxe_view.py" "$D/tests/fixtures/iosxe" \
    "$D/tests/test_pfsense_ipsec_status.py" "$D/tests/e2e_pfsense_ipsec.py"
  CHANNEL="${MMIT_RELEASE_CHANNEL:-Public Beta}"
  python3 scripts/set_release_channel.py "$D" "$CHANNEL" >/dev/null
fi

# Hosted public demo mode stays private: never ship its module, its test, or the full demo seeder (both staging modes).
rm -rf "$D/app/demo_mode.py" "$D/tests/test_demo_mode.py" "$D/tests/test_demo_honeypot.py" "$D/scripts/seed_full_demo.py"
# Private-only load balancer configs stay out of public release archives.
rm -rf "$D/deploy/loadbalancer" "$D/tests/test_v4010_load_balancer_haproxy.py"

# Drop any MODULES name whose app/p4/<name>.py is missing from the staged copy (held-back modules such as iosxe), for both staging modes.
python3 scripts/strip_held_modules.py "$D"

mkdir -p "$D/data"; echo "$SHA" > "$D/data/DEPLOYED_COMMIT"; echo "$DATE" > "$D/data/BUILD_DATE"
tar -C "$STAGE" --owner=0 --group=0 --sort=name -czf "$OUT/mattsmasterittool-$VERSION.tar.gz" "mattsmasterittool-$VERSION"
(cd "$STAGE" && python3 -c "import shutil,sys; shutil.make_archive(sys.argv[1], 'zip', '.', sys.argv[2])" "$ABS/mattsmasterittool-$VERSION" "mattsmasterittool-$VERSION")
cp install/keys/mmit-release-ed25519.pub "$OUT/"
python3 scripts/gen_sbom.py --output "$OUT/mmit-$VERSION.cdx.json" --version "$VERSION" --git-sha "$SHA" --build-date "$DATE" --dep-check

# User guide PDF. Built from the staged public tree so the module index uses the public MODULES list.
GUIDE_WORK=$(mktemp -d "${TMPDIR:-/tmp}/mmit-guide.XXXXXX")
trap 'rm -rf "$STAGE" "$GUIDE_WORK"' EXIT
GUIDE_IMG="$GUIDE_WORK/img"
mkdir -p "$GUIDE_IMG"
if [ -n "${MMIT_GUIDE_BASE_URL-}" ]; then
  GUIDE_PY="${MMIT_GUIDE_PYTHON:-}"
  if [ -z "$GUIDE_PY" ] && [ -x /workspace/guidevenv/bin/python ]; then GUIDE_PY=/workspace/guidevenv/bin/python; fi
  if [ -z "$GUIDE_PY" ]; then GUIDE_PY="${MMIT_PYTHON:-python3}"; fi
  set +e
  "$GUIDE_PY" scripts/capture_user_guide_screens.py --with-local --img-dir "$GUIDE_IMG" > "$GUIDE_WORK/capture.log" 2>&1
  cap_rc=$?
  set -e
  # Never keep the capture log: a failure message could include the target address.
  if grep -q "Screenshot capture failed" "$GUIDE_WORK/capture.log"; then
    rm -f "$GUIDE_WORK/capture.log"
    echo "user guide: screenshot capture failed" >&2
    exit 1
  fi
  if [ "$cap_rc" -eq 2 ] || [ "$cap_rc" -eq 3 ]; then
    rm -f "$GUIDE_WORK/capture.log"
    echo "user guide: screenshot capture could not run" >&2
    exit 1
  fi
  if [ "$cap_rc" -ne 0 ]; then
    echo "user guide: some screenshots were skipped"
  fi
  rm -f "$GUIDE_WORK/capture.log"
  echo "user guide: captured $(find "$GUIDE_IMG" -type f | wc -l) screenshot file(s)"
else
  echo "user guide: MMIT_GUIDE_BASE_URL is not set; building the PDF with no screenshots"
fi
GUIDE_PDF="$GUIDE_WORK/mmit-user-guide-$VERSION.pdf"
GUIDE_BUILD_PY="${MMIT_PYTHON:-python3}"
"$GUIDE_BUILD_PY" "$D/scripts/build_user_guide.py" --out "$GUIDE_PDF" --img-dir "$GUIDE_IMG"
"$GUIDE_BUILD_PY" scripts/check_user_guide_pdf.py "$GUIDE_PDF" --modules "$D/app/p4/__init__.py"
cp "$GUIDE_PDF" "$OUT/mmit-user-guide-$VERSION.pdf"
(
  cd "$OUT"
  list=$(ls | grep -v '^SHA256SUMS' | grep -v '\.sig$')
  sha256sum $list > SHA256SUMS
  cp SHA256SUMS SHA256SUMS.txt
  sha256sum -c --quiet SHA256SUMS
)
if [ "$SIGN" = 1 ]; then
  REL_OUT=dist/release/"$VERSION"
  if [ -n "${MMIT_RELEASE_OUT_DIR-}" ]; then REL_OUT="$MMIT_RELEASE_OUT_DIR"; fi
  MMIT_PUBLIC_TREE="$PUBLIC_TREE" MMIT_INSTALLER_DIR="$ABS" MMIT_GUIDE_PDF="$OUT/mmit-user-guide-$VERSION.pdf" scripts/release.sh
  cp "$REL_OUT"/* "$OUT"/
  python3 scripts/sign_sums.py verify --pubfile install/keys/mmit-release-ed25519.pub "$OUT/SHA256SUMS" "$OUT/SHA256SUMS.sig"
  cmp -s "$OUT/SHA256SUMS" "$OUT/SHA256SUMS.txt" || { echo "SHA256SUMS.txt differs from SHA256SUMS" >&2; exit 1; }
  (cd "$OUT" && sha256sum -c --quiet SHA256SUMS)
fi

CHECK_ARGS=("$OUT" --version "$VERSION")
if [ -n "$PUBLIC_TREE" ]; then
  CHECK_ARGS+=(--public-tree "$PUBLIC_TREE")
elif [ "${MMIT_RELEASE_CHANNEL:-Public Beta}" = "Private build" ]; then
  CHECK_ARGS+=(--allow-private-channel)
fi
python3 scripts/check_release_archives.py "${CHECK_ARGS[@]}"

ls -l "$OUT"; echo "bundle $VERSION ($SHA) ready in $OUT: create prerelease mmit-v$VERSION on firehuge/network-tools and attach every file"
