#!/usr/bin/env bash
# Build an MMIT release the "Check for updates" button accepts, into dist/release/<version>/:
#   mmit-src-<v>.tar.gz, release.json, SHA256SUMS (every distributable asset) and SHA256SUMS.sig (Ed25519, checked against the key pinned
#   in app/updates.py; an unsigned release is refused by the button). SHA256SUMS.txt is an identical copy for compatibility.
#   MMIT_INSTALLER_DIR (set by scripts/build_beta_release.sh) adds both installer archives before the manifest is signed.
#   [MMIT_PUBLIC_TREE=/path/to/network-tools/mattsmasterittool] \
#     MMIT_RELEASE_KEY=release-ed25519.pem MMIT_RELEASE_KEY_PASSFILE=pass scripts/release.sh
# Then attach every file to an mmit-v<version> release (repo set by MMIT_UPDATE_REPO on the servers; default
# firehuge/network-tools). Refuses a dirty tree. The private key and pass file never go in a repository.
set -euo pipefail
cd "$(dirname "$0")/.."
VERSION=$(tr -d ' \n' < VERSION)
grep -q "APP_VERSION = \"$VERSION\"" app/meta.py || { echo "VERSION and app/meta.py disagree" >&2; exit 1; }
if [ "${MMIT_ALLOW_DIRTY:-0}" != "1" ]; then
  [ -z "$(git status --porcelain)" ] || { echo "working tree is dirty: commit first" >&2; exit 1; }
fi
: "${MMIT_RELEASE_KEY:?set MMIT_RELEASE_KEY (Ed25519 release-signing key)}"
python3 tests/test_public_scrub.py >/dev/null || { echo "public scrub audit failed: fix before release" >&2; exit 1; }
# B-90: B-84 CI security regression gate (no '# nosec' under app/ or scripts/, Bandit baseline triaged, SBOM/VEX checks).
if [ -f tests/test_b84_ci_security.py ]; then
  python3 tests/test_b84_ci_security.py >/dev/null || { echo "B-84 CI security gate failed (tests/test_b84_ci_security.py): fix before release" >&2; exit 1; }
else
  echo "tests/test_b84_ci_security.py is missing: B-84 CI security gate cannot run" >&2; exit 1
fi
# API contract: the committed docs/api/openapi-v1.json must be exactly what app/p4/apispec.py generates (fail fast on drift).
API_PY="${MMIT_PYTHON:-python3}"
if ! "$API_PY" -c "import fastapi" >/dev/null 2>&1; then
  for c in .venv/bin/python venv/bin/python; do
    if [ -x "$c" ] && "$c" -c "import fastapi" >/dev/null 2>&1; then API_PY="$c"; break; fi
  done
fi
if ! "$API_PY" -c "import fastapi" >/dev/null 2>&1; then
  echo "no Python with the app dependencies found to check docs/api/openapi-v1.json (set MMIT_PYTHON)" >&2; exit 1
fi
API_TMP=$(mktemp -d "${TMPDIR:-/tmp}/mmit-openapi.XXXXXX")
if ! ITOPS_DB="$API_TMP/t.db" DATA_DIR="$API_TMP" ITOPS_POLLER=0 ITOPS_SCANNER=0 ITOPS_RUNNER=0 ITOPS_P4=0 "$API_PY" -m app.p4.apispec > "$API_TMP/openapi-v1.json" 2>"$API_TMP/err"; then
  cat "$API_TMP/err" >&2; rm -rf "$API_TMP"; echo "could not generate the OpenAPI document: fix before release" >&2; exit 1
fi
if ! cmp -s "$API_TMP/openapi-v1.json" docs/api/openapi-v1.json; then
  rm -rf "$API_TMP"; echo "docs/api/openapi-v1.json is out of sync with app/p4/apispec.py: run  python -m app.p4.apispec --write  and commit" >&2; exit 1
fi
rm -rf "$API_TMP"
if ! "$API_PY" -c 'import json,sys; s=json.load(open("docs/api/openapi-v1.json")); sys.exit(0 if {"ErrorEnvelope","ErrorDetail"} <= set(s["components"]["schemas"]) else 1)'; then
  echo "docs/api/openapi-v1.json lacks the ErrorEnvelope/ErrorDetail schemas" >&2; exit 1
fi
OUT="${MMIT_RELEASE_OUT_DIR:-dist/release/$VERSION}"; rm -rf "$OUT"; mkdir -p "$OUT"
SHA=$(git rev-parse --short HEAD); DATE=$(git log -1 --format=%cs)
STAGE=$(mktemp -d "${TMPDIR:-/tmp}/mmit-rel-stage.XXXXXX"); trap 'rm -rf "$STAGE"' EXIT
D="$STAGE/mmit-src-$VERSION"; mkdir -p "$D"

PUBLIC_TREE="${MMIT_PUBLIC_TREE:-}"
SRC_PATHS=(app agent install deploy ansible LICENSE NOTICE THIRD_PARTY_LICENSES SECURITY.md VERSION README.md CHANGELOG.md docs/UPGRADING.md)

if [ -n "$PUBLIC_TREE" ]; then
  [ -d "$PUBLIC_TREE" ] || { echo "MMIT_PUBLIC_TREE is not a directory: $PUBLIC_TREE" >&2; exit 1; }
  PUB_VER=$(tr -d ' \n' < "$PUBLIC_TREE/VERSION")
  [ "$PUB_VER" = "$VERSION" ] || { echo "MMIT_PUBLIC_TREE VERSION ($PUB_VER) != repo VERSION ($VERSION)" >&2; exit 1; }
  python3 - "$PUBLIC_TREE" "$D" "${SRC_PATHS[@]}" <<'PY'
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
  git archive HEAD "${SRC_PATHS[@]}" | tar -x -C "$D"
  rm -rf \
    "$D/docs/handoff" "$D/handoff" \
    "$D/app/p4/iosxe.py" \
    "$D/scripts/public_tree_check.py"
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
tar -C "$STAGE" --owner=0 --group=0 --sort=name -czf "$OUT/mmit-src-$VERSION.tar.gz" "mmit-src-$VERSION"
cp install/keys/mmit-release-ed25519.pub "$OUT/"
# The API contract ships as its own signed release asset.
cp docs/api/openapi-v1.json "$OUT/mmit-openapi-v1-$VERSION.json"
python3 scripts/gen_sbom.py --output "$OUT/mmit-$VERSION.cdx.json" --version "$VERSION" --git-sha "$SHA" --build-date "$DATE" --dep-check
RELEASE_KEY_PASSFILE="${MMIT_RELEASE_KEY_PASSFILE:-}" python3 scripts/sign_sums.py sign --key "$MMIT_RELEASE_KEY" "$OUT/mmit-$VERSION.cdx.json"
python3 scripts/sign_sums.py verify --pubfile install/keys/mmit-release-ed25519.pub "$OUT/mmit-$VERSION.cdx.json" "$OUT/mmit-$VERSION.cdx.json.sig"
python3 - "$OUT/release.json" "$VERSION" "$SHA" "$DATE" <<'PY'
import json, sys
p, v, sha, d = sys.argv[1:]
json.dump({"name": "mmit", "version": v, "git_sha": sha, "build_date": d, "prerelease": "-" in v, "sbom": f"mmit-{v}.cdx.json"}, open(p, "w"), indent=2)
PY
if [ -n "${MMIT_GUIDE_PDF-}" ]; then
  [ -f "$MMIT_GUIDE_PDF" ] || { echo "missing user guide PDF" >&2; exit 1; }
  cp "$MMIT_GUIDE_PDF" "$OUT/mmit-user-guide-$VERSION.pdf"
fi
if [ -n "${MMIT_INSTALLER_DIR-}" ]; then
  for f in "mattsmasterittool-$VERSION.tar.gz" "mattsmasterittool-$VERSION.zip"; do
    [ -f "$MMIT_INSTALLER_DIR/$f" ] || { echo "missing installer archive: $MMIT_INSTALLER_DIR/$f" >&2; exit 1; }
    cp "$MMIT_INSTALLER_DIR/$f" "$OUT/$f"
  done
fi
(
  cd "$OUT"
  list=$(ls | grep -v '^SHA256SUMS' | grep -v '\.sig$')
  sha256sum $list > SHA256SUMS
  cp SHA256SUMS SHA256SUMS.txt
  sha256sum -c --quiet SHA256SUMS
)
RELEASE_KEY_PASSFILE="${MMIT_RELEASE_KEY_PASSFILE:-}" python3 scripts/sign_sums.py sign --key "$MMIT_RELEASE_KEY" "$OUT/SHA256SUMS"
python3 scripts/sign_sums.py verify --pubfile install/keys/mmit-release-ed25519.pub "$OUT/SHA256SUMS" "$OUT/SHA256SUMS.sig"
(cd "$OUT" && sha256sum -c --quiet SHA256SUMS)

CHECK_ARGS=("$OUT" --version "$VERSION")
if [ -n "$PUBLIC_TREE" ]; then
  CHECK_ARGS+=(--public-tree "$PUBLIC_TREE")
elif [ "${MMIT_RELEASE_CHANNEL:-Public Beta}" = "Private build" ]; then
  CHECK_ARGS+=(--allow-private-channel)
fi
python3 scripts/check_release_archives.py "${CHECK_ARGS[@]}"

ls -l "$OUT"
echo "release $VERSION ready: tag mmit-v$VERSION and attach every file in $OUT"
