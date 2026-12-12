#!/bin/bash
# Fetch the full, public NIST SP 800-53 Rev 5 OSCAL catalog + LOW/MODERATE/HIGH baselines (usnistgov/oscal-content, NIST terms)
# into a cache dir OUTSIDE the repo, so e2e_grc / e2e_conmon run against real content instead of skipping.
#   bash tests/fetch_test_content.sh [dir]   (default: $MMIT_TEST_CONTENT or ~/mmit-test-content)
# run_all.sh uses <dir>/nist automatically when it holds the catalog. Nothing here is committed to git.
set -euo pipefail
D=${1:-${MMIT_TEST_CONTENT:-$HOME/mmit-test-content}}/nist; mkdir -p "$D"
U=https://raw.githubusercontent.com/usnistgov/oscal-content/main/nist.gov/SP800-53/rev5/json
for f in NIST_SP-800-53_rev5_catalog.json NIST_SP-800-53_rev5_LOW-baseline_profile.json NIST_SP-800-53_rev5_MODERATE-baseline_profile.json NIST_SP-800-53_rev5_HIGH-baseline_profile.json; do
  curl -fsSL --retry 3 -o "$D/$f.tmp" "$U/$f" && mv "$D/$f.tmp" "$D/$f"
done
# 800-171r3: keep the small fixture (MMIT's own e2e only needs the import path)
cp "$(cd "$(dirname "$0")" && pwd)/fixtures/nist/171r3.json" "$D/171r3.json"
python3 -c "import json,sys;c=json.load(open('$D/NIST_SP-800-53_rev5_catalog.json'));print('catalog groups:',len(c['catalog']['groups']))"
echo "NIST OSCAL content in $D"
