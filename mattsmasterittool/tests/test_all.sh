#!/bin/bash
# Full local/release test run, strictly sequential: pytest (unit) first, then the isolated browser/HTTP E2E sweep (tests/run_all.sh)
# with its single test server. Never run pytest and run_all side by side: they starved each other and cascaded into
# connection-refused failures. Holds /tmp/mmit-test-runner.lock for the whole run so a second run refuses to start.
#   bash tests/test_all.sh            # pytest, then every E2E suite + crawl
#   MMIT_EXTRA_PYTHONPATH=<playwright venv site-packages> bash tests/test_all.sh   # for the *_browser suites
set -u
R="$(cd "$(dirname "$0")/.." && pwd)"; cd "$R"
exec 9>/tmp/mmit-test-runner.lock
flock -n 9 || { echo "MMIT tests: another test run holds /tmp/mmit-test-runner.lock; refusing to run in parallel" >&2; exit 3; }
echo "== 1/2 pytest (unit) =="
.venv/bin/pytest -q -p no:cacheprovider; prc=$?
echo "== 2/2 isolated E2E (run_all.sh, unit tests not repeated) =="
MMIT_RUNNER_LOCK_HELD=1 MMIT_SKIP_UNIT=1 bash tests/run_all.sh "$@"; erc=$?
echo "TEST_ALL pytest_rc=$prc e2e_rc=$erc"
[ "$prc" = 0 ] && [ "$erc" = 0 ]
