#!/bin/bash
# Isolated load test: fresh temp DATA_DIR, synthetic seed, own uvicorn on :8812, then tests/load_test.py. Never touches /opt/mmit/data.
#   bash tests/load_run.sh [--scale 0.5] [load_test.py args: --n 15 --budget 1.0 --json out.json]
R="$(cd "$(dirname "$0")/.." && pwd)"; cd "$R"
[ "$MMIT_RUNNER_LOCK_HELD" = 1 ] || { exec 9>/tmp/mmit-test-runner.lock; flock -n 9; } || { echo "another test run holds /tmp/mmit-test-runner.lock" >&2; exit 3; }
T=$(mktemp -d /tmp/mmit-load-XXXXXX); mkdir -p "$T/ntp" "$T/cfgfx"
export MMIT_TEST_DIR=$T MMIT_E2E=1 MMIT_REQUIRE_ISOLATED=1 MMIT_PWFILE=$T/initial_admin_password.txt DATA_DIR=$T ITOPS_DB=$T/itops.db E2E_DB=$T/itops.db
export ITOPS_POLLER=0 ITOPS_SCANNER=0 ITOPS_RUNNER=0 ITOPS_P4=1 ITOPS_P4_SECONDS=3600 ITOPS_CLOUD_STUB=1 ITOPS_CLOUD_STUB_DIR=$T/cloudstub PYTHONPATH=.
.venv/bin/python -c "from tests.isolation import require_isolated; require_isolated()" || exit 2
SC=""; if [ "$1" = "--scale" ]; then SC="--scale $2"; shift 2; fi
echo "DATA_DIR=$T"; .venv/bin/python tests/load_seed.py $SC 2>&1 | grep -v -E "Deprecat|from starlette|INFO"
nohup .venv/bin/uvicorn app.main:app --port 8812 > $T/server.log 2>&1 &
SP=$!; for i in $(seq 1 60); do [ "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8812/login)" = 200 ] && break; sleep 1; done
.venv/bin/python tests/load_test.py http://127.0.0.1:8812 "$@"; rc=$?
kill $SP 2>/dev/null; echo "isolated DATA_DIR $T (rm -rf to clean); db $(du -sh $T/itops.db | cut -f1)"; exit $rc
