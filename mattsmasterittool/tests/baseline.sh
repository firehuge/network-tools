#!/bin/bash
# Reproducible, isolated full-suite run of any git revision: tests/baseline.sh <rev> [outdir]
# - fresh git worktree + fresh state dir (no shared DB), clean env (env -i: no inherited ITOPS_DB etc.)
# - waits for server readiness (password file + /login 200) before suites
# - uses the revision's own SUITES list; per-suite logs in outdir
# Optional fixtures (declared, never guessed): E2E_CONTENT dir (DISA STIG/CCI/SSG/OSCAL downloads) for e2e_lib;
# E2E_SNMP_SIM host:port (snmpsim) for live SNMP parts of e2e_snmp/e2e_topo. Unset -> e2e_lib SKIP, live SNMP skipped.
set -u
REV=${1:?rev}; R=$(cd "$(dirname "$0")/.." && pwd); SHA=$(git -C "$R" rev-parse --short "$REV")
OUT=${2:-/tmp/mmit-baseline-$SHA}; rm -rf "$OUT"; mkdir -p "$OUT"; W=$(mktemp -d /tmp/mmit-bl-XXXX); T=$W/state
git -C "$R" worktree add -f --detach "$W/src" "$REV" >/dev/null 2>&1 || { echo "worktree failed"; exit 2; }
ln -s "$R/.venv" "$W/src/.venv"
CLEAN=(env -i HOME="$HOME" PATH="/usr/local/bin:/usr/bin:/bin" LANG=C.UTF-8 MMIT_TEST_DIR="$T" ITOPS_DB="$T/itops.db" E2E_DB="$T/itops.db" \
  MMIT_PWFILE="$T/initial_admin_password.txt" E2E_NTP_DIR="$T/ntp" E2E_CFG_DIR="$T/cfgfx" PYTHONPATH=. E2E_SNMP_SIM="${E2E_SNMP_SIM:-}" E2E_CONTENT="${E2E_CONTENT:-/nonexistent}" ITOPS_CFG_S3_STUB="${ITOPS_CFG_S3_STUB:-}" ITOPS_CLOUD_STUB="${ITOPS_CLOUD_STUB:-}")
cd "$W/src"; "${CLEAN[@]}" bash tests/dev_server.sh > "$OUT/server_start.txt" 2>&1
for i in $(seq 1 90); do [ -s "$T/initial_admin_password.txt" ] && [ "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8811/login)" = 200 ] && break; sleep 1; done
echo "ready_after=${i}s rev=$SHA" > "$OUT/summary.txt"
"${CLEAN[@]}" .venv/bin/python -c "import sqlite3,sys;c=sqlite3.connect(sys.argv[1]);c.execute(\"INSERT INTO settings(k,v) VALUES('approvals_enforce','off') ON CONFLICT(k) DO UPDATE SET v='off'\");c.commit()" "$T/itops.db"
SUITES=$(grep -oP '^SUITES="\K[^"]+' tests/run_all.sh); [ -f tests/e2e_alert_scope.py ] && SUITES="$SUITES e2e_alert_scope"
# ONLY="e2e_x e2e_y": run just these on this fresh DB (used for suites with alert-destination guards, which refuse
# once an earlier suite has configured a sink — run each of them in its own fresh harness).
[ -n "${ONLY:-}" ] && SUITES="$ONLY"
for s in $SUITES; do
  if [ "$s" = e2e_lib ] && [ ! -d "${E2E_CONTENT:-/nonexistent}" ]; then echo "$s: SKIP (E2E_CONTENT not provided)" >> "$OUT/summary.txt"; continue; fi
  "${CLEAN[@]}" timeout 600 .venv/bin/python tests/$s.py http://127.0.0.1:8811 > "$OUT/$s.log" 2>&1; rc=$?
  echo "$s: rc=$rc $(grep -c '^PASS' "$OUT/$s.log") pass | $(tail -1 "$OUT/$s.log" | cut -c1-140)" >> "$OUT/summary.txt"
done
"${CLEAN[@]}" .venv/bin/python tests/crawl.py http://127.0.0.1:8811 "$T/initial_admin_password.txt" > "$OUT/crawl.log" 2>&1; echo "crawl: $(tail -1 "$OUT/crawl.log")" >> "$OUT/summary.txt"
grep -h "^FAIL" "$OUT/crawl.log" >> "$OUT/summary.txt"
pkill -f "uvicorn app.main:app --port 8811"; cp "$T/server.log" "$OUT/server.log" 2>/dev/null
cd "$R"; git worktree remove --force "$W/src" >/dev/null 2>&1; echo "$OUT"
