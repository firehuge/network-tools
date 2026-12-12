#!/usr/bin/env bash
# Exercise install/server/upgrade.sh against an isolated fake install tree (never /opt/mmit/data).
set -euo pipefail
R="$(cd "$(dirname "$0")/.." && pwd)"
ROOT=$(mktemp -d /tmp/mmit-upgrade-XXXXXX)
export MMIT_APP="$ROOT/opt/mmit"
export MMIT_UPGRADE_BACKUP_DIR="$ROOT/backups"
export MMIT_HEALTH_URL="http://127.0.0.1:18999/login"
export MMIT_HEALTH_TRIES=8
export MMIT_ACCEPT_LICENSE=yes
export MMIT_UPGRADE_ALLOW_NONROOT=1
export MMIT_UPGRADE_SKIP_CHOWN=1
export MMIT_UPGRADE_SKIP_PIP=1
export MMIT_UPGRADE_FAKE_LOG="$ROOT/fake.log"
mkdir -p "$MMIT_APP/data" "$MMIT_APP/app" "$MMIT_APP/.venv/bin" "$ROOT/bin"
cp "$R/tests/fixtures/upgrade/rsync-stub.sh" "$ROOT/bin/rsync"
chmod +x "$ROOT/bin/rsync"
cp "$R/tests/fixtures/upgrade/sqlite3-stub.sh" "$ROOT/bin/sqlite3"
chmod +x "$ROOT/bin/sqlite3"
: > "$MMIT_UPGRADE_FAKE_LOG"

cat > "$ROOT/bin/systemctl" << 'S'
#!/bin/bash
echo "systemctl $*" >> "$MMIT_UPGRADE_FAKE_LOG"
exit 0
S
chmod +x "$ROOT/bin/systemctl"

HEALTH_FLAG="$ROOT/health_ok"
echo 1 > "$HEALTH_FLAG"
cat > "$ROOT/bin/curl" << C
#!/bin/bash
if [ -f "$HEALTH_FLAG" ] && [ "\$(cat "$HEALTH_FLAG")" = 1 ]; then echo -n 200; else echo -n 500; fi
C
chmod +x "$ROOT/bin/curl"
export PATH="$ROOT/bin:/usr/bin:/bin"

python3 - << PY
import sqlite3, pathlib
app = pathlib.Path("$MMIT_APP")
c = sqlite3.connect(app/"data/itops.db")
c.execute("CREATE TABLE settings(k TEXT PRIMARY KEY, v TEXT)")
c.execute("INSERT INTO settings VALUES('probe','v1')")
c.commit(); c.close()
(app/"app/marker.py").write_text("OLD=1\n")
(app/"data/VERSION").write_text("0.19.0\n")
(app/"requirements.txt").write_text("# empty\n")
(app/".venv/bin/pip").write_text("#!/bin/bash\nexit 0\n")
(app/".venv/bin/pip").chmod(0o755)
(app/"data/license_accepted.txt").write_text("notice_version=2026-11-09-apache-2.0\naccepted_at=test\n")
PY

echo "=== upgrade success path ==="
bash "$R/install/server/upgrade.sh"
grep -qx "$(tr -d " \n" < "$R/VERSION")" "$MMIT_APP/data/VERSION"
test -f "$MMIT_APP/app/meta.py"
test -d "$MMIT_UPGRADE_BACKUP_DIR"
echo PASS upgrade_success

echo "=== upgrade rollback path ==="
echo 'BEFORE_ROLLBACK=1' > "$MMIT_APP/app/rollback_probe.txt"
# Force a new backup that includes the probe, then fail health on next upgrade
# First take a successful "current" state version bump to force re-apply:
echo 0.19.9 > "$MMIT_APP/data/VERSION"
echo 0 > "$HEALTH_FLAG"
set +e
bash "$R/install/server/upgrade.sh"
rc=$?
set -e
[ "$rc" -ne 0 ] || { echo "expected non-zero on health fail"; exit 1; }
test -f "$MMIT_APP/app/rollback_probe.txt"
grep -q LAST_ROLLBACK "$MMIT_UPGRADE_BACKUP_DIR"/* 2>/dev/null || test -f "$MMIT_UPGRADE_BACKUP_DIR/LAST_ROLLBACK"
echo PASS upgrade_rollback

echo 1 > "$HEALTH_FLAG"
echo "ALL UPGRADE ISOLATED PASS"
echo "$ROOT" > /tmp/mmit_upgrade_last_root.txt
