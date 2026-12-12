#!/bin/bash
# Minimal sqlite3 CLI stand-in for upgrade tests (backup + integrity_check + simple SQL).
DB=""
ARGS=()
while [ $# -gt 0 ]; do
  case "$1" in
    -*) shift ;;
    *) if [ -z "$DB" ]; then DB="$1"; else ARGS+=("$1"); fi; shift ;;
  esac
done
SQL="${ARGS[*]}"
python3 - "$DB" "$SQL" <<'PY'
import sqlite3, sys, shutil, os
db, sql = sys.argv[1], sys.argv[2]
if sql.startswith(".backup"):
    # .backup 'path' or .backup path
    dest = sql.split(None, 1)[1].strip().strip("'\"")
    os.makedirs(os.path.dirname(dest) or ".", exist_ok=True)
    shutil.copy2(db, dest)
    sys.exit(0)
con = sqlite3.connect(db)
if "integrity_check" in sql.lower():
    print(con.execute("PRAGMA integrity_check").fetchone()[0])
else:
    cur = con.execute(sql)
    for row in cur.fetchall():
        print("|".join("" if v is None else str(v) for v in row))
    con.commit()
con.close()
PY
