"""Config change checks stay correct when SQLite reuses cfg_versions ids (retention or device removal deleted the newest backups).
An older check row for another device with the same version id must not hide a new unapproved change. Also: the upgrade from the
old table-wide UNIQUE(version_id) keeps every row and is safe to run again. Script style, own temp DB, synthetic data only."""
import os, sys, tempfile, sqlite3
D = tempfile.mkdtemp(prefix="mmit-cfgru-"); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT)
import app.main  # noqa: F401
db_init = True
from app import db, alerts
from app.db import ex, q, conn
from app.p4 import cfgchanges as cc, netcfg as nc
from app import db; db.init()
alerts._deliver = lambda *a, **k: None
def ok(m): print("PASS", m)
alerts_for = lambda aid: q("SELECT COUNT(*) n FROM alerts WHERE kind=? AND asset_id=?", (cc.KIND, aid), one=True)["n"]

# upgrade an old-style table (version_id UNIQUE) that already holds rows
with conn() as c:
    c.execute("DROP TABLE cfg_change_checks")
    c.execute("""CREATE TABLE cfg_change_checks(id INTEGER PRIMARY KEY, asset_id INTEGER NOT NULL, org_id INTEGER, version_id INTEGER NOT NULL UNIQUE, prev_id INTEGER NOT NULL,
      ts TEXT, window_from TEXT, window_to TEXT, added INTEGER, removed INTEGER, status TEXT NOT NULL CHECK(status IN ('Authorized','Unapproved','Acknowledged')),
      change_id INTEGER, alert_id INTEGER, who TEXT, decided_by TEXT, decided_ts TEXT, note TEXT)""")
    c.execute("INSERT INTO cfg_change_checks(asset_id,version_id,prev_id,status,note) VALUES(900,901,900,'Acknowledged','kept')")
cc.migrate(); cc.migrate()
with conn() as c:
    uq = [[x[2] for x in c.execute(f"PRAGMA index_info('{r[1]}')")] for r in c.execute("PRAGMA index_list(cfg_change_checks)") if r[2]]
assert ["version_id"] not in uq, uq
cols = [r["name"] for r in q("PRAGMA table_info(cfg_change_checks)")]; assert "version_sha" in cols and "prev_sha" in cols, cols
assert q("SELECT note FROM cfg_change_checks WHERE asset_id=900", one=True)["note"] == "kept"
ok("upgrade drops the table-wide UNIQUE(version_id), matches checks to the exact backup by content hash, keeps existing rows, and is safe to run again")

OLD = ex("INSERT INTO assets(name,type,ip,status) VALUES('ru-old','Firewall','192.0.2.30','Active')")
nc.store(OLD, "hostname old\n", "upload", "t"); nc.store(OLD, "hostname old\nntp server 192.0.2.1\n", "upload", "t")
assert alerts_for(OLD) == 1
old_ids = [r["id"] for r in q("SELECT id FROM cfg_versions WHERE asset_id=? ORDER BY id", (OLD,))]
ex("DELETE FROM cfg_versions WHERE asset_id=?", (OLD,))   # device removed / backups purged; its check rows stay as history
NEW = ex("INSERT INTO assets(name,type,ip,status) VALUES('ru-new','Switch','192.0.2.31','Active')")   # no customer assigned
nc.store(NEW, "hostname new\n", "upload", "t"); nc.store(NEW, "hostname new\nusername backdoor privilege 15 secret x\n", "upload", "t")
new_ids = [r["id"] for r in q("SELECT id FROM cfg_versions WHERE asset_id=? ORDER BY id", (NEW,))]
assert new_ids == old_ids, (old_ids, new_ids)
ok("SQLite reused the deleted backup ids for the new device (the situation that hid the alert)")
row = q("SELECT * FROM cfg_change_checks WHERE asset_id=?", (NEW,), one=True)
assert row and row["status"] == "Unapproved" and alerts_for(NEW) == 1, (row, alerts_for(NEW))
assert q("SELECT org_id FROM alerts WHERE kind=? AND asset_id=?", (cc.KIND, NEW), one=True)["org_id"] is None
ok("the new device's unapproved change is recorded and raises its one CONFIG_UNAPPROVED_CHANGE alert (device with no customer covered)")
nc.store(NEW, "hostname new\nusername backdoor privilege 15 secret x\n", "upload", "t"); cc.check_asset(NEW); cc.tick()
assert alerts_for(NEW) == 1 and q("SELECT COUNT(*) n FROM alerts WHERE kind='config-drift'", one=True)["n"] == 0
ok("repeat checks raise no second alert, and no legacy config-drift alert is raised")
assert cc.for_version(new_ids[-1])["asset_id"] == NEW
ok("the diff page shows the check for the device that owns the backup")
# a removed device's asset id is reused too: its old check rows (same asset id, same version ids) stay behind
GONE = ex("INSERT INTO assets(name,type,ip,status) VALUES('ru-gone','Firewall','192.0.2.32','Active')")
nc.store(GONE, "hostname gone\n", "upload", "t"); nc.store(GONE, "hostname gone\nlogging host 192.0.2.9\n", "upload", "t")
assert alerts_for(GONE) == 1
ex("DELETE FROM cfg_versions WHERE asset_id=?", (GONE,)); ex("DELETE FROM assets WHERE id=?", (GONE,))
AGAIN = ex("INSERT INTO assets(name,type,ip,status) VALUES('ru-again','Switch','192.0.2.33','Active')")
assert AGAIN == GONE, (AGAIN, GONE)
nc.store(AGAIN, "hostname again\n", "upload", "t"); nc.store(AGAIN, "hostname again\nusername backdoor privilege 15 secret x\n", "upload", "t")
assert alerts_for(AGAIN) == 2, alerts_for(AGAIN)   # the removed device's alert stays as history; the new device adds its own
ok("a new device that reuses a removed device's asset id and backup ids still raises its unapproved-change alert")
cc.check_asset(AGAIN); cc.tick(); assert alerts_for(AGAIN) == 2
ok("and still only one alert after repeat checks")
print("ALL CFG CHANGE REUSED ID TESTS PASSED")
