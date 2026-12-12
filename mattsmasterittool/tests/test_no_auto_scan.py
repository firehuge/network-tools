"""Guard: MMIT never scans or sweeps the network on its own. Seeded schedules are off, startup does not catch up missed runs, topology collection (SNMP, device API, SSH, config backups) is opt-in."""
import os, sys, tempfile
D = tempfile.mkdtemp(); os.environ.setdefault("ITOPS_DB", os.path.join(D, "t.db")); os.environ.setdefault("DATA_DIR", D)
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
from app.db import conn, SCHEMA, init2, init3, init4
with conn() as c: c.executescript(SCHEMA)
init2(); init3(); init4()
from app.agents import init5; init5()
from app.reportview import init6; init6()
from app.agentless import init7; init7()
from app.content import init8; init8()
from app.scanner import init9; init9()
from app.p3db import init10, ensure_ticket_cols; init10(); ensure_ticket_cols()
from app.forms import init11; init11()
from app.remed import init12; init12()
from app.p4 import init13; init13()
import datetime as dt
from app.db import q, ex
from app import scanner
from app.p4 import topo
started = []
scanner.run_job = lambda jid: started.append(jid)
topo.collect_all = lambda *a, **k: started.append("topo")

pols = q("SELECT * FROM scan_policies WHERE builtin=1")
assert pols and all(int(p["enabled"] or 0) == 0 and not p["next_run"] for p in pols), [dict(p) for p in pols]
print("PASS every seeded scan schedule (discovery, vuln, compliance) is off with no next run")

scanner.sweep()
assert not started and not q("SELECT 1 FROM scan_jobs", one=True)
print("PASS a scheduler sweep on a fresh install queues and runs nothing")

# existing install that still has the old enabled builtins -> one-time migration turns them off
ex("UPDATE scan_policies SET enabled=1, next_run='2000-01-01 02:00:00' WHERE builtin=1")
ex("DELETE FROM settings WHERE k=?", (scanner.SCHEDULED_SCANS_OPT_IN_FLAG,))
scanner.migrate_scheduled_scans_opt_in()
assert all(int(p["enabled"] or 0) == 0 and not p["next_run"] for p in q("SELECT * FROM scan_policies WHERE builtin=1"))
print("PASS upgrade turns off previously enabled system-seeded schedules once")

# operator opts in to a schedule, MMIT was off past its time: startup must not fire it
pid = ex("INSERT INTO scan_policies(name,types,targets,cred_ids,schedule,at_time,dow,enabled,options,who) VALUES('Opted-in discovery','discovery','{\"subnets\": [\"all\"]}','','daily','02:00',0,1,'{}','admin')")
ex("UPDATE scan_policies SET next_run='2000-01-01 02:00:00' WHERE id=?", (pid,))
ex("INSERT INTO scan_jobs(policy_id,name,types,targets,status,who) VALUES(?,?,?,?,'Queued','scheduler')", (pid, "stale", "discovery", "{}"))
manual = ex("INSERT INTO scan_jobs(name,types,targets,status,who) VALUES('manual run','discovery','{}','Queued','admin')")
scanner.skip_missed_runs()
nr = q("SELECT next_run FROM scan_policies WHERE id=?", (pid,), one=True)["next_run"]
assert nr and nr > dt.datetime.now().isoformat(sep=" "), nr
assert q("SELECT status FROM scan_jobs WHERE name='stale'", one=True)["status"] == "Cancelled"
assert q("SELECT status FROM scan_jobs WHERE id=?", (manual,), one=True)["status"] == "Queued"
started.clear(); scanner.sweep()
assert started == [manual], started
print("PASS startup skips missed scheduled runs (next slot in the future); only the person-started job runs")

# SNMP topology collection is opt-in
from app.main_p2 import setset
topo.tick(); assert "topo" not in started
print("PASS topology SNMP walk does not run unless turned on")
setset("topo_enabled", "1"); topo.tick()
import time; time.sleep(0.3)
assert "topo" in started
print("PASS topology walk runs once the operator turns it on")
print("ALL NO-AUTO-SCAN PASS")
