"""Monitoring recovery + vulnerability finding -> ticket -> change -> re-scan loops (opsloop). No network: collectors and OSV stubbed."""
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
from app.db import q, ex
from app import alerts, monitor
from app.p4 import opsloop, vulnscan
alerts._deliver = lambda *a, **k: None

# --- monitoring: down -> incident from alert -> recovery resolves alert and notes the incident
aid = ex("INSERT INTO assets(name,type,ip,status,demo) VALUES('LAB-SRV-01','Server','192.0.2.50','up',0)")
monitor.record(aid, "agent-timeout", {"down": True})
al = q("SELECT * FROM alerts WHERE kind='DEVICE_DOWN' AND asset_id=?", (aid,), one=True)
assert al and al["resolved_ts"] is None, al
from app.main_p2 import _new_ticket
tid = _new_ticket("LAB-SRV-01 down", "x", "P2", "Server", "tester", aid)
opsloop.link_alert_ticket(al["id"], tid)
assert monitor.record(aid, "agent", {"cpu": 5, "mem": 20, "disk": 30}) == "down"   # one good check-in is not a recovery yet
monitor.record(aid, "agent", {"cpu": 5, "mem": 20, "disk": 30})
al = q("SELECT * FROM alerts WHERE id=?", (al["id"],), one=True)
assert al["resolved_ts"] and al["ticket_id"] == tid, al
assert q("SELECT 1 FROM alerts WHERE kind='DEVICE_RECOVERED' AND asset_id=?", (aid,), one=True)
assert any("reporting again" in n["note"] for n in q("SELECT note FROM ticket_notes WHERE ticket_id=?", (tid,)))
print("PASS down alert -> incident -> recovery resolves alert, fires DEVICE_RECOVERED, notes the incident")
monitor.record(aid, "agent", {"cpu": 5})
assert len(q("SELECT id FROM alerts WHERE kind='DEVICE_RECOVERED' AND asset_id=?", (aid,))) == 1
print("PASS no repeat recovery alert while it stays up")

# --- vulnerability finding -> ticket -> change Completed -> re-scan -> Fixed noted on the ticket
t = ex("INSERT INTO vs_targets(asset_id,host,cred_id,enabled,ecosystem) VALUES(?,?,?,1,'Ubuntu:24.04:LTS')", (aid, "192.0.2.50", 1))
fid = ex("""INSERT INTO vs_findings(target_id,asset_id,cve,vuln_id,pkg,installed,fixed,cvss,priority,risk,status,first_seen,last_seen)
            VALUES(?,?,'CVE-2099-0001','UBUNTU-CVE-2099-0001','curl','8.5.0-2ubuntu10','8.5.0-2ubuntu10.6',7.5,'P3',7.5,'Open','x','x')""", (t, aid))
tk, new = opsloop.finding_ticket(fid, "tester"); assert new
tk2, new2 = opsloop.finding_ticket(fid, "tester"); assert tk2 == tk and not new2
d = q("SELECT * FROM tickets WHERE id=?", (tk,), one=True)["description"]
assert "apt-get install --only-upgrade curl" in d and "8.5.0-2ubuntu10.6" in d, d
print("PASS finding opens one ticket with the fix spelled out (idempotent)")
cid = ex("INSERT INTO changes(title,status,change_type,risk) VALUES('patch curl','In Progress','Normal','Low')")
ex("INSERT INTO ticket_changes(ticket_id,change_id) VALUES(?,?)", (tk, cid))
assert opsloop.verify_targets_for_change(cid) == [t]
vulnscan._scan_target = lambda tg: ("Ubuntu 24.04", "Ubuntu:24.04:LTS", [("curl", "8.5.0-2ubuntu10.6")])
vulnscan.match_online = lambda tuples: ({}, 0)
vulnscan.epss_refresh = lambda c: None
rid = opsloop.verify_change(cid, "tester")
assert rid and q("SELECT status FROM vs_findings WHERE id=?", (fid,), one=True)["status"] == "Fixed"
notes = [n["note"] for n in q("SELECT note FROM ticket_notes WHERE ticket_id=?", (tk,))]
assert any("All findings fixed" in n for n in notes), notes
print("PASS change completion re-scans the host, finding -> Fixed, ticket says so")
print("ALL OPSLOOP PASS")

# --- sharper outage wording, recovery alert linked to the incident, repeat outage is a new alert
from app import monitor as M
a2 = ex("INSERT INTO assets(name,type,ip,status,demo) VALUES('LAB-SRV-02','Server','192.0.2.51','up',0)")
M.record(a2, "agent-timeout", {"down": True})
d1 = q("SELECT * FROM alerts WHERE kind='DEVICE_DOWN' AND asset_id=? ORDER BY id DESC", (a2,), one=True)
assert d1["message"].startswith("Agent stopped: LAB-SRV-02") and "may still be up" in d1["message"], d1["message"]
t2 = _new_ticket("LAB-SRV-02 agent", "x", "P2", "Server", "tester", a2); opsloop.link_alert_ticket(d1["id"], t2)
M.record(a2, "agent", {"cpu": 1}); M.record(a2, "agent", {"cpu": 1})   # recovered after 2 good check-ins
rec = q("SELECT * FROM alerts WHERE kind='DEVICE_RECOVERED' AND asset_id=? ORDER BY id DESC", (a2,), one=True)
assert rec["ticket_id"] == t2 and rec["resolved_ts"], dict(rec)
for _ in range(3): M.record(a2, "snmp", {"down": True, "error": "timeout"})   # down after 3 missed polls
# down again within 15 min of recovery: the same alert is reopened and counted, not a new pair
d2 = q("SELECT * FROM alerts WHERE kind='DEVICE_DOWN' AND asset_id=? ORDER BY id DESC", (a2,), one=True)
assert d2["id"] == d1["id"] and d2["resolved_ts"] is None and d2["repeat_count"] == 1, dict(d2)
ex("UPDATE alerts SET resolved_ts=datetime('now','localtime','-20 minutes') WHERE id=?", (d1["id"],)); ex("UPDATE assets SET status='up' WHERE id=?", (a2,))
for _ in range(3): M.record(a2, "snmp", {"down": True, "error": "timeout"})
d2 = q("SELECT * FROM alerts WHERE kind='DEVICE_DOWN' AND asset_id=? ORDER BY id DESC", (a2,), one=True)
assert d2["id"] != d1["id"] and d2["message"].startswith("Host unreachable: LAB-SRV-02") and "SNMP" in d2["message"], d2["message"]
assert M.AGENT_DOWN_MINUTES == 3
print("PASS 'Agent stopped' vs 'Host unreachable' wording; recovery alert links the incident; a repeat outage within 15 min reopens the alert; a later one is a new alert")
print("ALL OPSLOOP WAVE2 PASS")

# --- agent OS string follows check-ins; a hand-typed OS is kept
from app import agents as AG
a3 = ex("INSERT INTO assets(name,type,ip,status,demo,os_version) VALUES('LAB-SRV-03','Server','192.0.2.53','up',0,'')")
ex("INSERT INTO agents(asset_id,hostname,os,key_hash,revoked) VALUES(?,?,?,?,0)", (a3, "srv03", "", "h3"))
AG.refresh_os(a3, "Ubuntu 24.04.5 LTS · kernel 6.8")
assert q("SELECT os_version FROM assets WHERE id=?", (a3,), one=True)["os_version"] == "Ubuntu 24.04.5 LTS · kernel 6.8"
AG.refresh_os(a3, "Ubuntu 24.04.6 LTS · kernel 6.8")
assert q("SELECT os_version FROM assets WHERE id=?", (a3,), one=True)["os_version"] == "Ubuntu 24.04.6 LTS · kernel 6.8"
ex("UPDATE assets SET os_version='Ubuntu (golden image v7)' WHERE id=?", (a3,))
AG.refresh_os(a3, "Ubuntu 24.04.7 LTS · kernel 6.8")
assert q("SELECT os_version FROM assets WHERE id=?", (a3,), one=True)["os_version"] == "Ubuntu (golden image v7)"
assert q("SELECT os FROM agents WHERE asset_id=?", (a3,), one=True)["os"] == "Ubuntu 24.04.7 LTS · kernel 6.8"
print("PASS agent check-ins fill and update the OS; a hand-typed OS is kept")
