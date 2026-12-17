"""SNMP interface warn vs API/SSH reachability checks (flap fix).
SNMP marks a device warn for admin-up/oper-down interfaces; an API/SSH check ~10 s later confirms reachability but must not
clear that warn, so the next SNMP poll does not raise a fresh DEVICE_WARN. One DEVICE_WARN per hour per down-interface set;
a changed set is a new alert; admin-shut ports never warn. Down after 3 misses / up after 2 good polls stays as is.
RFC 5737 addresses only."""
import os, sys, tempfile, pathlib
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4", "ITOPS_TRAPS"): os.environ[k] = "0"
ROOT = pathlib.Path(__file__).resolve().parent.parent; sys.path.insert(0, str(ROOT))
from fastapi.testclient import TestClient
from app.main import app
_c = TestClient(app); _c.__enter__()
from app.db import ex, q
from app import monitor
def ok(m): print("PASS", m)

def mk(name, ip):
    return ex("INSERT INTO assets(name, ip, type, status, org_id) VALUES(?,?,'Firewall','up',1)", (name, ip))
def A(i): return q("SELECT * FROM assets WHERE id=?", (i,), one=True)
def warns(i): return q("SELECT * FROM alerts WHERE asset_id=? AND kind='DEVICE_WARN' ORDER BY id", (i,))
def ifs(**ports):
    return {n: {"name": name, "admin": adm, "oper": oper} for n, (name, adm, oper) in enumerate(ports.values(), 1)}

def snmp(i, ports, uptime):
    f = ifs(**ports)
    return monitor.record(i, "snmp", {"cpu": 5, "uptime": uptime, "ifaces": f, "answered": True})

P_DOWN = {"p1": ("port1", "up", "up"), "p2": ("port2", "up", "down"), "p3": ("port3", "down", "down")}
P_OK = {"p1": ("port1", "up", "up"), "p2": ("port2", "up", "up"), "p3": ("port3", "down", "down")}

# down set: admin-shut port3 is not listed
assert monitor.down_ifaces(ifs(**P_DOWN)) == ["port2"]; ok("down set lists only admin-up / oper-down ports (admin-shut port3 excluded)")

# admin-shut only: no warn
s = mk("shut-only", "192.0.2.61")
assert snmp(s, P_OK, "1:00:00") == "up" and A(s)["iface_down"] == 0 and not warns(s)
ok("admin-shut ports alone never raise a warn")

# flap: SNMP warn, API up, repeated cycles -> stays warn, one alert
a = mk("flap-fgt", "192.0.2.62")
for n in range(6):
    st = snmp(a, P_DOWN, f"1:0{n}:00")
    assert st == "warn" and A(a)["status"] == "warn", (n, st, A(a)["status"])
    st = monitor.record(a, "api", {"cpu": 4, "uptime": f"1:0{n}:10"})
    assert st == "warn" and A(a)["status"] == "warn", (n, "api", st, A(a)["status"])
assert len(warns(a)) == 1, [w["message"] for w in warns(a)]
ok("SNMP warn then API up, 6 cycles: device stays warn and exactly one DEVICE_WARN alert")
assert "port2" in warns(a)[0]["message"] and "port3" not in warns(a)[0]["message"], warns(a)[0]["message"]
ok("alert names the down interface, not the admin-shut one")

# SSH same
b = mk("flap-ssh", "192.0.2.63")
for n in range(3):
    snmp(b, P_DOWN, f"2:0{n}:00"); assert monitor.record(b, "ssh", {"cpu": 1}) == "warn"
assert len(warns(b)) == 1; ok("SSH check does not clear an SNMP interface warn either")

# changed down set -> new alert
P_TWO = dict(P_DOWN, p4=("port4", "up", "down"))
assert snmp(a, P_TWO, "1:10:00") == "warn"
assert len(warns(a)) == 2, [w["message"] for w in warns(a)]
ok("a changed set of down interfaces raises a new DEVICE_WARN alert")
monitor.record(a, "api", {"cpu": 1}); snmp(a, P_TWO, "1:11:30")
assert len(warns(a)) == 2; ok("the new down set is also alerted once")

# next good SNMP poll clears the warn
assert snmp(a, P_OK, "1:12:00") == "up" and A(a)["status"] == "up"
ok("a later SNMP poll with interfaces healthy clears the SNMP warn")

# warn older than an hour alerts again (simulate by ageing the stored alerts)
c = mk("hourly", "192.0.2.64")
snmp(c, P_DOWN, "3:00:00"); monitor.record(c, "api", {})
ex("UPDATE alerts SET ts=datetime(ts,'-61 minutes') WHERE asset_id=?", (c,))
ex("UPDATE assets SET status='up' WHERE id=?", (c,))   # e.g. status reset by hand
snmp(c, P_DOWN, "4:01:00")
assert len(warns(c)) == 2; ok("after an hour the same down set raises DEVICE_WARN again")

# damping unchanged
d = mk("damping", "192.0.2.65")
FAIL = {"down": True, "error": "timeout"}
monitor.record(d, "snmp", FAIL); monitor.record(d, "api", FAIL); assert A(d)["status"] == "up"
monitor.record(d, "snmp", FAIL); assert A(d)["status"] == "down"
assert monitor.record(d, "api", {"cpu": 1}) == "down"
assert monitor.record(d, "snmp", {"cpu": 1}) == "up"
ok("down after 3 misses and up after 2 good polls unchanged; API/SNMP recovery clears the Down")
print("ALL SNMP WARN FLAP PASS")
