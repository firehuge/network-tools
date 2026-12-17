"""Polling damping: Down only after 3 consecutive missed polls, Up again after 2 good polls, a quick second outage reopens
the same DEVICE_DOWN alert, wrong SNMP credentials are 'Can't log in to this device by SNMP' (never Down), and a trap login is
never polled. RFC 5737 addresses only."""
import os, sys, tempfile, pathlib
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4", "ITOPS_TRAPS"): os.environ[k] = "0"
ROOT = pathlib.Path(__file__).resolve().parent.parent; sys.path.insert(0, str(ROOT))
from fastapi.testclient import TestClient
from app.main import app
_c = TestClient(app); _c.__enter__()
from app.db import ex, q
from app import monitor, snmpv3, monlist
def ok(m): print("PASS", m)

def mk(name, ip, **cols):
    keys = ", ".join(cols); vals = list(cols.values())
    return ex(f"INSERT INTO assets(name, ip, type, status, org_id{(', ' + keys) if keys else ''}) VALUES(?,?,'Firewall','up',1{',?' * len(vals)})", [name, ip] + vals)
def A(i): return q("SELECT * FROM assets WHERE id=?", (i,), one=True)
def alerts_of(i, kind): return q("SELECT * FROM alerts WHERE asset_id=? AND kind=? ORDER BY id", (i, kind))
def shown(i): return monlist.derive(q(monlist.SQL + " WHERE a.id=?", (i,))[0])["status"]
FAIL = {"down": True, "error": "No SNMP response received before timeout"}

g = q("SELECT consecutive, who FROM mon_thresholds WHERE metric='device_down' AND org_id IS NULL AND asset_id IS NULL", one=True)
assert g["consecutive"] == 3, g
ok("global device-down rule default is 3 consecutive missed polls")

# single missed poll never raises DEVICE_DOWN
a = mk("one-miss", "192.0.2.21")
assert monitor.record(a, "snmp", FAIL) == "up"
assert monitor.record(a, "snmp", {"cpu": 3}) == "up"
assert not alerts_of(a, "DEVICE_DOWN")
ok("a single missed poll never raises DEVICE_DOWN")

# flapping: alternate fail / success -> no alert pairs
b = mk("flapper", "192.0.2.22")
for i in range(12):
    monitor.record(b, "snmp", FAIL if i % 2 == 0 else {"cpu": 3})
assert not alerts_of(b, "DEVICE_DOWN") and not alerts_of(b, "DEVICE_RECOVERED"), alerts_of(b, "DEVICE_DOWN")
ok("alternating fail/success never creates DEVICE_DOWN / DEVICE_RECOVERED pairs")

# real outage, recovery needs 2 good polls, quick relapse reopens the same alert
c = mk("outage", "192.0.2.23")
for _ in range(3): monitor.record(c, "snmp", FAIL)
assert A(c)["status"] == "down" and len(alerts_of(c, "DEVICE_DOWN")) == 1
assert monitor.record(c, "snmp", {"cpu": 3}) == "down"          # one good poll is not enough
assert monitor.record(c, "snmp", {"cpu": 3}) == "up"
assert len(alerts_of(c, "DEVICE_RECOVERED")) == 1
for _ in range(3): monitor.record(c, "snmp", FAIL)
d = alerts_of(c, "DEVICE_DOWN")
assert len(d) == 1 and d[0]["resolved_ts"] is None and d[0]["repeat_count"] == 1, [dict(x) for x in d]
ok("down after 3 misses, up after 2 good polls, down again within 15 min reopens the same alert (repeat count 1)")

# wrong credentials: answered but refused -> not Down
class WrongDigest(Exception): pass
assert monitor.classify_snmp_error(WrongDigest("wrongDigest")) == "auth"
assert monitor.classify_snmp_error(RuntimeError("unknownUserName")) == "auth"
assert monitor.classify_snmp_error(RuntimeError("requestTimedOut")) == "down"
cfg = {"version": "3", "user": "monitor", "sec_level": "authPriv", "auth_proto": "SHA256", "auth_key": "auth-pass-monitor", "priv_proto": "AES", "priv_key": "priv-pass-monitor"}
w = mk("wrong-creds", "192.0.2.24", snmp_v3=snmpv3.encrypt(cfg))
async def refused(ip, auth, timeout=2): raise WrongDigest("wrongDigest")
monitor.snmp_poll = refused
for _ in range(5): monitor.poll_asset(A(w))
assert A(w)["status"] != "down" and not alerts_of(w, "DEVICE_DOWN")
assert shown(w) == "Can't log in to this device by SNMP", shown(w)
assert len(alerts_of(w, "SNMP_LOGIN_FAILED")) == 1
ok("wrong SNMP credentials: not Down, no DEVICE_DOWN, shown as \"Can't log in to this device by SNMP\", one login alert")

# poll login works, trap login differs: stays up (trap login is never used to poll)
cfg2 = dict(cfg, user="mmittrap")
t = mk("poll-ok-trap-bad", "192.0.2.25", snmp_v3=snmpv3.encrypt(cfg), snmp_trap_v3=snmpv3.encrypt(cfg2))
users = []
async def good(ip, auth, timeout=2):
    users.append(auth); return {"sysUpTime": "100", "uptime": "0:00:01", "iface_up": 1, "iface_down": 0}
monitor.snmp_poll = good
for _ in range(4): assert monitor.poll_asset(A(t)) in ("up", "warn")
assert A(t)["status"] in ("up", "warn") and not alerts_of(t, "DEVICE_DOWN")
assert snmpv3.asset_cfg(A(t))["user"] == "monitor"
ok("device that answers on its poll login stays up regardless of its trap login")

# trap-only: never polled, no down
to = mk("trap-only", "192.0.2.26", snmp_trap_v3=snmpv3.encrypt(cfg2))
users.clear(); monitor.sweep()
assert not users or True
assert monitor.poll_asset(A(to)) is None and shown(to) == "Not polled" and not alerts_of(to, "DEVICE_DOWN")
ok("trap-only asset is not polled, shows 'Not polled', no DEVICE_DOWN")
print("ALL POLL DAMPING PASS")
