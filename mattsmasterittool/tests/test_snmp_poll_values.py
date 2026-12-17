"""SNMP poll: values that cannot be read (noSuchObject / noSuchInstance, text, hex, Timeticks printed as text) skip that
metric and never mark the device down (live C8kv 'invalid literal for int()'). RFC 5737 addresses only."""
import os, sys, tempfile, pathlib, asyncio, json
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4", "ITOPS_TRAPS"): os.environ[k] = "0"
ROOT = pathlib.Path(__file__).resolve().parent.parent; sys.path.insert(0, str(ROOT))
from fastapi.testclient import TestClient
from app.main import app
_c = TestClient(app); _c.__enter__()
from app.db import ex, q
from app import monitor, snmpv3
from pysnmp.proto.rfc1905 import NoSuchObject, NoSuchInstance
from pysnmp.proto.rfc1902 import TimeTicks, Integer, OctetString, ObjectIdentifier
def ok(m): print("PASS", m)

assert monitor.snmp_int(TimeTicks(12345)) == 12345 and monitor.snmp_int("7") == 7 and monitor.snmp_int(Integer(2)) == 2
for bad in (NoSuchObject(""), NoSuchInstance(""), "", "No Such Object currently exists at this OID", "0x1f", "12 seconds", None):
    assert monitor.snmp_int(bad) is None, bad
assert monitor._ticks_text("1:02:03.04") == 372304 and monitor._ticks_text("3 days, 1:02:03.04") == 3 * 8640000 + 372304
assert monitor._ticks_text("garbage") is None
ok("snmp_int / Timeticks text: numbers parsed, unreadable values give None without raising")

# fake pysnmp transport: the GET answers, but sysUpTime and ifOperStatus come back as noSuchObject / text
import pysnmp.hlapi.v3arch.asyncio as H
SCEN = {"uptime": NoSuchObject(""), "oper": [NoSuchInstance(""), "up"]}
class _T:
    @classmethod
    async def create(cls, *a, **k): return cls()
async def fake_get(eng, au, tgt, ctx, *objs):
    vals = {"1.3.6.1.2.1.1.3.0": SCEN["uptime"], "1.3.6.1.2.1.1.1.0": OctetString("router"), "1.3.6.1.2.1.2.1.0": Integer(2)}
    return None, 0, 0, [(ObjectIdentifier(str(o._ObjectType__args[0]._ObjectIdentity__args[0])), vals.get(str(o._ObjectType__args[0]._ObjectIdentity__args[0]), OctetString(""))) for o in objs]
async def fake_walk(eng, au, tgt, ctx, obj, lexicographicMode=True):
    base = str(obj._ObjectType__args[0]._ObjectIdentity__args[0])
    if base == monitor.IF_OPER:
        for i, v in enumerate(SCEN["oper"], 1): yield None, 0, 0, [(ObjectIdentifier(base + f".{i}"), v)]
H.UdpTransportTarget = _T; H.get_cmd = fake_get; H.walk_cmd = fake_walk

cfg = {"version": "3", "user": "monitor", "sec_level": "authPriv", "auth_proto": "SHA256", "auth_key": "auth-pass-monitor", "priv_proto": "AES", "priv_key": "priv-pass-monitor"}
aid = ex("INSERT INTO assets(name, ip, type, status, org_id, snmp_v3) VALUES('rtr','192.0.2.34','Router','up',1,?)", (snmpv3.encrypt(cfg),))
A = lambda: q("SELECT * FROM assets WHERE id=?", (aid,), one=True)
st = monitor.poll_asset(A())
assert st in ("up", "warn"), (st, q("SELECT raw FROM metrics WHERE asset_id=?", (aid,)))
raw = json.loads(q("SELECT raw FROM metrics WHERE asset_id=? ORDER BY id DESC LIMIT 1", (aid,), one=True)["raw"])
assert not raw.get("down") and raw.get("answered"), raw
ok("C8kv case: reply with noSuchObject uptime and non-numeric interface status -> device stays up, metrics skipped")

SCEN["uptime"] = OctetString("1:02:03.04")
monitor.poll_asset(A())
assert A()["uptime"] == "1:02:03", A()["uptime"]
ok("Timeticks printed as text is read as uptime")

# a parsing error that still escapes is 'couldn't read', not down
async def boom(ip, auth, timeout=2): raise ValueError("invalid literal for int() with base 10: ''")
monitor.snmp_poll = boom
ex("UPDATE assets SET status='up' WHERE id=?", (aid,))
assert monitor.poll_asset(A()) in ("up", "warn")
assert q("SELECT COUNT(*) n FROM alerts WHERE asset_id=? AND kind='DEVICE_DOWN'", (aid,), one=True)["n"] == 0
ok("escaped int() parse error is recorded as couldn't read, no DEVICE_DOWN")
print("ALL SNMP POLL VALUES PASS")
