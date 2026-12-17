"""Poll login vs trap login: a trap-only SNMPv3 login is never used for polling; the trap receiver still accepts traps
signed with it. Fixtures use RFC 5737 addresses only."""
import os, sys, re, json, tempfile, pathlib
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4", "ITOPS_TRAPS"): os.environ[k] = "0"
ROOT = pathlib.Path(__file__).resolve().parent.parent; sys.path.insert(0, str(ROOT))
from fastapi.testclient import TestClient
from app.main import app
_client = TestClient(app); _client.__enter__()   # startup: schema + migrations
from app.db import ex, q, conn
from app import snmpv3, monitor, traprx
def ok(m): print("PASS", m)

def cfg(user):
    return {"version": "3", "user": user, "sec_level": "authPriv", "auth_proto": "SHA256", "auth_key": "auth-pass-" + user,
            "priv_proto": "AES", "priv_key": "priv-pass-" + user}

def mk(name, ip, **cols):
    keys = ", ".join(cols); vals = list(cols.values())
    return ex(f"INSERT INTO assets(name, ip, type, status, org_id{(', ' + keys) if keys else ''}) VALUES(?,?,'Firewall','unknown',1{',?' * len(vals)})", [name, ip] + vals)

cols = {r[1] for r in conn().execute("PRAGMA table_info(assets)")}
assert {"snmp_trap_v3", "snmp_trap_cred_id"} <= cols
ok("schema: assets.snmp_trap_v3 + assets.snmp_trap_cred_id")

# existing poll login (default purpose = poll, backward compatible)
poll_a = mk("poll-fw", "192.0.2.10", snmp_v3=snmpv3.encrypt(cfg("monitor")))
# trap login saved before the split, in the polling columns (as the lab trap assets were)
trap_a = mk("trap-fw", "192.0.2.11", snmp_v3=snmpv3.encrypt(cfg("mmittrap")))
# both: polling login + separate trap login
both_a = mk("both-fw", "192.0.2.12", snmp_v3=snmpv3.encrypt(cfg("monitor")), snmp_trap_v3=snmpv3.encrypt(cfg("mmittrap")))
assert snmpv3.split_trap_only() == 1 and snmpv3.split_trap_only() == 0
r = q("SELECT * FROM assets WHERE id=?", (trap_a,), one=True)
assert not r["snmp_v3"] and snmpv3.decrypt(r["snmp_trap_v3"])["user"] == "mmittrap"
assert snmpv3.asset_cfg(q("SELECT * FROM assets WHERE id=?", (poll_a,), one=True))["user"] == "monitor"
ok("migration: trap-only login moved out of the polling columns, poll logins untouched, idempotent")

A = lambda i: q("SELECT * FROM assets WHERE id=?", (i,), one=True)
assert not snmpv3.can_poll(A(trap_a)) and snmpv3.trap_only(A(trap_a))
assert snmpv3.can_poll(A(poll_a)) and snmpv3.can_poll(A(both_a))
ok("poller: trap-only asset has no polling login; poll and both assets still pollable")

polled = []
async def fake_poll(ip, auth, timeout=2):
    polled.append(ip); return {"sysUpTime": "100", "uptime": "0:00:01", "iface_up": 1, "iface_down": 0}
monitor.snmp_poll = fake_poll
monitor.sweep()
assert "192.0.2.11" not in polled and {"192.0.2.10", "192.0.2.12"} <= set(polled), polled
assert monitor.poll_asset(A(trap_a)) is None
ok("sweep never polls a trap-only asset")

idx = traprx.AssetIndex(); idx.refresh()
t = idx.for_ip("192.0.2.11")[0]
assert traprx.asset_cfg(t)["user"] == "mmittrap"
b = idx.for_ip("192.0.2.12")[0]
assert [c["user"] for c in traprx.asset_cfgs(b)] == ["mmittrap", "monitor"]
rx = traprx.Listener.__new__(traprx.Listener); rx.index = idx
assert rx._resolve("192.0.2.11", "mmittrap", b"")[1]["user"] == "mmittrap"
assert rx._resolve("192.0.2.12", "monitor", b"")[1]["user"] == "monitor"
assert rx._resolve("192.0.2.12", "mmittrap", b"")[1]["user"] == "mmittrap"
assert rx._resolve("192.0.2.10", "monitor", b"")[1]["user"] == "monitor"
ok("trap receiver: authenticates with the trap login, and still with a shared polling login")

# saving a trap login through the asset form never replaces the polling login
n = mk("form-fw", "192.0.2.13", snmp_v3=snmpv3.encrypt(cfg("monitor")))
snmpv3.save_asset_trap_snmp(n, {"snmp_trap_user": "trapuser", "snmp_trap_auth_pass": "auth-pass-trapuser", "snmp_trap_priv_pass": "priv-pass-trapuser"})
assert snmpv3.asset_cfg(A(n))["user"] == "monitor" and snmpv3.decrypt(A(n)["snmp_trap_v3"])["user"] == "trapuser"
snmpv3.save_asset_snmp(n, {"snmp_user": "mmittrap", "snmp_auth_pass": "auth-pass-x", "snmp_priv_pass": "priv-pass-x"})
assert snmpv3.asset_cfg(A(n))["user"] == "monitor" and snmpv3.decrypt(A(n)["snmp_trap_v3"])["user"] == "mmittrap"
snmpv3.save_asset_trap_snmp(n, {"snmp_trap_clear": "1"})
assert not A(n)["snmp_trap_v3"] and snmpv3.asset_cfg(A(n))["user"] == "monitor"
ok("saving a trap login (trap fields, or a trap-only user in the SNMP form) leaves the polling login alone")
# "Not polled" display + stale down cleared
from app import monlist
ex("UPDATE assets SET status='down' WHERE id=?", (trap_a,))
al_cols = {r[1] for r in conn().execute("PRAGMA table_info(alerts)")}
ex("INSERT INTO alerts(ts,kind,severity,message,asset_id) VALUES(datetime('now','localtime'),'DEVICE_DOWN','critical','Host unreachable: trap-fw',?)", (trap_a,))
snmpv3.split_trap_only()
rows = {r["id"]: r for r in (monlist.derive(x) for x in q(monlist.SQL))}
assert rows[trap_a]["status"] == "Not polled", rows[trap_a]
assert rows[poll_a]["status"] != "Not polled"
assert q("SELECT status FROM assets WHERE id=?", (trap_a,), one=True)["status"] == "unknown"
assert q("SELECT COUNT(*) n FROM alerts WHERE asset_id=? AND kind='DEVICE_DOWN' AND resolved_ts IS NULL", (trap_a,), one=True)["n"] == 0
assert q("SELECT COUNT(*) n FROM alerts WHERE asset_id=? AND kind='DEVICE_RECOVERED'", (trap_a,), one=True)["n"] == 0
L = monlist.build({"status": "Not polled"}); assert [r["id"] for r in L["rows"]] == [trap_a]
ok("trap-only asset with nothing else monitoring shows 'Not polled'; stale down cleared and its open DEVICE_DOWN resolved quietly")
# proven poll login: answered SNMP poll within 24 h -> keep polling AND copy to trap login
ok_a = mk("answered-trap-user", "192.0.2.40", snmp_v3=snmpv3.encrypt(cfg("mmittrap")), status="up")
ex("INSERT INTO metrics(asset_id,ts,source,raw) VALUES(?,datetime('now','localtime','-2 hours'),'snmp',?)", (ok_a, json.dumps({"sysUpTime": "5", "uptime": "0:00:00"})))
bad_a = mk("never-answered", "192.0.2.41", snmp_v3=snmpv3.encrypt(cfg("mmittrap")))
ex("INSERT INTO metrics(asset_id,ts,source,raw) VALUES(?,datetime('now','localtime','-1 hours'),'snmp',?)", (bad_a, json.dumps({"down": True, "error": "timeout"})))
old_a = mk("answered-long-ago", "192.0.2.42", snmp_v3=snmpv3.encrypt(cfg("mmittrap")))
ex("INSERT INTO metrics(asset_id,ts,source,raw) VALUES(?,datetime('now','localtime','-3 days'),'snmp',?)", (old_a, json.dumps({"sysUpTime": "5"})))
snmpv3.split_trap_only()
r = A(ok_a); assert snmpv3.asset_cfg(r) and snmpv3.asset_cfg(r)["user"] == "mmittrap" and snmpv3.decrypt(r["snmp_trap_v3"])["user"] == "mmittrap"
for i in (bad_a, old_a):
    r = A(i); assert not r["snmp_v3"] and snmpv3.trap_only(r), (i, r["snmp_v3"])
ok("migration: a trap-named login that answered SNMP polls in the last 24 h stays the polling login and is copied to the trap login; never-answered / stale ones become trap-only")

# normal form path: re-saving mmittrap keeps polling when proven
snmpv3.save_asset_snmp(ok_a, {"snmp_user": "mmittrap"})
assert snmpv3.asset_cfg(A(ok_a))["user"] == "mmittrap"
# split off earlier but answered within 24 h: saving it again restores it as the polling login
ex("UPDATE assets SET snmp_v3=NULL WHERE id=?", (ok_a,))
snmpv3.save_asset_snmp(ok_a, {"snmp_user": "mmittrap"})
assert snmpv3.asset_cfg(A(ok_a)) and snmpv3.asset_cfg(A(ok_a))["user"] == "mmittrap"
# never answered: stays trap-only
snmpv3.save_asset_snmp(bad_a, {"snmp_user": "mmittrap", "snmp_auth_pass": "auth-pass-mmittrap", "snmp_priv_pass": "priv-pass-mmittrap"})
assert not A(bad_a)["snmp_v3"] and A(bad_a)["snmp_trap_v3"]
# a different, working polling login is never replaced by a trap login
snmpv3.save_asset_snmp(n, {"snmp_user": "mmittrap"})
assert snmpv3.asset_cfg(A(n))["user"] == "monitor"
ok("normal form: mmittrap keeps/restores polling when it answered polls in 24 h; otherwise trap-only; other polling logins untouched")
# saving the asset form without SNMP fields never turns a trap login into a polling login
snmpv3.save_asset_snmp(bad_a, {"name": "never-answered"})
assert not A(bad_a)["snmp_v3"]
ok("asset save without SNMP fields leaves a trap-only asset trap-only")

# ---- Not polled is visible: Home needs-attention + /assets banner, filter and button
from app.db import hashpw
ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)", ("npadm", hashpw("Pw-12345678!x"), "npadm", "npadm@x.invalid", "Admin", 1))
try:
    cols_u = {r[1] for r in conn().execute("PRAGMA table_info(users)")}
    if "must_change_pw" in cols_u: ex("UPDATE users SET must_change_pw=0 WHERE username='npadm'")
except Exception: pass
cl = TestClient(app)
t = cl.get("/login").text; m = re.search(r'name="csrf_token" value="([^"]+)"', t)
cl.post("/login", data={"username": "npadm", "password": "Pw-12345678!x", **({"csrf_token": m.group(1)} if m else {})})
np = [r["id"] for r in (monlist.derive(x) for x in q(monlist.SQL)) if r["status"] == "Not polled"]
assert np, "fixture should have Not polled assets"
h = cl.get("/")
assert h.status_code == 200, h.status_code
if "/legal" in str(h.url):
    print("SKIP home check: legal notice redirect")
else:
    assert "send traps but are not polled" in h.text and f"{len(np)} device(s) send traps but are not polled" in h.text, "home attention"
    assert 'href="/assets?not_polled=1"' in h.text
    mm = re.search(r"(\d+) items? need attention", h.text); assert mm and int(mm.group(1)) >= 1
    ok("Home: Not polled devices are counted in needs-attention with an Add a polling login action")
    pg = cl.get("/assets"); assert pg.status_code == 200
    assert "send traps but are not polled" in pg.text
    for i in np: assert f'href="/assets/{i}#snmpv3">Add a polling login</a>' in pg.text, i
    f = cl.get("/assets?not_polled=1").text
    names = {r["name"] for r in q("SELECT id, name FROM assets") if r["id"] in np}
    assert "<b>poll-fw</b>" not in f and all(f"<b>{n}</b>" in f for n in names), names
    assert "Show all assets" in f
    assert monlist.STATUS_COLOR["Not polled"] != "grey"
    ok("/assets: Not polled banner + filter, yellow badge, and an 'Add a polling login' button per Not polled asset")
print("ALL POLL/TRAP SPLIT PASS")
