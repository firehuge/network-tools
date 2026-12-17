"""B-71 SNMP trap receiver: OID catalogue, the UDP gate (v2c refused, no-auth refused, unknown source dropped and counted, rate limit), real SNMPv3 traps and informs
crafted with pysnmp to a loopback port, de-duplication and automatic clearing, engine-ID mapping, the v1/v2c opt-in finding, the HTTP relay, tenancy, RBAC and CSRF.
Script style; RFC 5737 addresses (the loopback address stands in for the device that sends)."""
import asyncio, json, re, time
from sc_harness import *
from app import traplib as T
from app.main import app

# ---------------- catalogue and wire helpers (pure)
SNMPOID = T.SNMP_TRAP_OID
def vb(oid, *more): return [(SNMPOID, oid)] + list(more)
c = T.classify(vb("1.3.6.1.6.3.1.1.5.3", ("1.3.6.1.2.1.2.2.1.1.7", 7), ("1.3.6.1.2.1.2.2.1.2.7", "ge-0/0/1")))
assert (c["family"], c["state"], c["key"], c["detail"], c["kind"]) == ("link", "problem", "if:7", "ge-0/0/1", "TRAP_LINK_DOWN")
c = T.classify(vb("1.3.6.1.6.3.1.1.5.4", ("1.3.6.1.2.1.2.2.1.1.7", 7))); assert (c["state"], c["key"]) == ("clear", "if:7")
assert T.classify(vb("1.3.6.1.6.3.1.1.5.1"))["family"] == "reboot" and T.classify(vb("1.3.6.1.6.3.1.1.5.2"))["state"] == "event"
assert T.classify(vb("1.3.6.1.6.3.1.1.5.5"))["family"] == "auth"
for oid, fam, st in (("1.3.6.1.4.1.12356.101.2.0.302", "ipsec", "problem"), ("1.3.6.1.4.1.12356.101.2.0.301", "ipsec", "clear"), ("1.3.6.1.4.1.25461.2.1.3.2.0.1747", "ipsec", "problem"),
                     ("1.3.6.1.4.1.25461.2.1.3.2.0.1746", "ipsec", "clear"), ("1.3.6.1.4.1.2636.3.52.1.0.0.2", "ipsec", "problem"), ("1.3.6.1.4.1.9.9.171.2.0.8", "ipsec", "problem"),
                     ("1.3.6.1.4.1.9.9.171.2.0.7", "ipsec", "clear"), ("1.3.6.1.4.1.12356.101.2.0.401", "ha", "event"), ("1.3.6.1.4.1.12356.101.2.0.404", "ha", "problem"),
                     ("1.3.6.1.4.1.25461.2.1.3.2.0.801", "ha", "event"), ("1.3.6.1.4.1.2636.3.39.1.14.1.0.1", "ha", "event"), ("1.3.6.1.2.1.68.0.1", "ha", "event"),
                     ("1.3.6.1.4.1.9.9.106.2.0.1", "ha", "event"), ("1.3.6.1.4.1.2636.4.1.1", "power", "problem"), ("1.3.6.1.4.1.2636.4.2.1", "power", "clear"),
                     ("1.3.6.1.2.1.33.2.1", "power", "problem"), ("1.3.6.1.4.1.8072.4.0.1", "reboot", "event"), ("1.3.6.1.4.1.9.9.13.3.0.5", "power", "problem")):
    r = T.classify(vb(oid)); assert r and (r["family"], r["state"]) == (fam, st), (oid, r)
assert T.classify(vb("1.3.6.1.4.1.2636.4.1.0.1"))["name"] == "jnxPowerSupplyFailure"      # v1-style enterprise.0.N form of a catalogued v2 OID
assert T.classify(vb("1.3.6.1.2.1.33.2.0.1"))["name"] == "upsTrapOnBattery"
ft = T.classify(vb("1.3.6.1.4.1.12356.101.2.0.302", ("1.3.6.1.4.1.12356.101.12.2.2.1.2.1", "branch-a"))); assert ft["key"] == "tun:branch-a" and ft["detail"] == "branch-a"
fu = T.classify(vb("1.3.6.1.4.1.12356.101.2.0.301", ("1.3.6.1.4.1.12356.101.12.2.2.1.2.1", "branch-a"))); assert fu["key"] == ft["key"]   # the up trap finds the down alert
ua = T.classify(vb(T.UPS_ALARM_ADDED, ("1.3.6.1.2.1.33.1.6.2.1.2", 3), ("1.3.6.1.2.1.33.1.6.2.1.3", "1.3.6.1.2.1.33.1.6.3.2"))); assert ua["state"] == "problem" and "battery" in ua["what"]
ur = T.classify(vb(T.UPS_ALARM_REMOVED, ("1.3.6.1.2.1.33.1.6.2.1.3", "1.3.6.1.2.1.33.1.6.3.2"))); assert ur["state"] == "clear" and ur["key"] == ua["key"]
sup = lambda v: T.classify(vb("1.3.6.1.4.1.9.9.13.3.0.9", ("1.3.6.1.4.1.9.9.13.1.5.1.3.1", v)))
assert sup(1)["state"] == "clear" and sup(3)["state"] == "problem" and sup(3)["severity"] == "critical"
assert T.classify(vb("1.3.6.1.4.1.99999.1.2")) is None and T.classify([("1.3.6.1.2.1.1.3.0", 5)]) is None      # unknown OID / no trap OID: info event only
assert T.peek(b"garbage") is None and T.peek(b"") is None
b = T.Bucket(60, burst=3, clock=lambda: 0.0); assert [b.allow("x") for _ in range(5)] == [True, True, True, False, False] and b.allow("y")
cat = T.catalogue(); assert {r["family"] for r in cat} == set(T.FAMILIES) and {"Fortinet", "PAN-OS", "Junos", "Cisco", "net-snmp"} <= {r["vendor"] for r in cat}
# PAN-OS system-log traps as a live PA-440 sends them: receive time and serial lead, the tunnel is panSystemObject (.301)
P = "1.3.6.1.4.1.25461.2.1.3.1."
pan = lambda oid, ev, obj, d: vb(oid, (P + "2", "2026/12/15 23:37:36"), (P + "3", "000000000000"), (P + "4", "SYSTEM"), (P + "5", "vpn"), (P + "12", "fw-1"),
                                 (P + "300", ev), (P + "301", obj), (P + "302", "general"), (P + "303", 4), (P + "304", d))
pd = T.classify(pan("1.3.6.1.4.1.25461.2.1.3.2.0.1747", "tunnel-status-down", "to-hq:p1", "Tunnel to-hq:p1 is down"))
pu = T.classify(pan("1.3.6.1.4.1.25461.2.1.3.2.0.1746", "tunnel-status-up", "to-hq:p1", "Tunnel to-hq:p1 is up"))
assert pd["key"] == pu["key"] == "tun:to-hq:p1" and pd["detail"] == "to-hq:p1" and "000000000000" not in pd["detail"] + pd["key"], (pd, pu)
info = pan("1.3.6.1.4.1.25461.2.1.3.2.0.1729", "ipsec-key-install", "gw-a", "IPSec key installed.")
assert T.classify(info) is None and T.describe(info) == "PAN-OS event ipsec-key-install (gw-a): IPSec key installed." and T.describe(vb("1.3.6.1.4.1.99999.1")) == ""
fg = T.classify(vb("1.3.6.1.4.1.12356.101.2.0.302", ("1.3.6.1.4.1.12356.101.12.2.2.1.3.1", "10.0.0.1"), ("1.3.6.1.4.1.12356.101.12.2.2.1.2.1", "branch-b")))
assert fg["key"] == "tun:branch-b"      # FortiGate: the phase-1 name wins over the gateway address that comes first
ok("PAN-OS traps pair down/up by panSystemObject, never by receive time or serial; unknown PAN events get a readable summary")
ok("catalogue: link/reboot/auth/ha/ipsec/power for standard, Fortinet, PAN-OS, Junos, Cisco, net-snmp, UPS; unknown OID is no alert; v1-style OIDs; tunnel key pairs down with up")

# ---------------- listener with real SNMPv3 traffic
from app.db import ex, q, now
from app import snmpv3, traprx, alerts as AL
from pysnmp.proto.rfc1902 import OctetString, Integer32
import pysnmp.hlapi.v3arch.asyncio as H
from fastapi.testclient import TestClient
with TestClient(app) as plat, TestClient(app) as ua_, TestClient(app) as ub_, TestClient(app) as cust, TestClient(app) as anon:
    O, _ = users([("padm", "Admin", 1, None, ""), ("ua", "Network", 0, "A", "tenant_admin"), ("ub", "Network", 0, "B", "tenant_admin"), ("cust", "Customer", 0, "A", "viewer")])
    for n, cl in (("padm", plat), ("ua", ua_), ("ub", ub_), ("cust", cust)): login(cl, n)
    CFG_A = {"version": "3", "user": "trapuser-a", "sec_level": "authPriv", "auth_proto": "SHA256", "auth_key": "auth-pass-AAAA-1", "priv_proto": "AES", "priv_key": "priv-pass-AAAA-1"}
    CFG_B = {"version": "3", "user": "trapuser-b", "sec_level": "authPriv", "auth_proto": "SHA256", "auth_key": "auth-pass-BBBB-1", "priv_proto": "AES", "priv_key": "priv-pass-BBBB-1"}
    A = ex("INSERT INTO assets(name,ip,type,org_id,site,snmp_v3,agent_token,demo) VALUES(?,?,?,?,?,?,?,0)", ("fw-a", "127.0.0.1", "Firewall", O["A"], "Site X", snmpv3.encrypt(CFG_A), "tok-a"))
    B = ex("INSERT INTO assets(name,ip,type,org_id,site,snmp_v3,agent_token,demo) VALUES(?,?,?,?,?,?,?,0)", ("fw-b", "192.0.2.50", "Firewall", O["B"], "Site Y", snmpv3.encrypt(CFG_B), "tok-b"))
    L = traprx.Listener("127.0.0.1", 0, 0, rate_per_min=600, unknown_per_min=3)
    PORT = L.start(); assert PORT > 0 and traprx.ACTIVE is L and traprx.status()["running"]
    EID = "80001f8880aabbccdd01"
    def usm(cfg=CFG_A, level="authPriv"):
        ap = {"SHA256": H.usmHMAC192SHA256AuthProtocol}[cfg["auth_proto"]]
        if level == "noAuthNoPriv": return H.UsmUserData(cfg["user"])
        if level == "authNoPriv": return H.UsmUserData(cfg["user"], cfg["auth_key"], authProtocol=ap)
        return H.UsmUserData(cfg["user"], cfg["auth_key"], cfg["priv_key"], authProtocol=ap, privProtocol=H.usmAesCfb128Protocol)
    async def _send(auth, oid, vbs, kind="trap", eid=EID, port=None):
        eng = H.SnmpEngine(snmpEngineID=OctetString(hexValue=eid)); tgt = await H.UdpTransportTarget.create(("127.0.0.1", port or PORT), timeout=2, retries=1)
        nt = H.NotificationType(H.ObjectIdentity(oid)).add_varbinds(*[H.ObjectType(H.ObjectIdentity(o), v) for o, v in vbs])
        r = await H.send_notification(eng, auth, tgt, H.ContextData(), kind, nt); eng.close_dispatcher(); return r
    def send(oid, vbs=(), **k):
        auth = k.pop("auth", None) or usm(); return asyncio.run(_send(auth, oid, vbs, **k))
    def wait(cond, secs=8, msg=""):
        t0 = time.time()
        while time.time() - t0 < secs:
            if cond(): return True
            time.sleep(0.05)
        raise AssertionError("timeout %s drops=%s stats=%s" % (msg, L.drops.pending, L.stats))
    ntr = lambda: q("SELECT COUNT(*) n FROM snmp_traps", one=True)["n"]
    def trap_and_wait(oid, vbs=(), **k):
        n = ntr(); send(oid, vbs, **k); wait(lambda: ntr() > n, msg=oid); return q("SELECT * FROM snmp_traps ORDER BY id DESC LIMIT 1", one=True)
    def barrier():   # a known-good trap behind whatever was sent before: datagrams are handled in order
        n = ntr(); send("1.3.6.1.4.1.99999.0.1", [("1.3.6.1.2.1.1.5.0", OctetString("barrier"))]); wait(lambda: ntr() > n, msg="barrier")
    ifv = lambda i, n: [("1.3.6.1.2.1.2.2.1.1.%d" % i, Integer32(i)), ("1.3.6.1.2.1.2.2.1.2.%d" % i, OctetString(n))]
    open_alerts = lambda kind: q("SELECT * FROM alerts WHERE kind=? AND resolved_ts IS NULL", (kind,))

    # link down -> alert (owned by the device's customer), repeat is counted, link up resolves it
    r = trap_and_wait("1.3.6.1.6.3.1.1.5.3", ifv(3, "ge-0/0/3"))
    assert r["asset_id"] == A and r["outcome"] == "alerted" and r["version"] == "v3" and r["sec_level"] == "authPriv" and r["snmp_user"] == "trapuser-a" and r["family"] == "link"
    al = open_alerts("TRAP_LINK_DOWN"); assert len(al) == 1 and al[0]["asset_id"] == A and al[0]["org_id"] == O["A"] and "ge-0/0/3" in al[0]["message"] and "fw-a" in al[0]["message"]
    r = trap_and_wait("1.3.6.1.6.3.1.1.5.3", ifv(3, "ge-0/0/3")); assert r["outcome"] == "counted" and len(open_alerts("TRAP_LINK_DOWN")) == 1
    r = trap_and_wait("1.3.6.1.6.3.1.1.5.3", ifv(4, "ge-0/0/4")); assert r["outcome"] == "alerted" and len(open_alerts("TRAP_LINK_DOWN")) == 2    # another interface is its own alert
    r = trap_and_wait("1.3.6.1.6.3.1.1.5.4", ifv(3, "ge-0/0/3")); assert r["outcome"] == "cleared" and len(open_alerts("TRAP_LINK_DOWN")) == 1
    assert q("SELECT resolved_ts FROM alerts WHERE id=?", (al[0]["id"],), one=True)["resolved_ts"]
    r = trap_and_wait("1.3.6.1.6.3.1.1.5.4", ifv(3, "ge-0/0/3")); assert r["outcome"] == "logged"                       # a lonely 'up' changes nothing
    r = trap_and_wait("1.3.6.1.6.3.1.1.5.3", ifv(3, "ge-0/0/3")); assert r["outcome"] == "alerted" and len(open_alerts("TRAP_LINK_DOWN")) == 2   # flap: a new outage is a new alert
    ok("v3 authPriv linkDown -> one alert for the device's customer; repeats counted; linkUp resolves it; a flap alerts again")

    # reboot / auth failure / HA are one-shot events with a window
    r = trap_and_wait("1.3.6.1.6.3.1.1.5.1"); assert r["outcome"] == "alerted" and r["family"] == "reboot"
    r = trap_and_wait("1.3.6.1.6.3.1.1.5.2"); assert r["outcome"] == "counted" and len(open_alerts("TRAP_REBOOT")) == 1
    r = trap_and_wait("1.3.6.1.6.3.1.1.5.5"); assert r["outcome"] == "alerted" and open_alerts("TRAP_AUTH_FAILURE")
    r = trap_and_wait("1.3.6.1.4.1.12356.101.2.0.401"); assert r["outcome"] == "alerted" and r["name"] == "fgTrapHaSwitch" and open_alerts("TRAP_HA_FAILOVER")
    r = trap_and_wait("1.3.6.1.4.1.12356.101.2.0.401"); assert r["outcome"] == "counted"
    ok("coldStart/warmStart, authenticationFailure and HA failover alert once per window")

    # IPsec and power pairs (vendor OIDs), keyed by tunnel / unit
    tn = [("1.3.6.1.4.1.12356.101.12.2.2.1.2.1", OctetString("branch-a"))]
    r = trap_and_wait("1.3.6.1.4.1.12356.101.2.0.302", tn); assert r["outcome"] == "alerted" and r["family"] == "ipsec" and "branch-a" in r["summary"]
    assert open_alerts("TRAP_IPSEC_DOWN")[0]["severity"] == "critical"
    r = trap_and_wait("1.3.6.1.4.1.12356.101.2.0.301", tn); assert r["outcome"] == "cleared" and not open_alerts("TRAP_IPSEC_DOWN")
    r = trap_and_wait("1.3.6.1.4.1.25461.2.1.3.2.0.1747", [("1.3.6.1.4.1.25461.2.1.3.1.85", OctetString("to-hq"))]); assert r["outcome"] == "alerted"
    r = trap_and_wait("1.3.6.1.4.1.25461.2.1.3.2.0.1746", [("1.3.6.1.4.1.25461.2.1.3.1.85", OctetString("to-hq"))]); assert r["outcome"] == "cleared"
    r = trap_and_wait("1.3.6.1.4.1.2636.4.1.1", [("1.3.6.1.4.1.2636.3.1.15.1.5.2.1.0.0", OctetString("PEM 0"))]); assert r["outcome"] == "alerted" and r["family"] == "power"
    r = trap_and_wait("1.3.6.1.4.1.2636.4.2.1", [("1.3.6.1.4.1.2636.3.1.15.1.5.2.1.0.0", OctetString("PEM 0"))]); assert r["outcome"] == "cleared" and not open_alerts("TRAP_POWER")
    r = trap_and_wait("1.3.6.1.2.1.33.2.1"); assert r["outcome"] == "alerted" and "battery" in r["summary"].lower() and open_alerts("TRAP_POWER")
    ok("IPsec down/up (Fortinet, PAN-OS) and PSU/UPS fail/OK pair up by tunnel or unit and clear")

    # unknown OIDs are info events
    nal = q("SELECT COUNT(*) n FROM alerts", one=True)["n"]
    r = trap_and_wait("1.3.6.1.4.1.99999.7.1", [("1.3.6.1.2.1.1.5.0", OctetString("x"))]); assert r["family"] == "unknown" and r["outcome"] == "logged" and r["severity"] == "info" and r["asset_id"] == A
    assert q("SELECT COUNT(*) n FROM alerts", one=True)["n"] == nal; ok("unknown OID stored as an info event, no alert")

    # informs are acknowledged
    err, st, idx, _ = send("1.3.6.1.6.3.1.1.5.3", ifv(9, "ge-0/0/9"), kind="inform"); assert not err and not st, (err, st)
    wait(lambda: q("SELECT 1 FROM snmp_traps WHERE summary LIKE '%ge-0/0/9%'", one=True), msg="inform"); ok("SNMPv3 inform is acknowledged and processed")

    # gate: v2c, no-auth, wrong user, unknown source, bad key
    async def _v2c(comm):
        eng = H.SnmpEngine(); tgt = await H.UdpTransportTarget.create(("127.0.0.1", PORT), timeout=1, retries=0)
        r = await H.send_notification(eng, H.CommunityData(comm), tgt, H.ContextData(), "trap", H.NotificationType(H.ObjectIdentity("1.3.6.1.6.3.1.1.5.3")).add_varbinds(*[H.ObjectType(H.ObjectIdentity(o), v) for o, v in ifv(21, "v2c-if")])); eng.close_dispatcher(); return r
    n0 = ntr(); asyncio.run(_v2c("public")); barrier()
    assert not q("SELECT 1 FROM snmp_traps WHERE summary LIKE '%v2c-if%'", one=True) and L.drops.pending.get(("127.0.0.1", "v2c_rejected"), 0) >= 1
    ok("v2c trap refused by default and counted")
    send("1.3.6.1.6.3.1.1.5.3", ifv(22, "noauth-if"), auth=usm(CFG_A, "noAuthNoPriv")); barrier()
    assert not q("SELECT 1 FROM snmp_traps WHERE summary LIKE '%noauth-if%'", one=True) and L.drops.pending.get(("127.0.0.1", "no_auth"), 0) >= 1
    send("1.3.6.1.6.3.1.1.5.3", ifv(23, "authonly-if"), auth=usm(CFG_A, "authNoPriv")); barrier()    # device is authPriv in MMIT: a downgrade is refused
    assert not q("SELECT 1 FROM snmp_traps WHERE summary LIKE '%authonly-if%'", one=True) and L.drops.pending.get(("127.0.0.1", "downgrade"), 0) >= 1
    send("1.3.6.1.6.3.1.1.5.3", ifv(24, "wronguser-if"), auth=usm({**CFG_A, "user": "someone-else"})); barrier()
    assert not q("SELECT 1 FROM snmp_traps WHERE summary LIKE '%wronguser-if%'", one=True) and L.drops.pending.get(("127.0.0.1", "unknown_user"), 0) >= 1
    send("1.3.6.1.6.3.1.1.5.3", ifv(25, "badkey-if"), auth=usm({**CFG_A, "auth_key": "not-the-key-1234"})); barrier()
    assert not q("SELECT 1 FROM snmp_traps WHERE summary LIKE '%badkey-if%'", one=True)
    ok("no-auth, privacy downgrade, wrong user name and wrong key are all refused")

    # unknown source: the device's address is not 127.0.0.1 -> dropped, counted, never stored, rate limited
    ex("DELETE FROM snmp_trap_engines"); ex("UPDATE assets SET ip='192.0.2.10' WHERE id=?", (A,)); L.index.refresh()   # (learned engine IDs would map the sender, so start with none)
    before = ntr()
    for i in range(6): send("1.3.6.1.6.3.1.1.5.3", ifv(30 + i, f"stranger-{i}"))
    time.sleep(0.8)
    assert ntr() == before and L.drops.pending.get(("127.0.0.1", "unknown_source"), 0) >= 1 and L.drops.pending.get(("127.0.0.1", "rate_limited_unknown"), 0) >= 1, L.drops.pending
    assert L.drops.flush() > 0 and q("SELECT SUM(n) n FROM snmp_trap_drops WHERE src_ip='127.0.0.1' AND reason='unknown_source'", one=True)["n"] >= 1
    ok("trap from an address that is not a device: dropped, counted (persisted), rate limited, never logged")

    # engine ID binding maps a sender whose address does not match; learned engines are remembered
    ex("INSERT INTO snmp_trap_engines(engine_id,asset_id,source,who,ts) VALUES(?,?,?,?,?)", (EID, A, "admin", "test", now())); L.index.refresh(); L.unknown_bucket = T.Bucket(600)
    r = trap_and_wait("1.3.6.1.6.3.1.1.5.3", ifv(41, "nat-if")); assert r["asset_id"] == A and r["outcome"] == "alerted"
    ex("UPDATE assets SET ip='127.0.0.1' WHERE id=?", (A,)); L.index.refresh()
    ENG2 = "80001f8880aabbccdd02"; r = trap_and_wait("1.3.6.1.6.3.1.1.5.3", ifv(42, "learn-if"), eid=ENG2); assert r["asset_id"] == A
    assert q("SELECT source FROM snmp_trap_engines WHERE engine_id=?", (ENG2,), one=True)["source"] == "learned"; ok("engine ID binding maps a trap whose source address does not match; engine IDs are learned from authenticated traps")

    # v1/v2c opt-in: per site, needs a community, raises its own finding
    traprx.set_v2c(["Site X"], "shared-comm")
    r = None; n = ntr(); asyncio.run(_v2c("shared-comm")); wait(lambda: ntr() > n, msg="v2c optin"); r = q("SELECT * FROM snmp_traps ORDER BY id DESC LIMIT 1", one=True)
    assert r["version"] == "v2c" and r["asset_id"] == A and r["outcome"] == "alerted"
    assert q("SELECT 1 FROM alerts WHERE kind='TRAP_V2C_ENABLED' AND message LIKE '%Site X%'", one=True), "opt-in raises a finding"
    n = ntr(); asyncio.run(_v2c("wrong-community")); barrier(); assert not q("SELECT 1 FROM snmp_traps WHERE version='v2c' AND id>?", (r["id"],), one=True)
    ex("UPDATE assets SET site='Site Z' WHERE id=?", (A,)); L.index.refresh(); asyncio.run(_v2c("shared-comm")); barrier()
    assert not q("SELECT 1 FROM snmp_traps WHERE version='v2c' AND id>?", (r["id"],), one=True)       # opted-in site list does not cover this device
    ex("UPDATE assets SET site='Site X' WHERE id=?", (A,)); L.index.refresh(); traprx.set_v2c([]); asyncio.run(_v2c("shared-comm")); barrier()
    assert not q("SELECT 1 FROM snmp_traps WHERE version='v2c' AND id>?", (r["id"],), one=True) and not traprx.v2c_community(); ok("v1/v2c: per-site opt-in, community required, own finding, switched off again")

    # HTTP relay keeps working, and now also accepts a trap
    h = {"x-agent-token": "tok-a"}
    r1 = anon.post("/api/snmp/ingest", json={"cpu": 12, "mem": 30}, headers=h); assert r1.status_code == 200 and r1.json()["status"] in ("up", "warn")
    assert anon.post("/api/snmp/ingest", json={"cpu": 1}, headers={"x-agent-token": "nope"}).status_code == 401
    r2 = anon.post("/api/snmp/ingest", json={"trap": {"trap_oid": "1.3.6.1.6.3.1.1.5.3", "varbinds": [["1.3.6.1.2.1.2.2.1.1.5", 5], ["1.3.6.1.2.1.2.2.1.2.5", "relay-if"]]}}, headers={"x-agent-token": "tok-b"})
    assert r2.status_code == 200 and r2.json()["trap"]["outcome"] == "alerted" and r2.json()["status"] is None, r2.text
    assert q("SELECT via FROM snmp_traps WHERE summary LIKE '%relay-if%'", one=True)["via"] == "relay"
    r3 = anon.post("/api/snmp/ingest", json={"cpu": 3, "trap": {"trap_oid": "1.3.6.1.6.3.1.1.5.4", "varbinds": [["1.3.6.1.2.1.2.2.1.1.5", 5]]}}, headers={"x-agent-token": "tok-b"})
    assert r3.json()["trap"]["outcome"] == "cleared" and r3.json()["status"] in ("up", "warn"); ok("HTTP relay: metrics body unchanged, trap body feeds the same alerts and clears them")

    # page: RBAC, tenancy, CSRF
    pa = plat.get("/monitoring/traps"); assert pa.status_code == 200 and "fw-a" in pa.text and "fw-b" in pa.text and "Traps MMIT refused" in pa.text and "Notifications MMIT recognises" in pa.text
    ha = ua_.get("/monitoring/traps"); assert ha.status_code == 200 and "fw-a" in ha.text and "fw-b" not in ha.text and "Traps MMIT refused" not in ha.text and "relay-if" not in ha.text
    hb = ub_.get("/monitoring/traps"); assert hb.status_code == 200 and "fw-b" in hb.text and "fw-a" not in hb.text and "ge-0/0/3" not in hb.text
    assert cust.get("/monitoring/traps").status_code == 403 and anon.get("/monitoring/traps", follow_redirects=False).status_code in (302, 303, 401, 403)
    assert ha.text.index("Alert raised") > 0 and "Alerts" in ha.text
    # the family filter and alphabetical lists
    hf = ua_.get("/monitoring/traps?family=ipsec").text; assert "branch-a" in hf and "ge-0/0/3" not in hf
    fam = re.findall(r'<option value="[a-z]+"[^>]*>([^<]+)</option>', plat.get("/monitoring/traps").text.split('name="family"')[1].split("</select>")[0]); assert fam == sorted(fam, key=str.casefold), fam
    tA = tok(ua_, "/monitoring/traps"); tB = tok(ub_, "/monitoring/traps"); tP = tok(plat, "/monitoring/traps")
    bind = {"engine_id": "80:00:1f:88:80:aa:bb:cc:dd:09", "asset_id": str(A)}
    assert ua_.post("/monitoring/traps/engines", data=bind).status_code in (400, 403), "CSRF token required"
    assert ua_.post("/monitoring/traps/engines", data={**bind, "csrf_token": tA}, follow_redirects=False).status_code == 303
    assert q("SELECT asset_id FROM snmp_trap_engines WHERE engine_id='80001f8880aabbccdd09'", one=True)["asset_id"] == A
    assert ub_.post("/monitoring/traps/engines", data={**bind, "csrf_token": tB}).status_code in (403, 404), "another customer cannot bind to this device"
    assert ub_.post("/monitoring/traps/engines/delete", data={"engine_id": bind["engine_id"], "csrf_token": tB}).status_code in (403, 404) and q("SELECT 1 FROM snmp_trap_engines WHERE engine_id='80001f8880aabbccdd09'", one=True)
    assert ua_.post("/monitoring/traps/engines", data={"engine_id": "zz", "asset_id": str(A), "csrf_token": tA}).status_code == 400
    assert ua_.post("/monitoring/traps/engines/delete", data={"engine_id": bind["engine_id"], "csrf_token": tA}, follow_redirects=False).status_code == 303
    # unknown-source counter (last 24 h), per sender, with "Add as asset"
    ex("DELETE FROM snmp_trap_drops")
    ago = lambda h: time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(time.time() - h * 3600))
    for ip, reason, n, h in (("192.0.2.77", "unknown_source", 5, 1), ("192.0.2.77", "rate_limited_unknown", 2, 1), ("192.0.2.78", "unknown_source", 3, 2),
                             ("192.0.2.79", "unknown_source", 9, 30), ("192.0.2.80", "v2c_rejected", 4, 1)):
        ex("INSERT INTO snmp_trap_drops(day,src_ip,reason,n,first_ts,last_ts) VALUES(?,?,?,?,?,?)", (ago(h)[:10], ip, reason, n, ago(h), ago(h)))
    us = traprx.unknown_sources_24h()
    assert us["devices"] == 2 and us["total"] == 10 and [r["src_ip"] for r in us["rows"]] == ["192.0.2.77", "192.0.2.78"] and us["rows"][0]["n"] == 7, us
    pa = plat.get("/monitoring/traps").text
    assert 'id="unknown-sources"' in pa and "Traps from 2 devices that aren't in Assets are being ignored." in pa and 'href="/assets"' in pa
    assert "192.0.2.77" in pa and "192.0.2.78" in pa and "192.0.2.79" not in pa.split('id="drop-table"')[0] and 'href="/assets/0?ip=192.0.2.77"' in pa
    ha = ua_.get("/monitoring/traps").text
    assert 'id="unknown-sources"' not in ha and "192.0.2.77" not in ha, "a tenant-scoped user does not see unknown senders"
    na = plat.get("/assets/0?ip=192.0.2.77"); assert na.status_code == 200 and 'name="ip" value="192.0.2.77"' in na.text
    nb = plat.get("/assets/0?ip=%3Cscript%3E"); assert nb.status_code == 200 and "<script>" not in nb.text.split('name="ip"')[1][:40]
    assert plat.get("/assets/0").status_code == 200 and 'name="ip" value=""' in plat.get("/assets/0").text
    assert q("SELECT COUNT(*) n FROM assets WHERE ip='192.0.2.77'", one=True)["n"] == 0, "the GET link changes nothing"
    ok("unknown-source counter: last 24 h per sender, plain-English line with a link to Assets, Add as asset prefills the address, hidden from tenant users")
    # devices in Assets with no SNMPv3 login: counted separately, with a link to the asset's SNMPv3 section
    ex("DELETE FROM snmp_trap_drops")
    NC = ex("INSERT INTO assets(name,ip,type,org_id,site,demo) VALUES(?,?,?,?,?,0)", ("fw-nocreds", "192.0.2.90", "Firewall", O["A"], "Site X"))
    for ip, reason, n, h in (("192.0.2.90", "no_credentials", 4, 1), ("192.0.2.91", "unknown_source", 2, 1), ("192.0.2.92", "no_credentials", 6, 30)):
        ex("INSERT INTO snmp_trap_drops(day,src_ip,reason,n,first_ts,last_ts) VALUES(?,?,?,?,?,?)", (ago(h)[:10], ip, reason, n, ago(h), ago(h)))
    nc = traprx.nocreds_24h()
    assert nc["devices"] == 1 and nc["total"] == 4 and nc["rows"][0]["asset_id"] == NC and nc["rows"][0]["device"] == "fw-nocreds", nc
    assert traprx.unknown_sources_24h()["devices"] == 1
    pa = plat.get("/monitoring/traps").text
    assert 'id="nocreds-sources"' in pa and "Traps from 1 device in Assets are being ignored because no SNMP login is saved for them." in pa
    assert f'href="/assets/{NC}#snmpv3">Add SNMPv3 login</a>' in pa and 'href="/assets/0?ip=192.0.2.91"' in pa and "192.0.2.92" not in pa.split('id="nocreds-sources"')[1].split("</table>")[0]
    assert 'id="snmpv3"' in plat.get(f"/assets/{NC}").text
    assert 'id="nocreds-sources"' not in ua_.get("/monitoring/traps").text
    ex("DELETE FROM assets WHERE id=?", (NC,)); ex("DELETE FROM snmp_trap_drops")
    ok("no-SNMP-login drops: listed apart from unknown senders, plain line, Add SNMPv3 login opens the asset's SNMPv3 section")
    # retention removes the counters
    ex("UPDATE snmp_trap_drops SET day='2000-01-01', last_ts='2000-01-01 00:00:00'")
    traprx._last_prune["t"] = 0.0; traprx.housekeeping()
    assert traprx.unknown_sources_24h()["devices"] == 0 and not q("SELECT 1 FROM snmp_trap_drops", one=True)
    assert "None in the last 24 hours." in plat.get("/monitoring/traps").text
    ok("retention removes the unknown-source counters")
    # v2c opt-in is a global-admin action
    assert ua_.post("/monitoring/traps/v2c", data={"sites": "Site X", "community": "c", "confirm": "1", "csrf_token": tA}).status_code == 403
    assert plat.post("/monitoring/traps/v2c", data={"sites": "Site X", "community": "c", "csrf_token": tP}).status_code == 400            # confirmation missing
    assert plat.post("/monitoring/traps/v2c", data={"sites": "Site X", "community": "c", "confirm": "1", "csrf_token": tP}, follow_redirects=False).status_code == 303 and traprx.v2c_sites() == ["Site X"]
    assert plat.post("/monitoring/traps/v2c", data={"sites": "", "csrf_token": tP}, follow_redirects=False).status_code == 303 and traprx.v2c_sites() == []
    # the page is reachable from the Monitoring hub and the menu
    assert "/monitoring/traps" in plat.get("/alerts").text
    ok("page: tenant-scoped rows, global-admin-only refused list and v2c opt-in, staff-only engine binding, CSRF on every POST")

    L.stop(); assert not traprx.status()["running"]; ok("listener stops cleanly")

# ---------------- docs list every recognised OID and every setting
import pathlib
DOC = (pathlib.Path(ROOT) / "docs" / "TRAPS.md").read_text()
assert all(r["oid"] in DOC and r["name"] in DOC for r in T.catalogue()), [r["name"] for r in T.catalogue() if r["oid"] not in DOC]
assert all(v in DOC for v in ("ITOPS_TRAPS", "ITOPS_TRAP_PORT", "ITOPS_TRAP_FALLBACK_PORT", "ITOPS_TRAP_RATE_PER_MIN", "ITOPS_TRAP_UNKNOWN_PER_MIN", "ITOPS_TRAP_RETENTION_DAYS", "CAP_NET_BIND_SERVICE", "REDIRECT --to-ports 1162"))
assert not re.search(r"192\.168\.|10\.\d+\.\d+\.\d+", DOC); ok("docs/TRAPS.md lists every catalogued OID and setting, with documentation addresses only")

# ---------------- off by default, port fallback
import os
assert not traprx.enabled() and traprx.start_from_env() is None; ok("receiver is off unless ITOPS_TRAPS=1")
import socket
hold = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); hold.bind(("127.0.0.1", 0)); busy = hold.getsockname()[1]
L2 = traprx.Listener("127.0.0.1", busy, 0)
try: L2.start(timeout=5); raise AssertionError("expected bind failure")
except RuntimeError as e: assert "Address already in use" in str(e) or "in use" in str(e).lower(), e
hold.close(); L3 = traprx.Listener("127.0.0.1", 0, 0); p3 = L3.start(); assert p3 > 0 and not L3.stats["fallback"]; L3.stop()
ok("an occupied port is reported, not silently moved")
if os.geteuid() != 0:   # unprivileged: UDP 162 is refused, the listener falls back to the high port and says so
    fs = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); fs.bind(("127.0.0.1", 0)); free = fs.getsockname()[1]; fs.close()
    L4 = traprx.Listener("127.0.0.1", 162, free); assert L4.start() == free and L4.stats["fallback"] and traprx.status()["port"] == free; L4.stop()
    ok("port 162 refused without privileges -> falls back to the configured high port (fallback flagged)")
print("ALL PASS")
