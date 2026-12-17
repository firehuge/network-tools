"""B-71: PAN-OS system-log IKE/IPsec events become IPsec tunnel alerts, with deletes held so a plain rekey never creates an alert.
Script style; RFC 5737 addresses only."""
import time
from sc_harness import *
from app import traplib as T
from fastapi.testclient import TestClient
from app.main import app

P = "1.3.6.1.4.1.25461.2.1.3.1."
def pan(oid, ev, obj, d=""):
    return [(T.SNMP_TRAP_OID, oid), (P + "2", "2026/12/15 23:37:36"), (P + "3", "000000000000"), (P + "4", "SYSTEM"), (P + "5", "vpn"),
            (P + "300", ev), (P + "301", obj), (P + "304", d)]
SYS = "1.3.6.1.4.1.25461.2.1.3.2.0.600"
DOWN, UP = "1.3.6.1.4.1.25461.2.1.3.2.0.1747", "1.3.6.1.4.1.25461.2.1.3.2.0.1746"
SA = "192.0.2.10[500]-192.0.2.20[500]"

pe = T.pan_event(pan(SYS, "ipsec-key-delete", "gw-a", f"IPSec key deleted. Deleted SA: {SA} SPI:0xAAAA0001/0xBBBB0001."))
assert pe["pan_action"] == "pending" and pe["key"] == "tun:gw-a" and pe["spis"] == ["aaaa0001"], pe
assert T.pan_event(pan(SYS, "ikev2-send-p2-delete", "tun-a", "IKEv2 IPSec SA delete message sent to peer. Protocol:ESP, SPI:0xAAAA0001."))["pan_action"] == "pending"
assert T.pan_event(pan(SYS, "ikev2-recv-p2-delete", "gw-a"))["pan_action"] == "pending"
assert T.pan_event(pan(SYS, "ikev2-nego-child-fail", "gw-a"))["pan_action"] == "problem"
assert T.pan_event(pan(SYS, "ipsec-key-install", "gw-a"))["pan_action"] == "clear"
assert T.pan_event(pan(SYS, "ikev2-nego-child-succ", "gw-a"))["pan_action"] == "clear"
assert T.pan_event(pan(SYS, "ikev2-nego-child-start", "gw-a")) is None
assert T.pan_event(pan(SYS, "general", "", "Connection to Update server completed")) is None
assert T.pan_event(pan(DOWN, "tunnel-status-down", "tun-a")) is None    # catalogued trap keeps its own rule
d = T.classify(pan(DOWN, "tunnel-status-down", "tun-a")); u = T.classify(pan(UP, "tunnel-status-up", "tun-a"))
assert d["state"] == "problem" and u["state"] == "clear" and d["key"] == u["key"] == "tun:tun-a"
assert T.classify([(T.SNMP_TRAP_OID, "1.3.6.1.6.3.1.1.5.3")])["family"] == "link"
ok("PAN-OS system-log IKE/IPsec events classified: deletes held, nego failure raises, install/child-succ clear; .1746/.1747 unchanged")

with TestClient(app):
    from app.db import ex, q
    from app import traprx
    a1 = ex("INSERT INTO assets(name,ip,type) VALUES(?,?,?)", ("fw-doc-1", "192.0.2.10", "firewall"))
    a2 = ex("INSERT INTO assets(name,ip,type) VALUES(?,?,?)", ("fw-doc-2", "192.0.2.11", "firewall"))
    A1 = {"id": a1, "name": "fw-doc-1", "ip": "192.0.2.10", "org_id": None}
    A2 = {"id": a2, "name": "fw-doc-2", "ip": "192.0.2.11", "org_id": None}
    def send(asset, ev, obj, d="", oid=SYS):
        return traprx.handle_event({"src_ip": asset["ip"], "asset": asset, "varbinds": pan(oid, ev, obj, d), "via": "relay"})
    def alerts_for(aid):
        return q("SELECT id, kind, message, resolved_ts FROM alerts WHERE kind='TRAP_IPSEC_DOWN' AND asset_id=? ORDER BY id", (aid,))
    def pending(aid):
        return [r["key"] for r in q("SELECT key FROM snmp_trap_pan_pending WHERE asset_id=? ORDER BY key", (aid,))]
    clock = {"t": time.time()}
    real = time.time
    traprx.time.time = lambda: clock["t"]

    # 1. plain rekey: deletes, then succ/install seconds later -> no alert row at all
    r = send(A1, "ikev2-send-p2-delete", "tun-a", "IKEv2 IPSec SA delete message sent to peer. Protocol:ESP, SPI:0xAAAA0001.")
    assert r["outcome"] == "logged", r
    send(A1, "ipsec-key-delete", "gw-a", f"IPSec key deleted. Deleted SA: {SA} SPI:0xAAAA0001/0xBBBB0001.")
    send(A1, "ikev2-recv-p2-delete", "gw-a", "IKEv2 IPSec SA delete message received from peer.")
    assert pending(a1) == ["tun:gw-a"], pending(a1)      # tunnel and gateway names paired by SPI into one held delete
    assert alerts_for(a1) == []
    clock["t"] += 12
    send(A1, "ikev2-nego-child-start", "gw-a")
    send(A1, "ipsec-key-install", "gw-a", f"IPSec key installed. Installed SA: {SA} SPI:0xCCCC0001/0xDDDD0001.")
    send(A1, "ikev2-nego-child-succ", "gw-a", "IKEv2 child SA negotiation is succeeded.")
    assert pending(a1) == []
    clock["t"] += 120
    traprx.housekeeping()
    assert q("SELECT COUNT(*) n FROM alerts WHERE asset_id=?", (a1,), one=True)["n"] == 0
    ok("plain rekey (delete, then succ/install within seconds) creates no alert row at all, even after the sweep")

    # 2. delete with no recovery: nothing before 60 s; the sweep raises it afterwards without a new trap
    clock["t"] += 10
    send(A1, "ipsec-key-delete", "gw-b", f"IPSec key deleted. Deleted SA: {SA} SPI:0xAAAA0002/0xBBBB0002.")
    assert alerts_for(a1) == [] and len(pending(a1)) == 1
    clock["t"] += 30; traprx.housekeeping()
    assert alerts_for(a1) == [] and len(pending(a1)) == 1
    clock["t"] += 31; traprx.housekeeping()
    al = alerts_for(a1)
    assert len(al) == 1 and "gw-b" in al[0]["message"] and al[0]["resolved_ts"] is None, al
    assert pending(a1) == []
    ok("held delete with no recovery raises the IPsec alert from the periodic sweep after about 60 s")

    # 3. late recovery clears the raised alert
    r = send(A1, "ikev2-nego-child-succ", "gw-b", "IKEv2 child SA negotiation is succeeded.")
    assert r["outcome"] == "cleared", r
    assert alerts_for(a1)[0]["resolved_ts"] is not None
    ok("ikev2-nego-child-succ clears the alert raised for the held delete")

    # 4. per-tunnel keying
    send(A1, "ipsec-key-delete", "gw-c", "IPSec key deleted. SPI:0xAAAA0003.")
    send(A1, "ipsec-key-delete", "gw-d", "IPSec key deleted. SPI:0xAAAA0004.")
    assert pending(a1) == ["tun:gw-c", "tun:gw-d"], pending(a1)
    send(A1, "ipsec-key-install", "gw-d", "IPSec key installed. SPI:0xCCCC0004.")
    assert pending(a1) == ["tun:gw-c"], pending(a1)
    clock["t"] += 61; traprx.housekeeping()
    opened = [a for a in alerts_for(a1) if a["resolved_ts"] is None]
    assert len(opened) == 1 and "gw-c" in opened[0]["message"], alerts_for(a1)
    send(A1, "ipsec-key-install", "gw-c")
    assert all(a["resolved_ts"] for a in alerts_for(a1))
    ok("held deletes are keyed per tunnel: recovery of one tunnel leaves the other pending")

    # 5. negotiation failure raises at once
    r = send(A1, "ikev2-nego-child-fail", "gw-e", "IKEv2 child SA negotiation failed.")
    assert r["outcome"] == "alerted", r
    send(A1, "ipsec-key-install", "gw-e")
    assert all(a["resolved_ts"] for a in alerts_for(a1))
    ok("negotiation failure raises immediately and install clears it")

    # 6. tunnel-up status trap cancels a held delete
    send(A2, "ikev2-send-p2-delete", "tun-x", "IKEv2 IPSec SA delete message sent to peer.")
    assert pending(a2) == ["tun:tun-x"]
    send(A2, "tunnel-status-up", "tun-x", "", oid=UP)
    assert pending(a2) == []
    clock["t"] += 120; traprx.housekeeping()
    assert alerts_for(a2) == []
    ok("a real tunnel-up trap cancels the held delete")

    # 7. real tunnel-down still raises immediately; held delete adds no second alert
    send(A2, "ipsec-key-delete", "tun-y", "IPSec key deleted.")
    r = send(A2, "tunnel-status-down", "tun-y", "", oid=DOWN)
    assert r["outcome"] == "alerted", r
    clock["t"] += 120; traprx.housekeeping()
    assert len(alerts_for(a2)) == 1, alerts_for(a2)
    r = send(A2, "tunnel-status-up", "tun-y", "", oid=UP)
    assert r["outcome"] == "cleared" and alerts_for(a2)[0]["resolved_ts"]
    ok(".1747 raises immediately; a held delete for the same tunnel adds no second alert; .1746 clears")

    # 8. devices are independent
    send(A1, "ipsec-key-delete", "gw-z", "IPSec key deleted. SPI:0xAAAA0009.")
    send(A2, "ipsec-key-install", "gw-z")
    assert len(pending(a1)) == 1
    traprx.time.time = real
    ok("a success on another device does not cancel this device's held delete")
print("ALL PASS")
