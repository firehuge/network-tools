"""PAN-OS make-before-break rekey: install/succ for a tunnel, then the old SA's delete about 1 s later (live order, ITM-C8K-GW,
traps 11949-11950 then 11951-11952) must not raise TRAP_IPSEC_DOWN. A delete within 30 s before or after an install/succ for the
same tunnel is part of the rekey. A sustained down (>60 s) still alerts. Also: /monitoring/traps labels a trap whose alert a
maintenance window suppressed as "Held by maintenance window". RFC 5737 addresses only."""
import time
from sc_harness import *
from app import traplib as T
from fastapi.testclient import TestClient
from app.main import app

P = "1.3.6.1.4.1.25461.2.1.3.1."
def pan(ev, obj, d=""):
    return [(T.SNMP_TRAP_OID, "1.3.6.1.4.1.25461.2.1.3.2.0.600"), (P + "2", "2026/12/16 17:15:12"), (P + "3", "000000000000"), (P + "4", "SYSTEM"), (P + "5", "vpn"),
            (P + "300", ev), (P + "301", obj), (P + "304", d)]

with TestClient(app) as cl:
    from app.db import ex, q
    from app import traprx
    aid = ex("INSERT INTO assets(name,ip,type) VALUES(?,?,?)", ("pa-c8k", "192.0.2.30", "firewall"))
    A = {"id": aid, "name": "pa-c8k", "ip": "192.0.2.30", "org_id": None}
    def send(ev, obj, d=""):
        return traprx.handle_event({"src_ip": A["ip"], "asset": A, "varbinds": pan(ev, obj, d), "via": "relay"})
    def alerts_(): return q("SELECT id, message FROM alerts WHERE kind='TRAP_IPSEC_DOWN' AND asset_id=? ORDER BY id", (aid,))
    def pending(): return [r["key"] for r in q("SELECT key FROM snmp_trap_pan_pending WHERE asset_id=?", (aid,))]
    clock = {"t": time.time()}
    traprx.time.time = lambda: clock["t"]
    SA = "192.0.2.30[500]-192.0.2.40[500]"

    # live order: 11949 install, 11950 succ, then ~1 s later 11951/11952 deletes, all ITM-C8K-GW
    send("ipsec-key-install", "ITM-C8K-GW", f"IPSec key installed. Installed SA: {SA} SPI:0xCCCC1001/0xDDDD1001.")
    send("ikev2-nego-child-succ", "ITM-C8K-GW", "IKEv2 child SA negotiation is succeeded.")
    clock["t"] += 1
    send("ipsec-key-delete", "ITM-C8K-GW", f"IPSec key deleted. Deleted SA: {SA} SPI:0xAAAA1001/0xBBBB1001.")
    send("ikev2-recv-p2-delete", "ITM-C8K-GW", "IKEv2 IPSec SA delete message received from peer.")
    assert pending() == [], pending()
    clock["t"] += 120; traprx.housekeeping()
    assert alerts_() == [] and q("SELECT COUNT(*) n FROM alert_suppressions WHERE asset_id=?", (aid,), one=True)["n"] == 0
    ok("make-before-break rekey (install/succ, then delete ~1 s later, ITM-C8K-GW) raises no TRAP_IPSEC_DOWN")

    # normal order still quiet
    clock["t"] += 300
    send("ipsec-key-delete", "ITM-N-GW", "IPSec key deleted. SPI:0xAAAA2001.")
    clock["t"] += 5; send("ipsec-key-install", "ITM-N-GW")
    clock["t"] += 120; traprx.housekeeping()
    assert alerts_() == []; ok("normal rekey order (delete, then install within 60 s) stays quiet")

    # sustained down: delete long after the last install (> 30 s) and no install after -> alert after 60 s
    clock["t"] += 300
    send("ipsec-key-install", "ITM-D-GW")
    clock["t"] += 600
    send("ipsec-key-delete", "ITM-D-GW", "IPSec key deleted. SPI:0xAAAA3001.")
    assert pending() == ["tun:itm-d-gw"], pending()
    clock["t"] += 61; traprx.housekeeping()
    al = alerts_(); assert len(al) == 1 and "ITM-D-GW" in al[0]["message"], al
    ok("a delete more than 30 s after the last install still starts the down timer and alerts after 60 s")
    send("ipsec-key-install", "ITM-D-GW")

    # delete shortly BEFORE an install, install within 30 s: quiet (existing behaviour)
    clock["t"] += 300
    send("ipsec-key-delete", "ITM-B-GW", "IPSec key deleted. SPI:0xAAAA4001.")
    clock["t"] += 20; send("ikev2-nego-child-succ", "ITM-B-GW")
    clock["t"] += 120; traprx.housekeeping()
    assert len(alerts_()) == 1; ok("delete followed by install within 30 s stays quiet")

    # configurable window
    ex("INSERT OR REPLACE INTO settings(k,v) VALUES('snmp_trap_pan_rekey_secs','5')")
    assert traprx.pan_rekey_window() == 5
    clock["t"] += 300
    send("ipsec-key-install", "ITM-W-GW")
    clock["t"] += 10
    send("ipsec-key-delete", "ITM-W-GW", "IPSec key deleted. SPI:0xAAAA5001.")
    assert pending() == ["tun:itm-w-gw"], pending()
    ok("the rekey window is configurable (snmp_trap_pan_rekey_secs=5: a delete 10 s after install is held)")
    ex("DELETE FROM settings WHERE k='snmp_trap_pan_rekey_secs'")

    # maintenance-window label
    clock["t"] += 300
    ex("INSERT INTO maint_windows(name, scope, asset_ids, start, end, enabled) VALUES('Hold test', 'devices', ?, datetime('now','localtime','-1 hour'), datetime('now','localtime','+1 hour'), 1)", (str(aid),))
    send("ipsec-key-delete", "ITM-M-GW", "IPSec key deleted. SPI:0xAAAA6001.")
    clock["t"] += 61; traprx.housekeeping()
    assert q("SELECT COUNT(*) n FROM alert_suppressions WHERE asset_id=? AND reason LIKE 'maintenance window%'", (aid,), one=True)["n"] >= 1
    O, cls = users([("trapadm", "Admin", 1, None, None)])
    cl = TestClient(app); cl.__enter__(); login(cl, "trapadm")
    t = cl.get("/monitoring/traps").text
    if "Held by maintenance window" not in t: print(t[:1500])
    assert "Held by maintenance window" in t and 'href="/monitoring/maintenance">Held by maintenance window' in t
    ok('/monitoring/traps shows "Held by maintenance window" for a trap whose alert the maintenance window suppressed')
print("ALL PAN REKEY MBB PASS")
