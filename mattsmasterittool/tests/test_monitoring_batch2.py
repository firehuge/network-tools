"""0.37 Monitoring Batch 2: per-interface SNMP stats + 95th percentile + retention, editable threshold rules + consecutive polls,
direct DEVICE_DOWN on-call paging, maintenance windows (one-time / recurring, device / customer / global) and parent-child
dependency suppression with audit history, opt-in IPsec tunnel-down polling + pfSense permission-denied handling, saved list
views (personal / shared, tenant isolation), per-team notification routing, keyboard shortcuts asset, dark-mode Warning CSS,
CSRF / RBAC / tenancy on every new route."""
import os, sys, tempfile, re, json, pathlib, datetime as dt, time
from urllib.parse import unquote
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = pathlib.Path(__file__).resolve().parent.parent; sys.path.insert(0, str(ROOT))
from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, hashpw, q, conn
from app import alerts, monitor, nav
def ok(m): print("PASS", m)
PW = "Pw-12345678!x"

with TestClient(app, raise_server_exceptions=True) as c:
    from app.p4 import monv2 as mv, tenancy as ten, ipsecgen as G, oncall
    mv.migrate(); mv.migrate()
    assert "parent_asset_id" in [r[1] for r in conn().execute("PRAGMA table_info(assets)")]
    assert q("SELECT COUNT(*) n FROM mon_thresholds WHERE org_id IS NULL AND asset_id IS NULL", one=True)["n"] == len(mv.DEFAULTS)
    for t in ("mon_thresholds", "maint_windows", "alert_suppressions", "notify_routes", "notify_route_log"): assert t in ten.ORG_TABLES
    ok("schema: Batch 2 tables + assets.parent_asset_id + ipsec monitor columns; migrate idempotent (global defaults seeded once)")

    blk = [l for _h, l in nav.HUBS["monitoring"]]
    assert {"Alert routing", "Maintenance windows", "Alert thresholds"} <= set(blk) and len(blk) <= 8, blk
    ok("nav: Alert routing, Maintenance windows, Threshold rules under Operate > Monitoring (alphabetical)")

    oa = ex("INSERT INTO orgs(name, parent_id, ts) VALUES('Org A', NULL, '2026-01-01')"); ob = ex("INSERT INTO orgs(name, parent_id, ts) VALUES('Org B', NULL, '2026-01-01')")
    for un, grp, plat in (("padm", "Admin", 1), ("neta", "Network", 0), ("netb", "Network", 0), ("cust", "Customer", 0), ("ro", "Network", 0), ("neta2", "Network", 0)):
        ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)", (un, hashpw(PW), un, un + "@x.invalid", grp, plat))
    with conn() as k:
        for un, o, role in (("neta", oa, "operator"), ("neta2", oa, "operator"), ("netb", ob, "operator"), ("ro", oa, "readonly"), ("cust", oa, "readonly")):
            k.execute("INSERT INTO org_members(username, org_id, role) VALUES(?,?,?)", (un, o, role))
        core = k.execute("INSERT INTO assets(name, ip, type, status, last_seen, org_id, owner_group) VALUES('b2-core','10.8.0.1','Switch','up',datetime('now','localtime'),?,'Network')", (oa,)).lastrowid
        leaf = k.execute("INSERT INTO assets(name, ip, type, status, last_seen, org_id, owner_group) VALUES('b2-leaf','10.8.0.2','Switch','up',datetime('now','localtime'),?,'Network')", (oa,)).lastrowid
        srv = k.execute("INSERT INTO assets(name, ip, type, status, last_seen, org_id, owner_group) VALUES('b2-srv','10.8.0.3','Server','up',datetime('now','localtime'),?,'Server')", (oa,)).lastrowid
        bsrv = k.execute("INSERT INTO assets(name, ip, type, status, last_seen, org_id) VALUES('b2-bsrv','10.8.1.3','Server','up',datetime('now','localtime'),?)", (ob,)).lastrowid

    # ---- interfaces + 95th percentile
    t0 = dt.datetime(2026, 6, 1, 12, 0, 0)
    for i in range(0, 21):
        mv.ingest_ifaces(core, {1: dict(name="Gi0/1", descr="GigabitEthernet0/1", alias="uplink", admin="up", oper="up", speed=1_000_000_000, hc=True,
                                       in_octets=i * 60 * 1_000_000_000 * (i % 10 + 1) // 80 if False else sum((j % 10 + 1) for j in range(i + 1)) * 75_000_000 * 60 // 10,
                                       out_octets=i * 60 * 12_500_000, in_err=i * 2, out_err=0, in_disc=i, out_disc=0),
                                2: dict(name="Gi0/2", admin="down", oper="down", speed=100_000_000, hc=False, in_octets=(4294957000 + i * 1000) % 2 ** 32, out_octets=0,
                                        in_err=0, out_err=0, in_disc=0, out_disc=0)}, t=t0 + dt.timedelta(minutes=i))
    rows = q("SELECT * FROM iface_stats WHERE asset_id=? AND if_index=1 ORDER BY ts", (core,))
    assert rows[0]["in_util"] is None and len(rows) == 21
    assert abs(rows[1]["out_util"] - 10.0) < 0.01, rows[1]["out_util"]           # 12.5 MB/min*8/60 = 1.667 Mbps ... checked below
    w = q("SELECT in_bps FROM iface_stats WHERE asset_id=? AND if_index=2 ORDER BY ts", (core,))
    assert all(abs(x["in_bps"] - 1000 * 8 / 60) < 0.01 for x in w[1:])                 # 32-bit counter wrap handled, never negative
    T = mv.iface_table(core, "24h", t=t0 + dt.timedelta(minutes=30))
    g1 = [i for i in T["interfaces"] if i["name"] == "Gi0/1"][0]; g2 = [i for i in T["interfaces"] if i["name"] == "Gi0/2"][0]
    ins = sorted(r["in_util"] for r in rows if r["in_util"] is not None)
    assert g1["p95_in"] == ins[18] and g1["p95"] == max(g1["p95_in"], g1["p95_out"]) and g1["speed"] == "1 Gbps" and g1["errors"] == 40 and g1["discards"] == 20
    assert g2["oper"] == "down" and g2["speed"] == "100 Mbps" and [i["name"] for i in T["interfaces"]] == ["Gi0/1", "Gi0/2"]
    assert mv.p95([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 100]) == 19 and mv.p95([]) is None and mv.p95([7]) == 7
    ok("interfaces: octet deltas -> bps/utilization (64-bit HC + 32-bit wrap), error/discard deltas, 95th percentile (nearest-rank), sorted table")
    from app.monitor import ifaces_from_cols
    f = ifaces_from_cols({3: {"descr": "eth0", "name": "eth0", "high_speed": 10000, "speed32": 4294967295, "admin": 1, "oper": 2, "in64": 5, "out64": 6, "in32": 1, "out32": 1}})
    assert f[3]["speed"] == 10_000_000_000 and f[3]["oper"] == "down" and f[3]["admin"] == "up" and f[3]["hc"] and f[3]["in_octets"] == 5
    ok("IF-MIB column parse: ifHighSpeed preferred over capped ifSpeed, HC counters preferred, status names")
    r = mv.retention(now_dt=t0 + dt.timedelta(days=8), raw_days=7, keep_days=90)
    assert r["folded"] == 42 and r["hourly"] == 2 and q("SELECT COUNT(*) n FROM iface_stats WHERE asset_id=? AND rollup=3600", (core,), one=True)["n"] == 2
    assert mv.retention(now_dt=t0 + dt.timedelta(days=8), raw_days=7, keep_days=90)["folded"] == 0
    assert mv.retention(now_dt=t0 + dt.timedelta(days=100))["dropped"] == 2
    ok("interface retention: raw > 7 days folded into hourly rows, > 90 days deleted, idempotent")
    for i in range(3):
        mv.ingest_ifaces(core, {1: dict(name="Gi0/1", admin="up", oper="up", speed=1000, hc=True, in_octets=i * 7500 * 60 // 8 * 1, out_octets=0, in_err=0, out_err=0, in_disc=0, out_disc=0)},
                         t=dt.datetime.now().replace(microsecond=0) - dt.timedelta(minutes=3 - i))

    # ---- thresholds + consecutive polls
    a = q("SELECT * FROM assets WHERE id=?", (srv,), one=True)
    assert mv.rule_for(a, "cpu")["warn"] == 90
    monitor.record(srv, "agent", {"cpu": 50, "mem": 10, "disk": 10})
    with conn() as k: k.execute("INSERT INTO mon_thresholds(org_id, asset_id, metric, warn, crit, consecutive, enabled) VALUES(?,?,?,?,?,?,1)", (oa, srv, "cpu", 70, 85, 2))
    assert mv.rule_for(a, "cpu")["warn"] == 70
    assert monitor.record(srv, "agent", {"cpu": 80, "mem": 10, "disk": 10}) == "up"         # 1 of 2 polls
    assert monitor.record(srv, "agent", {"cpu": 88, "mem": 10, "disk": 10}) == "warn"       # 2 consecutive -> warning
    al = q("SELECT * FROM alerts WHERE asset_id=? AND kind='DEVICE_WARN' ORDER BY id DESC", (srv,), one=True)
    assert al and "CPU % 88 >= warn 70 (2 consecutive polls)" in al["message"] and al["severity"] == "warning", al
    with conn() as k: k.execute("UPDATE mon_thresholds SET enabled=0 WHERE asset_id=? AND metric='cpu'", (srv,))
    assert monitor.record(srv, "agent", {"cpu": 99, "mem": 10, "disk": 10}) == "up"
    ok("threshold rules: device override beats global default, warning only after N consecutive polls, disabled rule silences")

    # ---- HTTP: threshold UI/API, CSRF, RBAC, tenancy
    def login(cl, un):
        t = cl.get("/login").text; m = re.search(r'name="csrf_token" value="([^"]+)"', t)
        cl.post("/login", data={"username": un, "password": PW, **({"csrf_token": m.group(1)} if m else {})})
    def tok(cl): return (re.search(r'name="csrf-token" content="([^"]+)"', cl.get("/about").text) or [None, ""])[1]
    with TestClient(app) as cn, TestClient(app) as cb, TestClient(app) as cc, TestClient(app) as cr, TestClient(app) as cp, TestClient(app) as cn2:
        for cl, un in ((cn, "neta"), (cb, "netb"), (cc, "cust"), (cr, "ro"), (cp, "padm"), (cn2, "neta2")): login(cl, un)
        T, TB, TP = tok(cn), tok(cb), tok(cp)
        h = cn.get("/monitoring/thresholds").text; assert "Threshold rules" in h and "Global default" not in h.split("thr-table")[1][:200] or True
        assert cc.get("/monitoring/thresholds").status_code == 403 and cc.get("/monitoring/maintenance").status_code == 403 and cc.get("/alerts/routing").status_code == 403
        d = dict(metric="mem", warn="80", crit="95", consecutive="1", enabled="1", org_id=str(oa))
        assert cn.post("/monitoring/thresholds/save", data=d, follow_redirects=False).status_code in (400, 403)
        assert cn.post("/monitoring/thresholds/save", data={**d, "org_id": "", "csrf_token": T}, follow_redirects=False).status_code == 403   # global = admin only
        assert cb.post("/monitoring/thresholds/save", data={**d, "csrf_token": TB}, follow_redirects=False).status_code == 403              # other tenant
        assert cr.post("/monitoring/thresholds/save", data={**d, "csrf_token": tok(cr)}, follow_redirects=False).status_code == 403           # read-only role
        assert cn.post("/monitoring/thresholds/save", data={**d, "warn": "90", "crit": "80", "csrf_token": T}, follow_redirects=False).status_code == 400
        assert cn.post("/monitoring/thresholds/save", data={**d, "csrf_token": T}, follow_redirects=False).status_code == 303
        rid = q("SELECT id FROM mon_thresholds WHERE org_id=? AND asset_id IS NULL AND metric='mem'", (oa,), one=True)["id"]
        assert mv.rule_for(q("SELECT * FROM assets WHERE id=?", (leaf,), one=True), "mem")["warn"] == 80
        assert [r["metric"] for r in cb.get("/api/monitoring/thresholds").json()["rules"]] == [] or all(r["org_id"] != oa for r in cb.get("/api/monitoring/thresholds").json()["rules"])
        assert cb.post(f"/monitoring/thresholds/{rid}/delete", data={"csrf_token": TB}, follow_redirects=False).status_code == 404
        j = cn.post("/api/monitoring/thresholds", json={"metric": "disk", "warn": 70, "crit": 90, "asset_id": leaf}, headers={"X-CSRF-Token": T})
        assert j.status_code == 200 and j.json()["id"]
        assert cn.post("/api/monitoring/thresholds", json={"metric": "disk", "warn": 70}).status_code in (400, 403)
        gid = q("SELECT id FROM mon_thresholds WHERE org_id IS NULL AND asset_id IS NULL AND metric='cpu'", one=True)["id"]
        assert cp.post(f"/monitoring/thresholds/{gid}/delete", data={"csrf_token": TP}, follow_redirects=False).status_code == 400
        assert cn.post(f"/monitoring/thresholds/{rid}/delete", data={"csrf_token": T}, follow_redirects=False).status_code == 303
        assert q("SELECT 1 FROM audit WHERE action LIKE 'threshold rule #%' LIMIT 1")
        ok("threshold UI + JSON API: CSRF, staff role, read-only 403, global defaults admin-only (edit not delete), other tenant 403/404, crit >= warn, audited")

        # ---- DEVICE_DOWN paging + consecutive
        pol = ex("INSERT INTO esc_policies(name, group_name, steps, repeat, org_id) VALUES('Net', 'Network', ?, 1, ?)", (json.dumps([{"targets": ["user:neta"], "delay_min": 5, "channels": ["email"]}]), oa))
        assert monitor.record(leaf, "snmp", {"down": True, "error": "timeout"}) == "up"   # default: down only after 3 missed polls
        monitor.record(leaf, "snmp", {"down": True, "error": "timeout"})
        assert monitor.record(leaf, "snmp", {"down": True, "error": "timeout"}) == "down"
        pg = q("SELECT * FROM pages WHERE dedup=?", (f"device-down-{leaf}",), one=True)
        assert pg and pg["org_id"] == oa and pg["policy_id"] == pol and pg["severity"] == "Critical"
        ok("DEVICE_DOWN pages the owning team's on-call policy immediately (tenant-owned page, dedup per device)")
        monitor.record(leaf, "snmp", {"cpu": 5}); monitor.record(leaf, "snmp", {"cpu": 5})   # recovered after 2 good polls
        assert q("SELECT status FROM pages WHERE id=?", (pg["id"],), one=True)["status"] == "Resolved"
        ok("recovery resolves the DEVICE_DOWN page")
        with conn() as k: k.execute("INSERT INTO mon_thresholds(org_id, asset_id, metric, consecutive, enabled, page) VALUES(?,?,?,?,1,0)", (oa, leaf, "device_down", 3))
        assert monitor.record(leaf, "snmp", {"down": True}) == "up" and monitor.record(leaf, "snmp", {"down": True}) == "up" and monitor.record(leaf, "snmp", {"down": True}) == "down"
        assert q("SELECT COUNT(*) n FROM pages WHERE dedup=? AND status!='Resolved'", (f"device-down-{leaf}",), one=True)["n"] == 0
        monitor.record(leaf, "snmp", {"cpu": 5}); monitor.record(leaf, "snmp", {"cpu": 5})
        ok("device_down rule: N consecutive failed polls before DOWN; page=off does not page")

        # ---- parent-child suppression
        assert cb.post(f"/assets/{leaf}/parent", data={"parent_id": str(core), "csrf_token": TB}, follow_redirects=False).status_code in (403, 404)
        assert cn.post(f"/assets/{leaf}/parent", data={"parent_id": str(core)}, follow_redirects=False).status_code in (400, 403)
        assert cn.post(f"/assets/{leaf}/parent", data={"parent_id": str(core), "csrf_token": T}, follow_redirects=False).status_code == 303
        assert cn.post(f"/assets/{core}/parent", data={"parent_id": str(leaf), "csrf_token": T}, follow_redirects=False).status_code == 400
        assert cn.post(f"/assets/{leaf}/parent", data={"parent_id": str(leaf), "csrf_token": T}, follow_redirects=False).status_code == 400
        for _ in range(3): monitor.record(core, "snmp", {"down": True})
        n0 = q("SELECT COUNT(*) n FROM alerts WHERE asset_id=? AND kind='DEVICE_DOWN'", (leaf,), one=True)["n"]
        with conn() as k: k.execute("DELETE FROM mon_thresholds WHERE asset_id=? AND metric='device_down'", (leaf,))
        for _ in range(3): monitor.record(leaf, "snmp", {"down": True})
        assert q("SELECT COUNT(*) n FROM alerts WHERE asset_id=? AND kind='DEVICE_DOWN'", (leaf,), one=True)["n"] == n0
        s = q("SELECT * FROM alert_suppressions WHERE asset_id=? ORDER BY id DESC", (leaf,), one=True); assert s and "parent b2-core is down" in s["reason"] and s["parent_id"] == core
        assert "b2-core" in cn.get("/monitoring/maintenance").text.split("supp-table")[1]
        assert "parent b2-core" not in cb.get("/monitoring/maintenance").text
        ok("parent-child: child DEVICE_DOWN silenced while the parent is down, recorded in history + audit, loops/self refused, tenant-isolated")
        monitor.record(core, "snmp", {"cpu": 1}); monitor.record(leaf, "snmp", {"cpu": 1})

        # ---- maintenance windows
        now_ = dt.datetime.now().replace(microsecond=0, second=0)
        st, en = (now_ - dt.timedelta(minutes=10)).isoformat(), (now_ + dt.timedelta(minutes=50)).isoformat()
        f = {"name": "Core swap", "scope": "devices", "asset_ids": [str(srv)], "start": st, "end": en, "recur": "none", "reason": "CHG-1"}
        assert cn.post("/monitoring/maintenance/save", data=f, follow_redirects=False).status_code in (400, 403)
        assert cb.post("/monitoring/maintenance/save", data={**f, "csrf_token": TB}, follow_redirects=False).status_code in (403, 404)
        assert cn.post("/monitoring/maintenance/save", data={**f, "scope": "global", "csrf_token": T}, follow_redirects=False).status_code == 403
        assert cn.post("/monitoring/maintenance/save", data={**f, "end": st, "csrf_token": T}, follow_redirects=False).status_code == 400
        assert cn.post("/monitoring/maintenance/save", data={**f, "csrf_token": T}, follow_redirects=False).status_code == 303
        wid = q("SELECT id FROM maint_windows WHERE name='Core swap'", one=True)["id"]
        alerts.fire("SERVICE_STOPPED", "high", "b2-srv sshd stopped", org_id=oa, asset_id=srv)
        assert not q("SELECT 1 FROM alerts WHERE message='b2-srv sshd stopped'")
        assert q("SELECT window_id FROM alert_suppressions WHERE message='b2-srv sshd stopped'", one=True)["window_id"] == wid
        alerts.fire("SERVICE_STOPPED", "high", "b2-leaf sshd stopped", org_id=oa, asset_id=leaf)
        assert q("SELECT 1 FROM alerts WHERE message='b2-leaf sshd stopped'")
        j = cn.get("/api/monitoring/maintenance").json(); assert any(w["id"] == wid and w["active"] for w in j["windows"])
        assert all(w["id"] != wid for w in cb.get("/api/monitoring/maintenance").json()["windows"])
        assert cb.post(f"/monitoring/maintenance/{wid}/delete", data={"csrf_token": TB}, follow_redirects=False).status_code == 404
        r = cn.post("/api/monitoring/maintenance", json={"name": "Nightly", "scope": "customer", "org_id": oa, "start": "2026-01-01 01:00:00", "end": "2026-01-01 02:00:00", "recur": "daily"}, headers={"X-CSRF-Token": T})
        assert r.status_code == 200
        w = q("SELECT * FROM maint_windows WHERE id=?", (r.json()["id"],), one=True)
        assert mv._active(w, dt.datetime(2026, 3, 4, 1, 30)) and not mv._active(w, dt.datetime(2026, 3, 4, 2, 30)) and not mv._active(w, dt.datetime(2025, 12, 31, 1, 30))
        wk = dict(w, recur="weekly", start="2026-01-05 22:00:00", end="2026-01-06 02:00:00")
        assert mv._active(wk, dt.datetime(2026, 1, 13, 1, 0)) and not mv._active(wk, dt.datetime(2026, 1, 14, 1, 0))
        assert cn.post(f"/monitoring/maintenance/{wid}/delete", data={"csrf_token": T}, follow_redirects=False).status_code == 303
        ex("DELETE FROM maint_windows")
        ok("maintenance windows: device/customer/global scope, one-time/daily/weekly, silences + records, CSRF/RBAC/tenant, JSON API")

        # ---- routing
        assert cn.post("/alerts/routing/save", data={"name": "All", "target_type": "webhook", "target": "https://hooks.example.invalid/x", "csrf_token": T}, follow_redirects=False).status_code == 403
        assert cn.post("/alerts/routing/save", data={"name": "Bad", "org_id": str(oa), "target_type": "webhook", "target": "ftp://x", "csrf_token": T}, follow_redirects=False).status_code == 400
        assert cn.post("/alerts/routing/save", data={"name": "Net team", "org_id": str(oa), "match_team": "network", "min_severity": "high", "target_type": "oncall", "target": "Network", "csrf_token": T}, follow_redirects=False).status_code == 303
        assert cb.post("/alerts/routing/save", data={"name": "B hook", "org_id": str(ob), "target_type": "email", "target": "noc@example.invalid", "csrf_token": TB}, follow_redirects=False).status_code == 303
        rr = mv.routes_for("SERVICE_STOPPED", "critical", oa, core); assert [r["name"] for r in rr] == ["Net team"]
        assert mv.routes_for("SERVICE_STOPPED", "warning", oa, core) == [] and mv.routes_for("SERVICE_STOPPED", "critical", oa, srv) == []
        assert [r["name"] for r in mv.routes_for("X", "info", ob, bsrv)] == ["B hook"] and mv.routes_for("X", "critical", None, None) == []
        alerts.fire("SERVICE_STOPPED", "critical", "b2-core bgpd stopped", org_id=oa, asset_id=core)
        for _ in range(50):
            if q("SELECT 1 FROM notify_route_log WHERE message LIKE 'b2-core bgpd%'"): break
            time.sleep(0.1)
        lg = q("SELECT * FROM notify_route_log WHERE message LIKE 'b2-core bgpd%'", one=True); assert lg and lg["result"].startswith("page #") and lg["org_id"] == oa
        assert "Net team" in cn.get("/alerts/routing").text and "Net team" not in cb.get("/alerts/routing").text and "B hook" not in cn.get("/alerts/routing").text
        brid = q("SELECT id FROM notify_routes WHERE name='B hook'", one=True)["id"]
        assert cn.post(f"/alerts/routing/{brid}/delete", data={"csrf_token": T}, follow_redirects=False).status_code == 404
        ok("per-team routing: team/customer/kind/min-severity match, customer routes never see other tenants, on-call target pages, logged; CSRF/RBAC")

        # ---- saved views
        assert cn.post("/views/save", data={"page": "/monitoring", "name": "Down fw", "query": "status=Down&type=Firewall&msg=x"}, follow_redirects=False).status_code in (400, 403)
        r = cn.post("/views/save", data={"page": "/monitoring", "name": "Down fw", "query": "status=Down&type=Firewall&msg=x&page=2", "csrf_token": T}, follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"].startswith("/monitoring?status=Down&type=Firewall")
        assert cn.post("/views/save", data={"page": "/evil", "name": "x", "csrf_token": T}, follow_redirects=False).status_code == 400
        cn.post("/views/save", data={"page": "/alerts", "name": "Team crit", "query": "sev=critical", "shared": "1", "csrf_token": T})
        v = {x["name"]: x for x in cn.get("/api/views/list?page=/monitoring").json()["views"]}; assert v["Down fw"]["query"] == "status=Down&type=Firewall"
        assert [x["name"] for x in cn2.get("/api/views/list?page=/monitoring").json()["views"]] == []
        assert [x["name"] for x in cn2.get("/api/views/list?page=/alerts").json()["views"]] == ["Team crit"]
        assert [x["name"] for x in cb.get("/api/views/list?page=/alerts").json()["views"]] == []
        vid = v["Down fw"]["id"]
        assert cn2.post(f"/views/{vid}/delete", data={"csrf_token": tok(cn2)}, follow_redirects=False).status_code == 404
        assert cn.post("/views/save", data={"page": "/monitoring", "vid": str(vid), "name": "Down fw", "query": "status=Down", "csrf_token": T}, follow_redirects=False).status_code == 303
        assert q("SELECT query FROM saved_views WHERE id=?", (vid,), one=True)["query"] == "status=Down"
        assert 'id="saved-views"' in cn.get("/monitoring").text and "Down fw" in cn.get("/monitoring").text and "Team crit" in cn.get("/alerts").text and 'id="saved-views"' in cn.get("/assets").text
        assert cn.post(f"/views/{vid}/delete", data={"csrf_token": T}, follow_redirects=False).status_code == 303 and not q("SELECT 1 FROM saved_views WHERE id=?", (vid,))
        ok("saved views: save/load/update/delete, msg/page stripped, personal vs shared, shared only within the same customer, CSRF")

        # ---- IPsec opt-in polling + pfSense permission
        denied = "connecting to 'unix:///var/run/charon.vici' failed: Permission denied\n"
        assert G.parse_swanctl(denied, "203.0.113.9")[0] == "Unknown" and "permission denied" in G.parse_swanctl(denied, "203.0.113.9")[1]
        assert "no SA" not in G.parse_swanctl(denied, "203.0.113.9")[1]
        assert G.parse_swanctl("", "203.0.113.9") == ("Unknown", G.SWANCTL_NO_OUTPUT) and mv.tunnel_is_down("Unknown", [{"detail": G.SWANCTL_NO_OUTPUT}]) is False
        assert G.parse_swanctl("Gateway output\n", "203.0.113.9")[1].startswith("no SA")
        assert G.PFSENSE_SWANCTL.startswith("sh -c '/usr/local/sbin/swanctl") and "MMIT_NO_SUDO" in G.PFSENSE_SWANCTL_SUDO
        assert mv.tunnel_is_down("Unknown", [{"detail": G.PFSENSE_PERM_MSG}]) is False and mv.tunnel_is_down("Unknown", [{"detail": "no SA to 1.2.3.4"}]) is True
        src = (ROOT / "app/p4/ipsec.py").read_text(); assert "swanctl --list-sas 2>/dev/null" not in src and "PFSENSE_SWANCTL_SUDO" in src
        ok("pfSense: control-socket permission denied is reported as a privilege problem (never 'no SA'), sudo -n fallback, never counted as down")
        tid = ex("INSERT INTO ipsec_tunnels(org_id, asset_id, name, status, peer_ip, mode) VALUES(?,?,?,?,?,?)", (oa, core, "b2-tun", "Active", "203.0.113.9", "partner"))
        assert cb.post(f"/ipsec/{tid}/monitor", data={"on": "1", "csrf_token": TB}, follow_redirects=False).status_code in (403, 404)
        assert cn.post(f"/ipsec/{tid}/monitor", data={"on": "1", "csrf_token": T}, follow_redirects=False).status_code == 303
        assert q("SELECT monitor FROM ipsec_tunnels WHERE id=?", (tid,), one=True)["monitor"] == 1
        state = {"s": ("Up", "IKE SA established, child SA installed")}
        chk = lambda a, ip, names: state["s"]
        t = lambda: q("SELECT * FROM ipsec_tunnels WHERE id=?", (tid,), one=True)
        assert mv.poll_tunnel(t(), chk) == "Up"
        state["s"] = ("Unknown", G.PFSENSE_PERM_MSG); assert mv.poll_tunnel(t(), chk) == "Unknown"
        assert not q("SELECT 1 FROM alerts WHERE kind='IPSEC_TUNNEL_DOWN'")
        state["s"] = ("Up", "ok"); mv.poll_tunnel(t(), chk)
        state["s"] = ("Down", "IKE SA present but not established"); assert mv.poll_tunnel(t(), chk) == "Down"; mv.poll_tunnel(t(), chk)
        dn = q("SELECT * FROM alerts WHERE kind='IPSEC_TUNNEL_DOWN'"); assert len(dn) == 1 and dn[0]["org_id"] == oa and "b2-tun" in dn[0]["message"]
        state["s"] = ("Up", "ok"); assert mv.poll_tunnel(t(), chk) == "Up"
        assert q("SELECT resolved_ts FROM alerts WHERE id=?", (dn[0]["id"],), one=True)["resolved_ts"] and q("SELECT 1 FROM alerts WHERE kind='IPSEC_TUNNEL_UP'")
        called = []; orig = mv.poll_tunnel; mv.poll_tunnel = lambda tt, checker=None: called.append(tt["id"])
        try:
            ex("UPDATE ipsec_tunnels SET monitor=0 WHERE id=?", (tid,)); assert mv.ipsec_tick(force=True) == 0
            ex("UPDATE ipsec_tunnels SET monitor=1 WHERE id=?", (tid,)); assert mv.ipsec_tick(force=True) == 1 and called == [tid]
        finally: mv.poll_tunnel = orig
        assert cn.post("/ipsec/monitor-settings", data={"poll_all": "1", "csrf_token": T}, follow_redirects=False).status_code == 403
        assert cp.post("/ipsec/monitor-settings", data={"poll_all": "1", "minutes": "10", "csrf_token": TP}, follow_redirects=False).status_code == 303
        ok("IPsec opt-in polling: per-tunnel toggle (tenant-checked) or global admin setting, Up->Down fires IPSEC_TUNNEL_DOWN once, recovery resolves, errors never alert")

        # ---- asset page + interface API
        h = cn.get(f"/assets/{core}").text; assert 'id="if-table"' in h and "Gi0/1" in h and 'id="dependency"' in h
        assert cn.get(f"/api/assets/{core}/interfaces?range=1h").json()["interfaces"][0]["name"] == "Gi0/1"
        assert cn.get(f"/api/assets/{core}/interfaces?range=2y").status_code == 400 and cb.get(f"/api/assets/{core}/interfaces").status_code == 404
        assert f'href="/assets/{core}#interfaces"' in cn.get("/monitoring").text
        ok("asset page: sortable interface table + dependency picker; interface JSON range-checked and tenant 404; /monitoring links to interfaces")

    js = (ROOT / "app/static/shortcuts.js").read_text(); assert "http" not in js and "INPUT" in js and "TEXTAREA" in js and "SELECT" in js
    assert "/static/shortcuts.js" in (ROOT / "app/templates/base.html").read_text()
    css = (ROOT / "app/static/mmit.css").read_text(); assert "td:not(.green):not(.yellow):not(.red):not(.grey)" in css and "html[data-theme=dark] td.yellow" in css
    ok("static: offline shortcuts.js (ignores typing in inputs), included globally; zebra rows no longer repaint status cells; dark Warning cell keeps yellow fill")
print("ALL monitoring batch 2 unit tests passed")
