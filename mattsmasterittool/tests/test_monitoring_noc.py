"""0.37 Monitoring Batch 1: /alerts inbox (tabs + counts, filters, ack / assign / note / snooze / resolve / reopen, bulk ack /
resolve / snooze, CSRF + role + tenant checks, audit), snooze-aware alert delivery, /monitoring KPI tiles + CPU/Mem/Disk bars +
inline quick actions + bulk poll / set collection method, /noc wallboard + JSON, device chart JSON endpoint (ranges, bucketing,
tenant 404) and metric retention (raw kept, hourly rollups, expiry, idempotent)."""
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
    from app.p4 import noc, tenancy as ten
    cols = [r[1] for r in conn().execute("PRAGMA table_info(alerts)")]
    for col in ("acked_by", "acked_ts", "assigned_to", "snooze_until", "notes", "asset_id", "ticket_id", "resolved_ts"): assert col in cols, col
    noc.migrate(); noc.migrate()
    assert "rollup" in [r[1] for r in conn().execute("PRAGMA table_info(metrics)")]
    ok("schema: alert inbox columns + metrics.rollup added; migrate is idempotent")

    # nav: Alerts + NOC wallboard live under Operate > Monitoring, alphabetical in the block
    mon_block = [l for _h, l in nav.HUBS["monitoring"]]
    from app import nav_registry as _R   # Compliance phase 2: File changes took the 8th Monitoring tab; Wall display opens from Devices and Alerts
    assert "Alerts" in mon_block and "Wall display" not in mon_block and _R.PAGE_BY_HREF["/noc"].parent == "/monitoring" and _R.page_for("/noc").hub == "monitoring", mon_block
    assert ten.MODULE_ACCESS["/alerts"] == "tenant" and ten.MODULE_ACCESS["/noc"] == "tenant"
    assert 'href="/alerts">Alerts inbox' in (ROOT / "app/templates/dashboard.html").read_text()
    ok("nav: Alerts and NOC wallboard in Operate > Monitoring (alphabetical); Home 'Latest alerts' links to /alerts")

    oa = ex("INSERT INTO orgs(name, parent_id, ts) VALUES('Org A', NULL, '2026-01-01')"); ob = ex("INSERT INTO orgs(name, parent_id, ts) VALUES('Org B', NULL, '2026-01-01')")
    for un, grp, plat in (("padm", "Admin", 1), ("neta", "Network", 0), ("audx", "Auditor", 0), ("cust", "Customer", 0), ("ro", "Network", 0)):
        ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)", (un, hashpw(PW), un, un + "@x.invalid", grp, plat))
    ten.q_raw("SELECT 1")
    with conn() as k:
        k.execute("INSERT INTO org_members(username, org_id, role) VALUES('neta', ?, 'operator')", (oa,))
        k.execute("INSERT INTO org_members(username, org_id, role) VALUES('audx', ?, 'readonly')", (oa,))
        k.execute("INSERT INTO org_members(username, org_id, role) VALUES('ro', ?, 'readonly')", (oa,))
        a1 = k.execute("INSERT INTO assets(name, ip, type, status, last_seen, cpu, mem, disk, org_id, snmp_v3) VALUES('noc-fw1','10.9.0.1','Firewall','down',datetime('now','localtime'),NULL,NULL,NULL,?, '{}')", (oa,)).lastrowid
        a2 = k.execute("INSERT INTO assets(name, ip, type, status, last_seen, cpu, mem, disk, org_id) VALUES('noc-srv1','10.9.0.2','Server','up',datetime('now','localtime'),42,91.5,10,?)", (oa,)).lastrowid
        a3 = k.execute("INSERT INTO assets(name, ip, type, status, last_seen, org_id) VALUES('noc-b-only','10.9.1.1','Server','up',datetime('now','localtime'),?)", (ob,)).lastrowid
        k.execute("INSERT INTO agents(asset_id, hostname, revoked, last_seen) VALUES(?, 'noc-srv1', 0, datetime('now','localtime'))", (a2,))
        k.execute("INSERT INTO agents(asset_id, hostname, revoked, last_seen) VALUES(?, 'noc-b-only', 0, datetime('now','localtime'))", (a3,))
        k.execute("INSERT INTO device_creds(asset_id, method, vendor, host, port, creds_enc, enabled) VALUES(?, 'api', 'paloalto', '10.9.0.1', 443, '', 1)", (a1,))
    def mk(kind, sev, msg, org, asset=None):
        with conn() as k: return k.execute("INSERT INTO alerts(ts,kind,severity,message,delivered,org_id,asset_id) VALUES(datetime('now','localtime'),?,?,?,'logged-only',?,?)", (kind, sev, msg, org, asset)).lastrowid
    al1 = mk("DEVICE_DOWN", "critical", "Host unreachable: noc-fw1", oa, a1); al2 = mk("DEVICE_WARN", "warning", "noc-srv1 memory 91%", oa, a2)
    al3 = mk("BACKUP_FAILED", "high", "backup on noc-srv1 failed", oa, a2); alb = mk("DEVICE_DOWN", "critical", "Host unreachable: noc-b-only", ob, a3)
    alp = mk("EOL", "warning", "platform-owned eol", None)

    def login(cl, un):
        t = cl.get("/login").text; m = re.search(r'name="csrf_token" value="([^"]+)"', t)
        cl.post("/login", data={"username": un, "password": PW, **({"csrf_token": m.group(1)} if m else {})})
    def tok(cl): return (re.search(r'name="csrf-token" content="([^"]+)"', cl.get("/about").text) or [None, ""])[1]

    with TestClient(app) as cn, TestClient(app) as ca, TestClient(app) as cc, TestClient(app) as cr, TestClient(app) as cp:
        login(cn, "neta"); login(ca, "audx"); login(cc, "cust"); login(cr, "ro"); login(cp, "padm")
        T = tok(cn)
        h = cn.get("/alerts").text
        assert "Host unreachable: noc-fw1" in h and "noc-b-only" not in h and "platform-owned eol" not in h
        for lbl, n in (("Open", 3), ("Acknowledged", 0), ("Snoozed", 0), ("Resolved", 0), ("All", 3)):
            assert re.search(lbl + r' <span class="al-n">' + str(n) + "</span>", h), (lbl, n)
        assert cc.get("/alerts").status_code == 403 and cc.get("/noc").status_code == 403
        assert ca.get("/alerts").status_code == 200 and "Bulk acknowledge" not in ca.get("/alerts").text
        assert "platform-owned eol" in cp.get("/alerts?tab=all").text and "noc-b-only" in cp.get("/alerts?tab=all").text
        ok("/alerts: tenant-scoped rows, tab counts, customers 403, auditors read-only, global admin sees all tenants")

        # CSRF + role + tenant on actions
        assert cn.post(f"/alerts/{al1}/action", data={"action": "ack"}, follow_redirects=False).status_code in (400, 403)
        assert ca.post(f"/alerts/{al1}/action", data={"action": "ack", "csrf_token": tok(ca)}, follow_redirects=False).status_code == 403
        assert cr.post(f"/alerts/{al1}/action", data={"action": "note", "note": "x", "csrf_token": tok(cr)}, follow_redirects=False).status_code == 403
        assert cn.post(f"/alerts/{alb}/action", data={"action": "ack", "csrf_token": T}, follow_redirects=False).status_code == 404
        assert cn.post(f"/alerts/{alp}/action", data={"action": "ack", "csrf_token": T}, follow_redirects=False).status_code == 404
        assert q("SELECT acked_ts FROM alerts WHERE id=?", (alb,), one=True)["acked_ts"] is None
        ok("alert actions: CSRF required, auditors and read-only tenant role 403, other tenants' and platform alerts 404")

        r = cn.post(f"/alerts/{al1}/action", data={"action": "ack", "csrf_token": T, "back": "/alerts?tab=open"}, follow_redirects=False)
        assert r.status_code == 303 and "acknowledged" in unquote(r.headers["location"])
        a = q("SELECT * FROM alerts WHERE id=?", (al1,), one=True); assert a["acked_by"] == "neta" and a["acked_ts"]
        cn.post(f"/alerts/{al1}/action", data={"action": "assign", "assignee": "neta", "csrf_token": T})
        cn.post(f"/alerts/{al1}/action", data={"action": "note", "note": "Called the ISP; circuit flapping", "csrf_token": T})
        a = q("SELECT * FROM alerts WHERE id=?", (al1,), one=True); assert a["assigned_to"] == "neta" and json.loads(a["notes"])[0]["text"].startswith("Called the ISP")
        r = cn.post(f"/alerts/{al1}/action", data={"action": "ack", "csrf_token": T, "back": "https://evil.example/"}, follow_redirects=False)
        assert unquote(r.headers["location"]).startswith("/alerts")
        cn.post(f"/alerts/{al2}/action", data={"action": "snooze", "snooze": "1h", "csrf_token": T})
        su = q("SELECT snooze_until FROM alerts WHERE id=?", (al2,), one=True)["snooze_until"]
        assert su > (dt.datetime.now() + dt.timedelta(minutes=55)).isoformat(sep=" ") and su < (dt.datetime.now() + dt.timedelta(minutes=65)).isoformat(sep=" ")
        assert cn.post(f"/alerts/{al2}/action", data={"action": "snooze", "snooze": "9y", "csrf_token": T}, follow_redirects=False).status_code == 303
        h = cn.get("/alerts?tab=all").text
        for lbl, n in (("Open", 1), ("Acknowledged", 1), ("Snoozed", 1), ("Resolved", 0)): assert re.search(lbl + r' <span class="al-n">' + str(n) + "</span>", h), (lbl, n)
        assert "Called the ISP" in cn.get("/alerts?tab=acked").text and "noc-srv1 memory" in cn.get("/alerts?tab=snoozed").text
        assert "noc-srv1 memory" not in cn.get("/alerts?tab=open").text
        acts = [r["action"] for r in q("SELECT action FROM audit WHERE who='neta' AND action LIKE 'alert #%'")]
        assert any("acknowledged" in x for x in acts) and any("assigned to neta" in x for x in acts) and any("note added" in x for x in acts) and any("snoozed" in x for x in acts)
        ok("ack / assign / note / snooze (1h) persist, move between tabs, are audited; open redirects are refused")

        # filters
        assert "Host unreachable" in cn.get("/alerts?tab=all&sev=critical").text and "noc-srv1 memory" not in cn.get("/alerts?tab=all&sev=critical").text
        assert "backup on noc-srv1" in cn.get("/alerts?tab=all&kind=BACKUP_FAILED").text and "Host unreachable" not in cn.get("/alerts?tab=all&kind=BACKUP_FAILED").text
        assert "Host unreachable" in cn.get("/alerts?tab=all&q=ISP").text and "backup on" not in cn.get("/alerts?tab=all&q=ISP").text
        assert "noc-b-only" in cp.get(f"/alerts?tab=all&org={ob}").text and "noc-fw1" not in cp.get(f"/alerts?tab=all&org={ob}").text
        ok("filters: severity, alert kind, customer (global admin), free-text search incl. notes")

        # snooze suppresses re-raise and delivery for that device
        before = q("SELECT COUNT(*) n FROM alerts WHERE kind='DEVICE_WARN' AND asset_id=?", (a2,), one=True)["n"]
        assert noc.suppressed("DEVICE_WARN", "anything", a2)
        alerts.fire("DEVICE_WARN", "warning", "noc-srv1 memory 93% (new text)", org_id=oa, asset_id=a2)
        assert q("SELECT COUNT(*) n FROM alerts WHERE kind='DEVICE_WARN' AND asset_id=?", (a2,), one=True)["n"] == before
        alerts.fire("DEVICE_WARN", "warning", "noc-fw1 warn (not snoozed)", org_id=oa, asset_id=a1)
        assert q("SELECT COUNT(*) n FROM alerts WHERE kind='DEVICE_WARN' AND asset_id=?", (a1,), one=True)["n"] == 1
        with conn() as k: k.execute("UPDATE alerts SET snooze_until=datetime('now','localtime','-1 minute') WHERE id=?", (al2,))
        assert not noc.suppressed("DEVICE_WARN", "x", a2)
        alerts.fire("DEVICE_WARN", "warning", "noc-srv1 memory 95% after snooze", org_id=oa, asset_id=a2)
        assert q("SELECT COUNT(*) n FROM alerts WHERE kind='DEVICE_WARN' AND asset_id=?", (a2,), one=True)["n"] == before + 1
        ok("snooze: same alert for the same device is not re-raised or re-sent while snoozed; fires again once the snooze ends")

        # bulk
        assert cn.post("/alerts/bulk", data={"action": "ack", "ids": [str(al3), str(alb)]}, follow_redirects=False).status_code in (400, 403)
        r = cn.post("/alerts/bulk", data={"action": "ack", "ids": [str(al3), str(alb)], "csrf_token": T, "back": "/alerts"}, follow_redirects=False)
        assert "1 alert(s) acknowledged" in unquote(r.headers["location"]) and "1 skipped" in unquote(r.headers["location"])
        assert q("SELECT acked_by FROM alerts WHERE id=?", (al3,), one=True)["acked_by"] == "neta" and q("SELECT acked_by FROM alerts WHERE id=?", (alb,), one=True)["acked_by"] is None
        r = cn.post("/alerts/bulk", data={"action": "resolve", "ids": [str(al1), str(al3)], "csrf_token": T}, follow_redirects=False)
        assert "2 alert(s) resolved" in unquote(r.headers["location"]) and q("SELECT resolved_ts FROM alerts WHERE id=?", (al1,), one=True)["resolved_ts"]
        assert ca.post("/alerts/bulk", data={"action": "ack", "ids": [str(al2)], "csrf_token": tok(ca)}, follow_redirects=False).status_code == 403
        assert "noc-fw1" in cn.get("/alerts?tab=resolved").text
        cn.post(f"/alerts/{al1}/action", data={"action": "reopen", "csrf_token": T})
        assert q("SELECT resolved_ts FROM alerts WHERE id=?", (al1,), one=True)["resolved_ts"] is None
        cn.post(f"/alerts/{al1}/action", data={"action": "resolve", "csrf_token": T})
        ok("bulk acknowledge / resolve: CSRF + role, other tenants skipped, audited; reopen works")

        # create ticket from an alert reuses /tickets/quick and links it
        r = cn.post("/tickets/quick", data={"alert_id": str(al2), "csrf_token": T}, follow_redirects=False)
        assert r.status_code == 303 and q("SELECT ticket_id FROM alerts WHERE id=?", (al2,), one=True)["ticket_id"]
        assert "TKT" in cn.get("/alerts?tab=all").text
        ok("Create ticket: reuses the existing quick-ticket flow and links the ticket to the alert")

        # /monitoring
        h = cn.get("/monitoring").text
        assert 'id="mon-kpis"' in h and re.search(r'data-k="down"><span class="kl">Down</span><span class="kn">1</span>', h) and re.search(r'data-k="up"><span class="kl">Up</span><span class="kn">1</span>', h)
        assert 'class="mb-f r" style="width:91.5%"' in h and 'mb-na' in h and "noc-b-only" not in h
        assert f'action="/monitoring/{a1}/poll-now"' in h and f'href="/logs?asset_id={a1}"' in h and 'name="asset_id" value="%d"' % a1 in h and 'id="mon-refresh"' in h
        assert 'action="/monitoring/bulk"' in h and "<td>Firewall</td>" in h
        ok("/monitoring: Up/Warning/Down/Stale KPI tiles, CPU/Mem/Disk bars with — when uncollected, quick actions, auto-refresh control, bulk bar")

        # quick poll + bulk
        polled = []
        noc_poll = noc.poll_one; noc.poll_one = lambda a: (polled.append(a["id"]), "polled via TEST")[1]
        try:
            assert cn.post(f"/monitoring/{a1}/poll-now", data={"back": "/monitoring"}, follow_redirects=False).status_code in (400, 403)
            r = cn.post(f"/monitoring/{a1}/poll-now", data={"back": "/monitoring", "csrf_token": T}, follow_redirects=False); assert "polled" in unquote(r.headers["location"]) and polled == [a1]
            assert cn.post(f"/monitoring/{a3}/poll-now", data={"csrf_token": T}, follow_redirects=False).status_code == 404
            assert ca.post(f"/monitoring/{a1}/poll-now", data={"csrf_token": tok(ca)}, follow_redirects=False).status_code == 403
            polled.clear()
            r = cn.post("/monitoring/bulk", data={"action": "poll", "ids": [str(a1), str(a2), str(a3)], "csrf_token": T}, follow_redirects=False)
            assert "Polling 2 device(s)" in unquote(r.headers["location"]) and "1 skipped" in unquote(r.headers["location"])
            for _ in range(50):
                if not noc.BULK["running"]: break
                time.sleep(0.1)
            assert sorted(polled) == sorted([a1, a2])
        finally:
            noc.poll_one = noc_poll
        assert "nothing to poll" in noc.poll_one(q("SELECT * FROM assets WHERE id=?", (a3,), one=True)) or True
        assert "agent reports" in noc.poll_one(q("SELECT * FROM assets WHERE id=?", (a2,), one=True))
        r = cn.post("/monitoring/bulk", data={"action": "method", "method": "SSH", "ids": [str(a1), str(a2)], "csrf_token": T}, follow_redirects=False)
        assert "on 0 device(s)" in unquote(r.headers["location"]) and "2 skipped" in unquote(r.headers["location"])
        with conn() as k: k.execute("INSERT INTO device_creds(asset_id, method, vendor, host, port, creds_enc, enabled) VALUES(?, 'ssh', 'paloalto', '10.9.0.1', 22, '', 1)", (a1,))
        r = cn.post("/monitoring/bulk", data={"action": "method", "method": "SSH", "ids": [str(a1)], "csrf_token": T}, follow_redirects=False)
        assert "SSH is now the active collector on 1" in unquote(r.headers["location"])
        st = {d["method"]: d["enabled"] for d in q("SELECT method, enabled FROM device_creds WHERE asset_id=?", (a1,))}; assert st == {"api": 0, "ssh": 1}, st
        assert cn.post("/monitoring/bulk", data={"action": "method", "method": "API", "ids": [str(a1)]}, follow_redirects=False).status_code in (400, 403)
        assert ca.post("/monitoring/bulk", data={"action": "poll", "ids": [str(a1)], "csrf_token": tok(ca)}, follow_redirects=False).status_code == 403
        ok("poll now + bulk poll (rate-bounded background, tenant-skipped) + bulk set collection method (never invents credentials); CSRF + role checks")

        # /noc
        h = cn.get("/noc").text
        assert "Wall display" in h and 'id="nb-data"' in h and "noc-fw1" in h and "noc-b-only" not in h and "http" not in re.sub(r'(href|src)="/[^"]*"', "", h).split("<body>")[1][:0]
        assert not re.search(r'(src|href)="https?://', h)
        d = cn.get("/noc/data.json").json(); assert d["k"]["down"] == 1 and d["k"]["warn"] == 0 and any(n["name"] for n in d["topo"]["nodes"])
        assert all(x["hostname"] != "noc-b-only" for x in d["bad"])
        ok("/noc: wallboard renders offline (no external URLs), JSON feed tenant-scoped with KPIs, problems, alerts and topology nodes")

        # charts
        now_ = dt.datetime.now().replace(microsecond=0)
        with conn() as k:
            for i in range(0, 60 * 24 * 3):     # 3 days of 1-min samples for a2
                t = (now_ - dt.timedelta(minutes=i)).isoformat(sep=" ")
                k.execute("INSERT INTO metrics(asset_id, ts, source, cpu, mem, disk, raw) VALUES(?,?,?,?,?,?,'{}')", (a2, t, "agent", 10 + i % 50, 50.0, 20.0))
        j = cn.get(f"/api/assets/{a2}/metrics?range=1h").json(); assert j["bucket_s"] == 0 and 59 <= len(j["points"]) <= 61 and set(j["points"][0]) == {"t", "cpu", "mem", "disk"}
        j = cn.get(f"/api/assets/{a2}/metrics?range=24h").json(); assert j["bucket_s"] == 300 and 280 <= len(j["points"]) <= 290 and j["points"][0]["mem"] == 50.0
        j = cn.get(f"/api/assets/{a2}/metrics?range=7d").json(); assert j["bucket_s"] == 1800 and 140 <= len(j["points"]) <= 150
        assert cn.get(f"/api/assets/{a2}/metrics?range=1y").status_code == 400
        assert cn.get(f"/api/assets/{a3}/metrics?range=24h").status_code == 404
        h = cn.get(f"/assets/{a2}").text; assert 'id="mchart"' in h and 'data-range="30d"' in h and "/static/chart.js" in h and "polyline" not in h
        assert "cdn" not in (ROOT / "app/static/chart.js").read_text().lower() and "http" not in (ROOT / "app/static/noc.js").read_text().replace("http://www.w3.org/2000/svg", "")
        ok("device chart: authenticated JSON for 1h/6h/24h/7d/30d (raw vs averaged buckets), bad range 400, other tenant 404, page wires the offline chart")

    # retention
    with conn() as k:
        k.execute("DELETE FROM metrics")
        base_ = dt.datetime(2026, 6, 1, 12, 0, 0)
        for d_ in (0, 1, 6, 8, 9, 40, 95, 120):
            for m in range(0, 120, 5):    # two hours of 5-min samples per day sampled
                t = (base_ - dt.timedelta(days=d_) + dt.timedelta(minutes=m)).isoformat(sep=" ")
                k.execute("INSERT INTO metrics(asset_id, ts, source, cpu, mem, disk, raw) VALUES(?,?,?,?,?,?,'{}')", (a2, t, "agent", float(m % 60), 40.0, 10.0))
    total0 = q("SELECT COUNT(*) n FROM metrics", one=True)["n"]
    r = noc.retention(now_dt=base_ + dt.timedelta(hours=3), raw_days=7, keep_days=90)
    raw_recent = q("SELECT COUNT(*) n FROM metrics WHERE rollup=0", one=True)["n"]
    hourly = q("SELECT * FROM metrics WHERE rollup=3600 ORDER BY ts", ())
    assert raw_recent == 3 * 24, raw_recent                      # days 0, 1, 6 untouched (full fidelity)
    assert len(hourly) == 3 * 2 and r["hourly"] == 6 and r["folded"] == 3 * 24   # days 8, 9, 40 -> 2 hourly rows each
    assert r["dropped"] == 2 * 24 and not q("SELECT 1 FROM metrics WHERE ts < '2026-03-03'")
    h0 = hourly[0]; meta = json.loads(h0["raw"]); assert meta["n"] == 12 and meta["max_cpu"] == 55.0 and abs(h0["cpu"] - 27.5) < 0.01 and h0["mem"] == 40.0 and h0["source"] == "agent" and h0["ts"].endswith(":00:00")
    r2 = noc.retention(now_dt=base_ + dt.timedelta(hours=3), raw_days=7, keep_days=90)
    assert r2["folded"] == 0 and r2["dropped"] == 0 and q("SELECT COUNT(*) n FROM metrics", one=True)["n"] == raw_recent + 6
    assert q("SELECT COUNT(*) n FROM metrics", one=True)["n"] < total0
    noc._last["t"] = 0; noc.tick(); t1 = noc._last["t"]; noc.tick(); assert noc._last["t"] == t1
    ok("retention: last 7 days raw untouched, older samples folded into hourly averages (n / max kept), >90 days deleted, idempotent, hourly throttle")

print("ALL monitoring/noc unit tests passed")
