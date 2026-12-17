"""Enterprise UX & QoL pack: workspace preference + pinned favorites (SQLite, CSRF), Ctrl-K live search RBAC / tenant isolation, jobs &
notifications drawer, credential vault Test All (never leaks secrets), config drift -> change linking, 1-click evidence packs, global admin
"View as role" (non-admin 403, read-only guard), CSRF, migration idempotence. Run: python tests/test_enterprise_qol.py (or pytest)."""
import os, sys, tempfile, re, pathlib, io, json, zipfile, hashlib, socket
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = pathlib.Path(__file__).resolve().parent.parent; sys.path.insert(0, str(ROOT))
from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, hashpw, q, conn
from app import nav
def ok(m): print("PASS", m)
PW = "Pw-12345678!x"; SECRET = "Zq9-UltraSecret-Value-4471!"

def test_enterprise_qol():
  with TestClient(app, raise_server_exceptions=True):
    from app.p4 import qol
    import app.main as _M, app.p4 as _p4   # earlier pytest modules may rebuild template globals: re-register every module's Jinja helpers
    for _m in _p4.mods(): _M.T.env.globals.update(getattr(_m, "JINJA", {}))
    qol.migrate(); qol.migrate()
    tabs = {r[0] for r in conn().execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert {"ui_prefs", "activity_jobs"} <= tabs; ok("migrations idempotent (run twice): ui_prefs + activity_jobs")
    assert [l for _k, l in nav.WORKSPACES] == ["All Tools", "Business", "Helpdesk / ITSM", "ISSO / Compliance", "NOC / Network", "People / HR"]
    for hub in nav.HUBS.values(): assert len(hub) <= 8 and len({h for h, _l in hub}) == len(hub)
    ok("workspace presets: All Tools first then alphabetical; hub tabs in task order (B-70 registry), <= 8, no duplicates")
    oa = ex("INSERT INTO orgs(name, parent_id, ts) VALUES('QE Org A', NULL, '2026-01-01')"); ob = ex("INSERT INTO orgs(name, parent_id, ts) VALUES('QE Org B', NULL, '2026-01-01')")
    for un, grp, plat in (("qe_padm", "Admin", 1), ("qe_neta", "Network", 0), ("qe_netb", "Network", 0), ("qe_hd", "Help Desk", 0), ("qe_cust", "Customer", 0), ("qe_custb", "Customer", 0)):
        ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)", (un, hashpw(PW), un, un + "@x.invalid", grp, plat))
    with conn() as k:
        for un, o, role in (("qe_neta", oa, "operator"), ("qe_netb", ob, "operator"), ("qe_hd", oa, "operator"), ("qe_cust", oa, "readonly"), ("qe_custb", ob, "readonly")):
            k.execute("INSERT INTO org_members(username, org_id, role) VALUES(?,?,?)", (un, o, role))
        aA = k.execute("INSERT INTO assets(name, ip, type, status, org_id) VALUES('qolx-core-a','10.61.0.1','Router','up',?)", (oa,)).lastrowid
        aB = k.execute("INSERT INTO assets(name, ip, type, status, org_id) VALUES('qolx-core-b','10.62.0.1','Router','up',?)", (ob,)).lastrowid
    def login(cl, un):
        tx = cl.get("/login").text; m = re.search(r'name="csrf_token" value="([^"]+)"', tx)
        cl.post("/login", data={"username": un, "password": PW, **({"csrf_token": m.group(1)} if m else {})})
    def tok(cl): return (re.search(r'name="csrf-token" content="([^"]+)"', cl.get("/about").text) or [None, ""])[1]
    with TestClient(app) as ca, TestClient(app) as cn, TestClient(app) as cb, TestClient(app) as ch, TestClient(app) as cc, TestClient(app) as ccb:
        for cl, un in ((ca, "qe_padm"), (cn, "qe_neta"), (cb, "qe_netb"), (ch, "qe_hd"), (cc, "qe_cust"), (ccb, "qe_custb")): login(cl, un)
        TA, TN, TB, TH, TC, TCB = (tok(x) for x in (ca, cn, cb, ch, cc, ccb))
        J = lambda t: {"X-CSRF-Token": t, "Content-Type": "application/json"}
        # ---- workspaces
        adm = ca.get("/tickets").text; side = adm[adm.index('<aside class="side'):adm.index("</aside>")]
        assert "ws-off" not in side and 'id="ws-sel"' not in side and 'href="/admin/users"' in side; ok("B-70: no workspace picker; global admin sees every section")
        net = cn.get("/tickets").text; side = net[net.index('<aside class="side'):net.index("</aside>")]
        assert "ws-off" not in side and 'href="/tickets" class="on"' in side and 'href="/admin/users"' not in side
        hd = ch.get("/tickets").text; side = hd[hd.index('<aside class="side'):hd.index("</aside>")]; assert 'href="/netcfg"' not in side
        ok("role-built sidebar: Network and Help Desk see their own hubs (no hidden-link workspaces)")
        n0 = q("SELECT COUNT(*) n FROM ui_prefs", one=True)["n"]
        r = cn.post("/api/ui/workspace", json={"workspace": "all"}, headers={"X-CSRF-Token": "forged"}); assert r.status_code >= 400 and q("SELECT COUNT(*) n FROM ui_prefs", one=True)["n"] == n0
        assert cn.post("/api/ui/workspace", json={"workspace": "nope"}, headers=J(TN)).status_code == 400
        assert cn.post("/api/ui/workspace", json={"workspace": "isso"}, headers=J(TN)).json()["workspace"] == "isso"
        assert cn.post("/api/ui/workspace", data={"workspace": "noc", "back": "/kb", "csrf_token": TN}, follow_redirects=False).headers["location"] == "/kb"
        ok("workspace preference: CSRF required, validated, persisted per user (JSON + form)")
        # ---- pins
        assert cn.post("/api/ui/pins", json={"href": "/netcfg", "pinned": True}, headers={"X-CSRF-Token": "forged"}).status_code >= 400 and not qol.pins({"username": "qe_neta", **dict(q("SELECT * FROM users WHERE username='qe_neta'", one=True)), "group_list": ["Network"]})
        r = cn.post("/api/ui/pins", json={"href": "/netcfg", "pinned": True}, headers=J(TN)); assert r.status_code == 200 and [p["h"] for p in r.json()["pins"]] == ["/netcfg"]
        assert cn.post("/api/ui/pins", json={"href": "/settings", "pinned": True}, headers=J(TN)).status_code == 400
        t = cn.get("/tickets").text; assert re.search(r'<div id="pinned" class="items pinned"><span class="subh">Pinned</span><a href="/netcfg"', t)
        assert cn.post("/api/ui/pins", json={"href": "/netcfg", "pinned": False}, headers=J(TN)).json()["pins"] == []
        assert q("SELECT COUNT(*) n FROM audit WHERE who='qe_neta' AND action LIKE 'ui pinned%'", one=True)["n"] == 1
        ok("pinned favorites: CSRF required, only pages in the user's menu, persisted server-side, rendered in the sidebar, audited")
        # ---- hub tabs
        t = ca.get("/alerts").text; assert '<nav class="hubtabs' in t and 'href="/monitoring/thresholds"' in t[t.index("hubtabs"):t.index("hubtabs") + 900]
        t = ca.get("/problems").text; hub = t[t.index('class="hubtabs'):t.index("</nav>", t.index('class="hubtabs'))]
        assert 'href="/problems" class="on"' in hub and all(h in hub for h in ("/mir",))
        t = ca.get("/changes").text; hub = t[t.index('class="hubtabs'):t.index("</nav>", t.index('class="hubtabs'))]
        assert 'href="/changes" class="on"' in hub and all(h in hub for h in ("/calendar", "/change/cab"))
        ok("hub tab bars from the B-70 registry on Monitoring, Incidents & problems and Changes (current tab marked)")
        # ---- records
        tA = ex("INSERT INTO tickets(title,requester,group_name,priority,status,created,org_id) VALUES('qolx printer jam A','qe_cust','Help Desk','P3','New',datetime('now'),?)", (oa,))
        tA2 = ex("INSERT INTO tickets(title,requester,group_name,priority,status,created,org_id) VALUES('qolx other requester A','someone','Help Desk','P3','New',datetime('now'),?)", (oa,))
        tB = ex("INSERT INTO tickets(title,requester,group_name,priority,status,created,org_id) VALUES('qolx printer jam B','qe_custb','Help Desk','P3','New',datetime('now'),?)", (ob,))
        kA = q("SELECT ticket_key FROM tickets WHERE id=?", (tA,), one=True)["ticket_key"]
        ex("INSERT INTO kb_articles(title,kind,body,status,created,updated,who,org_id,audience) VALUES('qolx self help','Article','x','Published',datetime('now'),datetime('now'),'qe_padm',?,'Self-Service')", (oa,))
        ex("INSERT INTO kb_articles(title,kind,body,status,created,updated,who,org_id,audience) VALUES('qolx internal runbook','Runbook','x','Published',datetime('now'),datetime('now'),'qe_padm',?,'Internal')", (oa,))
        cA = ex("INSERT INTO changes(title,requester,status,change_type,risk,org_id) VALUES('qolx core upgrade A','qe_padm','Approved','Normal','Low',?)", (oa,))
        cB = ex("INSERT INTO changes(title,requester,status,change_type,risk,org_id) VALUES('qolx core upgrade B','qe_padm','Approved','Normal','Low',?)", (ob,))
        cD = ex("INSERT INTO changes(title,requester,status,change_type,risk,org_id) VALUES('qolx draft A','qe_padm','Draft','Normal','Low',?)", (oa,))
        ckA = q("SELECT change_key FROM changes WHERE id=?", (cA,), one=True)["change_key"]
        ex("INSERT INTO problems(title, status, who, org_id) VALUES('qolx recurring jam A','New','qe_padm',?)", (oa,)); ex("INSERT INTO problems(title, status, who, org_id) VALUES('qolx recurring jam B','New','qe_padm',?)", (ob,))
        ex("INSERT INTO services(name, status, org_id) VALUES('qolx Printing A','Operational',?)", (oa,)); ex("INSERT INTO services(name, status, org_id) VALUES('qolx Printing B','Operational',?)", (ob,))
        S = lambda cl, s: cl.get("/api/search/quick", params={"q": s}).json()["results"]
        rn = S(cn, "qolx"); titles = " | ".join(x["title"] for x in rn); types = {x["type"] for x in rn}
        assert {"Asset", "Ticket", "Change", "Problem", "Service", "KB article"} <= types and " B" not in titles.replace("qolx-core-b", "") and "qolx-core-b" not in titles, titles
        assert "core-a" in titles and "internal runbook" in titles
        rb = " | ".join(x["title"] for x in S(cb, "qolx")); assert "qolx-core-b" in rb and "core-a" not in rb and "jam A" not in rb and "internal runbook" not in rb
        assert any(kA in x["title"] for x in S(cn, kA)) and any(ckA in x["title"] for x in S(cn, ckA)) and S(cn, "q") == []
        rc = S(cc, "qolx"); assert {x["type"] for x in rc} == {"Ticket", "KB article"} and {x["title"].split(" ", 1)[1] for x in rc if x["type"] == "Ticket"} == {"qolx printer jam A"}
        assert [x["title"] for x in rc if x["type"] == "KB article"] == ["qolx self help"] and all(x["href"].startswith("/portal/") for x in rc)
        assert S(ccb, "qolx self") == [] and len(S(ca, "qolx printer")) == 2
        ok("Ctrl-K live search: assets / INC / CHG / PRB / services / KB; tenant-isolated; customers only their own tickets + Self-Service KB (no Internal KB, no assets)")
        # ---- drawer
        ex("INSERT INTO change_approvals(change_id, step, group_name, decision) VALUES(?,1,'Network','Pending')", (cA,))
        ex("INSERT INTO activity_jobs(kind,title,status,started,who,org_id) VALUES('Bulk poll','poll 4 devices','Running',datetime('now','localtime'),'qe_padm',NULL)")
        dn = cn.get("/api/activity/drawer").json(); assert {"jobs", "approvals", "notifications", "unread", "badge"} <= set(dn)
        assert any("qolx core upgrade A" in a["title"] for a in dn["approvals"]) and not any("poll 4" in j["title"] for j in dn["jobs"])
        da = ca.get("/api/activity/drawer").json(); assert any(j["title"] == "poll 4 devices" and j["running"] for j in da["jobs"]) and da["pending"] >= 1
        assert cn.post("/api/activity/seen", headers={"X-CSRF-Token": "forged"}).status_code >= 400
        assert cn.post("/api/activity/seen", headers={"X-CSRF-Token": TN}).json()["ok"] and qol.pref("qe_neta", "drawer_seen")
        assert cc.get("/api/activity/drawer").json()["approvals"] == []
        ok("jobs & notifications drawer: pending approvals for my group, jobs scoped (other users' global jobs hidden), mark-seen CSRF-protected")
        # ---- Test All
        from app import scanner
        scanner.cred_save("qolx-ssh", "ssh_password", "svc", SECRET, 22, 0, "", "qe_padm", None, org_id=oa)
        scanner.cred_save("qolx-nouser", "ssh_password", "", SECRET, None, 0, "", "qe_padm", None, org_id=oa)
        s0 = socket.socket(); s0.bind(("127.0.0.1", 0)); dead = s0.getsockname()[1]; s0.close()
        lsn = socket.socket(); lsn.bind(("127.0.0.1", 0)); lsn.listen(4); live = lsn.getsockname()[1]
        from app.cloud import enc
        ex("INSERT INTO device_creds(asset_id, method, vendor, host, port, creds_enc, enabled) VALUES(?,?,?,?,?,?,1)", (aA, "ssh", "cisco", "127.0.0.1", dead, enc({"username": "ro", "password": SECRET})))
        ex("INSERT INTO device_creds(asset_id, method, vendor, host, port, creds_enc, enabled) VALUES(?,?,?,?,?,?,1)", (aA, "api", "paloalto", "127.0.0.1", live, enc({"api_key": SECRET})))
        assert cn.post("/vault/test-all", headers={"X-CSRF-Token": "forged"}).status_code >= 400
        r = cn.post("/vault/test-all", headers={"X-CSRF-Token": TN, "Accept": "application/json"}); j = r.json(); lsn.close()
        assert SECRET not in r.text and "svc" not in json.dumps([x["detail"] for x in j["results"]])
        st = {x["name"]: x["status"] for x in j["results"]}
        assert st["qolx-ssh"] == "Warn" and st["qolx-nouser"] == "Warn" and any(v == "Fail" for k, v in st.items() if "(ssh)" in k) and any(v == "Pass" for k, v in st.items() if "(api)" in k), st
        h = cn.post("/vault/test-all", data={"csrf_token": TN}); assert h.status_code == 200 and 'id="health-results"' in h.text and SECRET not in h.text
        assert "qolx" not in json.dumps(cb.post("/vault/test-all", headers={"X-CSRF-Token": TB, "Accept": "application/json"}).json())
        assert cc.post("/vault/test-all", data={"csrf_token": TC}).status_code == 403 and ch.post("/vault/test-all", data={"csrf_token": TH}).status_code == 403
        assert not q("SELECT COUNT(*) n FROM audit WHERE action LIKE ?", (f"%{SECRET}%",), one=True)["n"] and q("SELECT COUNT(*) n FROM activity_jobs WHERE kind='Credential health'", one=True)["n"] == 3
        ok("credential Test All: Pass/Warn/Fail badges, TCP reachability for connectors, CSRF + RBAC, tenant-scoped, secrets never returned or logged")
        # ---- drift -> change
        with conn() as k:
            v1 = k.execute("INSERT INTO cfg_versions(asset_id, ts, body, baseline) VALUES(?, datetime('now'), 'hostname a\ninterface x', 1)", (aA,)).lastrowid
            v2 = k.execute("INSERT INTO cfg_versions(asset_id, ts, body, baseline) VALUES(?, datetime('now'), 'hostname a\ninterface y', 0)", (aA,)).lastrowid
            did = k.execute("INSERT INTO cfg_drift(asset_id, version_id, baseline_id, ts, added, removed, status) VALUES(?,?,?,datetime('now'),1,1,'Open')", (aA, v2, v1)).lastrowid
        t = cn.get(f"/netcfg/{aA}/diff?a={v1}&b={v2}").text; assert 'id="drift-panel"' in t and "Link to Change (CHG)" in t and ckA in t
        r = cn.post(f"/netcfg/drift/{did}/link-change", data={"change": "CHG-0", "csrf_token": TN}, follow_redirects=False); assert "not+found" in r.headers["location"].lower() or "not%20found" in r.headers["location"].lower()
        dk = q("SELECT change_key FROM changes WHERE id=?", (cD,), one=True)["change_key"]
        cn.post(f"/netcfg/drift/{did}/link-change", data={"change": dk, "csrf_token": TN}); assert q("SELECT status FROM cfg_drift WHERE id=?", (did,), one=True)["status"] == "Open"
        assert cb.post(f"/netcfg/drift/{did}/link-change", data={"change": ckA, "csrf_token": TB}).status_code in (403, 404)
        assert cn.post(f"/netcfg/drift/{did}/link-change", data={"change": ckA, "csrf_token": "forged"}, headers={"X-CSRF-Token": "forged"}).status_code >= 400 and q("SELECT status FROM cfg_drift WHERE id=?", (did,), one=True)["status"] == "Open"
        cn.post(f"/netcfg/drift/{did}/unauthorized", data={"csrf_token": TN}); assert q("SELECT status FROM cfg_drift WHERE id=?", (did,), one=True)["status"] == "Unauthorized"
        r = cn.post(f"/netcfg/drift/{did}/link-change", data={"change": ckA, "note": "planned upgrade", "csrf_token": TN}, follow_redirects=False); assert r.status_code == 303
        d = q("SELECT * FROM cfg_drift WHERE id=?", (did,), one=True); assert d["status"] == "Authorized" and d["change_id"] == cA
        assert q("SELECT COUNT(*) n FROM change_items WHERE change_id=? AND kind='asset' AND ref_id=?", (cA, aA), one=True)["n"] == 1
        assert q("SELECT COUNT(*) n FROM itsm_events WHERE kind='change' AND ref_id=? AND field='config_drift'", (cA,), one=True)["n"] == 1
        assert q("SELECT COUNT(*) n FROM audit WHERE action LIKE ?", (f"config drift #{did}%",), one=True)["n"] == 2
        ok("config drift -> change: only approved changes authorize drift, other tenant denied, CSRF, flag unauthorized, change_items + timeline + audit")
        # ---- evidence pack
        ex("INSERT INTO esign(ts,signer,signer_name,kind,ref,decision,meaning,comment,obj_hash,prev_hash,hash,sig) VALUES(datetime('now'),'qe_padm','P Adm','change',?, 'Approved','approval','ok','h0','h1','h2','s')", (str(cA),))
        r = cn.get(f"/changes/{cA}/evidence-pack"); assert r.status_code == 200 and r.headers["content-type"] == "application/zip"
        z = zipfile.ZipFile(io.BytesIO(r.content)); assert sorted(z.namelist()) == ["evidence.html", "manifest.json", "record.json"]
        m = json.loads(z.read("manifest.json")); assert all(hashlib.sha256(z.read(n)).hexdigest() == m["files"][n]["sha256"] for n in ("evidence.html", "record.json"))
        hx = z.read("evidence.html").decode(); assert ckA in hx and "CAB approvals" in hx and "E-signatures" in hx and "Config drift tied to this change" in hx and "qolx-core-a" in hx and "<script" not in hx and "http" not in hx.lower().replace("ttp-equiv", "")
        r = cn.get(f"/tickets/{tA}/evidence-pack"); z = zipfile.ZipFile(io.BytesIO(r.content)); hx = z.read("evidence.html").decode(); assert kA in hx and "Immutable timeline" in hx and "SLA" in hx
        assert cb.get(f"/changes/{cA}/evidence-pack").status_code == 404 and cc.get(f"/tickets/{tA}/evidence-pack").status_code == 403
        assert 'id="evpack-btn"' in cn.get(f"/changes/{cA}").text and 'id="evpack-btn"' in cn.get(f"/tickets/{tA}").text
        assert q("SELECT COUNT(*) n FROM audit WHERE action LIKE 'evidence pack exported%'", one=True)["n"] == 2
        ok("1-click evidence pack (CHG + INC): ZIP with self-contained HTML, JSON, SHA-256 manifest; approvals, e-signatures, timeline, links; tenancy + RBAC; audited")
        # ---- view as role
        assert cn.post("/preview/start", data={"role": "pm", "csrf_token": TN}).status_code == 403
        assert ca.post("/preview/start", data={"role": "network", "csrf_token": "forged"}, headers={"X-CSRF-Token": "forged"}).status_code >= 400
        assert ca.post("/preview/start", data={"role": "root", "csrf_token": TA}).status_code == 400
        r = ca.post("/preview/start", data={"role": "network", "csrf_token": TA}, follow_redirects=False); assert r.status_code == 303
        t = ca.get("/tickets").text; assert "Previewing UI as <b>Network</b>" in t and "Exit Preview" in t and 'action="/preview/start"' not in t
        assert ca.get("/settings").status_code == 403 and ca.get("/orgs").status_code in (200, 403)
        assert ca.post("/api/ui/workspace", json={"workspace": "all"}, headers=J(TA)).status_code == 403 and ca.post(f"/netcfg/drift/{did}/unauthorized", data={"csrf_token": TA}).status_code == 403
        assert q("SELECT status FROM cfg_drift WHERE id=?", (did,), one=True)["status"] == "Authorized"
        ca.post("/preview/exit", data={"csrf_token": TA}); assert "Previewing UI" not in ca.get("/tickets").text and ca.get("/settings").status_code == 200
        ca.post("/preview/start", data={"role": "customer", "csrf_token": TA}); assert ca.get("/assets").status_code == 403 and "Previewing UI as <b>Customer</b>" in ca.get("/portal").text
        assert ca.post("/preview/exit", data={"csrf_token": TA}, follow_redirects=False).status_code == 303 and ca.get("/assets").status_code == 200
        assert q("SELECT COUNT(*) n FROM audit WHERE who='qe_padm' AND action LIKE 'started read-only UI preview%'", one=True)["n"] == 2
        ok("View as role: global admin only (non-admin 403), CSRF, privilege-lowering preview with banner, mutations blocked, exit restores, audited")
  print("ALL ENTERPRISE QOL UNIT PASS")

if __name__ == "__main__": test_enterprise_qol()
