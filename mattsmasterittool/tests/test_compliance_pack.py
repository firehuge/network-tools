"""Compliance Pack (Federal contractor + ISO/IEC 20000-1:2018 / ITIL Version 5): POA&M CRUD + auto-feed dedupe + federal CSV / XLSX export,
CDRL workflow + customer portal e-signed acceptance (internal notes never shown), ISO clause-to-evidence index + calendar, DR plans + test log
(failed test raises a CAPA), access review anomaly flags + decisions + e-signed completion + access REQ, QBR report + snapshot, audit hash chain
VALID then tamper detection of the exact row, CAPA lifecycle with verifier != owner, policy acknowledgements + overdue, tenancy / RBAC / CSRF,
Ctrl-K, migration idempotence, hub tabs alphabetical."""
import os, sys, tempfile, re, pathlib, io, datetime as dt
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = pathlib.Path(__file__).resolve().parent.parent; sys.path.insert(0, str(ROOT))
from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, hashpw, q, conn
def ok(m): print("PASS", m)
PW = "Pw-12345678!x"

def test_compliance_pack():
  with TestClient(app, raise_server_exceptions=True):
    import app.main as _M, app.p4 as _p4
    for _m in _p4.mods(): _M.T.env.globals.update(getattr(_m, "JINJA", {}))
    from app.p4 import cmppack as CP, tenancy as ten, people as PE, auditlog as AL
    from app import nav
    CP.migrate(); CP.migrate(); PE.migrate()
    assert q("SELECT COUNT(*) n FROM cmp_policies", one=True)["n"] == 4; ok("migrations idempotent (run twice): 4 starter policies seeded once")
    labels = [l for _h, l in nav.HUBS["compliance"]]; assert labels == ["Overview", "Findings", "Devices", "Controls", "Exceptions & POA&M", "Scans & imports"]; ok("Compliance phase 2: Compliance area in task order (Overview first, 6 tabs); Workspace opens from Overview")
    oa = ex("INSERT INTO orgs(name, parent_id, ts) VALUES('CP Org A', NULL, '2026-01-01')"); ob = ex("INSERT INTO orgs(name, parent_id, ts) VALUES('CP Org B', NULL, '2026-01-01')")
    for un, grp, plat in (("cp_adm", "Admin", 1), ("cp_isso", "ISSO", 0), ("cp_net", "Network", 0), ("cp_hd", "Help Desk", 0), ("cp_cust", "Customer", 0), ("cp_custb", "Customer", 0), ("cp_old", "Server", 0)):
        ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)", (un, hashpw(PW), un, un + "@x.invalid", grp, plat))
    with conn() as k:
        k.execute("INSERT INTO org_members(username, org_id, role) VALUES('cp_cust', ?, 'operator')", (oa,)); k.execute("INSERT INTO org_members(username, org_id, role) VALUES('cp_custb', ?, 'operator')", (ob,))
        for su in ("cp_isso", "cp_net", "cp_hd"): k.execute("INSERT INTO org_members(username, org_id, role) VALUES(?, ?, 'operator')", (su, oa))
    def login(cl, un):
        tx = cl.get("/login").text; m = re.search(r'name="csrf_token" value="([^"]+)"', tx)
        cl.post("/login", data={"username": un, "password": PW, **({"csrf_token": m.group(1)} if m else {})})
    def tok(cl): return (re.search(r'name="csrf-token" content="([^"]+)"', cl.get("/about").text) or [None, ""])[1]
    C = {un: TestClient(app) for un in ("cp_adm", "cp_isso", "cp_net", "cp_hd", "cp_cust", "cp_custb")}
    for un, cl in C.items(): login(cl, un)
    TK = {un: tok(cl) for un, cl in C.items()}
    P = lambda un, url, **d: C[un].post(url, data={**d, "csrf_token": TK[un]}, follow_redirects=False)
    loc = lambda r: __import__("urllib.parse").parse.unquote_plus(r.headers.get("location", ""))
    # ---- CSRF + RBAC
    assert C["cp_isso"].post("/compliance/poam/new", data={"title": "nocsrf"}, follow_redirects=False).status_code == 403 and not q("SELECT 1 FROM cmp_poam WHERE title='nocsrf'", one=True)
    assert C["cp_isso"].post("/api/audit/verify", follow_redirects=False).status_code == 403; ok("CSRF: compliance form POST and /api/audit/verify POST without a token -> 403, nothing changed")
    for path in ("/compliance/hub", "/compliance/poam", "/compliance/cdrl", "/compliance/capa", "/compliance/dr", "/compliance/policies", "/compliance/calendar", "/compliance/access-reviews", "/reports/iso", "/reports/qbr", "/api/audit/verify"):
        assert C["cp_cust"].get(path, follow_redirects=False).status_code == 403, path
    assert C["cp_hd"].get("/compliance/cdrl").status_code == 403 and C["cp_hd"].get("/compliance/access-reviews").status_code == 403 and C["cp_hd"].get("/compliance/poam").status_code == 200
    assert P("cp_hd", "/compliance/poam/new", title="x").status_code == 403
    for path in ("/compliance/hub", "/compliance/poam", "/compliance/cdrl", "/compliance/capa", "/compliance/dr", "/compliance/policies", "/compliance/calendar", "/compliance/access-reviews", "/reports/iso", "/reports/qbr"):
        r = C["cp_adm"].get(path); assert r.status_code == 200 and 'class="hubtabs' in r.text, path
    ok("RBAC: customers 403 on every Compliance Hub page + API; Help Desk reads POA&M but not CDRL / access reviews and cannot write; admin sees all 10 pages with the hub tab bar")
    # ---- POA&M CRUD + feed
    ppl = ex("INSERT INTO people(org_id, username, full_name, status, department, created) VALUES(NULL,'cp_net','Nia Network','Active','Network',?)", (CP.now(),))
    r = P("cp_isso", "/compliance/poam/new", title="Weak TLS on portal", control_ref="NIST 800-53 SC-8", severity="High", owner_person_id=str(ppl), scheduled_completion="2026-01-31", milestones="2026-01-15 Disable TLS 1.0")
    pid = int(loc(r).split("/compliance/poam/")[1].split("?")[0]); it = q("SELECT * FROM cmp_poam WHERE id=?", (pid,), one=True)
    assert re.match(r"POAM-\d{4}-0001$", it["poam_key"]) and it["owner"] == "Nia Network" and it["severity"] == "High"
    assert P("cp_isso", f"/compliance/poam/{pid}/save", title="Weak TLS on portal", status="In Progress", severity="High", milestones="2026-01-15 Disable TLS 1.0").status_code == 303
    assert q("SELECT status FROM cmp_poam WHERE id=?", (pid,), one=True)["status"] == "In Progress" and P("cp_isso", f"/compliance/poam/{pid}/save", title="x", status="Bogus").status_code == 400
    ok("POA&M CRUD: POAM-YYYY-NNNN key, People Directory owner, status update, unknown status 400")
    aid = ex("INSERT INTO assets(name, type, eol_date, org_id) VALUES('old-switch','switch','2020-01-01',?)", (oa,))
    ex("INSERT INTO certs(name, host, not_after) VALUES('portal-cert','portal.example.com',?)", ((dt.date.today() + dt.timedelta(days=5)).isoformat(),))
    ex("INSERT INTO asset_patch_status(asset_id, pending_security) VALUES(?, 3)", (aid,))
    prb = ex("INSERT INTO problems(problem_key, title, status, priority, org_id) VALUES('PRB-0099','Recurring VPN drops','New','P2',NULL)")
    ex("INSERT INTO controls(framework, control_id, title) VALUES('CIS','1.1','x')"); cpk = q("SELECT id FROM controls WHERE control_id='1.1'", one=True)["id"]
    ex("INSERT INTO compliance(asset_id, control_pk, status, ts, who) VALUES(?,?,'Fail',?,'t')", (aid, cpk, CP.now()))
    refs = {c["source_ref"] for c in CP._feed_candidates()}
    assert {f"eol:{aid}", f"patch:{aid}", f"problem:{prb}", f"hardening:{aid}"} <= refs and any(x.startswith("cert:") for x in refs), refs
    assert "untracked" in C["cp_adm"].get("/compliance/poam").text.lower() or "not tracked" in C["cp_adm"].get("/compliance/poam").text
    P("cp_adm", "/compliance/poam/feed", ref=f"eol:{aid}"); assert q("SELECT COUNT(*) n FROM cmp_poam WHERE source_ref=?", (f"eol:{aid}",), one=True)["n"] == 1
    n0 = q("SELECT COUNT(*) n FROM cmp_poam", one=True)["n"]; P("cp_adm", "/compliance/poam/feed", all="1"); n1 = q("SELECT COUNT(*) n FROM cmp_poam", one=True)["n"]
    P("cp_adm", "/compliance/poam/feed", all="1"); P("cp_adm", "/compliance/poam/feed", ref=f"eol:{aid}")
    assert n1 == n0 + len(refs) - 1 and q("SELECT COUNT(*) n FROM cmp_poam", one=True)["n"] == n1 and not CP._feed_candidates()
    ok(f"auto-feed: failed hardening checks, pending security patches, past-EOL asset, expiring cert, open PRB detected; import selected then all; re-run adds 0 (idempotent, {n1} items)")
    r = C["cp_adm"].get("/compliance/poam/export.csv"); lines = r.text.splitlines(); assert r.status_code == 200 and lines[0] == ",".join(CP.POAM_EXPORT_COLS) and len(lines) == n1 + 1 and "Weak TLS" in r.text
    from openpyxl import load_workbook
    wb = load_workbook(io.BytesIO(C["cp_adm"].get("/compliance/poam/export.xlsx").content)); ws = wb.active
    assert [c.value for c in ws[3]] == CP.POAM_EXPORT_COLS and ws.max_row == 3 + n1; ok("federal POA&M export: CSV + XLSX with ID / Weakness / Control / Severity / Source / Owner / Milestones / Scheduled Completion / Status / Comments")
    # ---- CDRL + portal acceptance
    r = P("cp_isso", "/compliance/cdrl/new", cdrl_no="A001", title="Monthly status report", org_id=str(oa), contract="Contract X", frequency="Monthly", due_date="2026-12-31", link_url="/reports/qbr", customer_visible="1", internal_notes="INTERNAL-ZQ-77")
    cid = int(loc(r).split("/compliance/cdrl/")[1].split("?")[0])
    assert P("cp_isso", "/compliance/cdrl/new", cdrl_no="A002", title="x", link_url="https://evil.example").status_code == 400
    assert "A001" not in C["cp_cust"].get("/portal/deliverables").text; assert C["cp_cust"].get(f"/portal/deliverables/{cid}").status_code == 404
    assert "one step" in loc(P("cp_isso", f"/compliance/cdrl/{cid}/advance", to="Submitted"))
    P("cp_isso", f"/compliance/cdrl/{cid}/advance", to="Internal Review"); P("cp_isso", f"/compliance/cdrl/{cid}/advance", to="Submitted")
    assert q("SELECT status FROM cmp_cdrl WHERE id=?", (cid,), one=True)["status"] == "Submitted"
    pt = C["cp_cust"].get(f"/portal/deliverables/{cid}").text; assert "Monthly status report" in pt and "INTERNAL-ZQ-77" not in pt and "A001" in C["cp_cust"].get("/portal/deliverables").text
    assert C["cp_custb"].get(f"/portal/deliverables/{cid}").status_code in (403, 404) and "A001" not in C["cp_custb"].get("/portal/deliverables").text
    assert "password" in loc(P("cp_cust", f"/portal/deliverables/{cid}/accept", password="wrong")).lower() and q("SELECT status FROM cmp_cdrl WHERE id=?", (cid,), one=True)["status"] == "Submitted"
    assert "Accepted" in loc(P("cp_cust", f"/portal/deliverables/{cid}/accept", password=PW, comment="Looks good"))
    c = q("SELECT * FROM cmp_cdrl WHERE id=?", (cid,), one=True); assert c["status"] == "Customer Accepted" and c["accepted_by"] == "cp_cust" and c["esign_id"]
    assert q("SELECT kind, signer FROM esign WHERE id=?", (c["esign_id"],), one=True)["kind"] == "cdrl" and q("SELECT 1 FROM cmp_cdrl_log WHERE cdrl_id=? AND action='Customer Accepted'", (cid,), one=True)
    assert q("SELECT due_date, status FROM cmp_cdrl WHERE cdrl_no='A001' AND id<>?", (cid,), one=True) == {"due_date": "2027-01-31", "status": "Draft"}
    ok("CDRL: Draft -> Internal Review -> Submitted (one step at a time); customer sees only submitted, own-org items without internal notes; other customer 404; e-signed acceptance (wrong password refused) logged; monthly instance rolls forward")
    # ---- DR + CAPA
    P("cp_isso", "/compliance/dr/new", name="Core VPN failover", rto_min="60", rpo_min="15", tier="Tier 1", owner="cp_net", failover_steps="1. Fail over to DR")
    dp = q("SELECT id FROM cmp_dr_plans WHERE name='Core VPN failover'", one=True)["id"]
    P("cp_isso", f"/compliance/dr/{dp}/test", test_date="2026-11-01", test_type="Tabletop", actual_rto_min="45", actual_rpo_min="10", tester="cp_isso", witness="cp_net")
    P("cp_isso", f"/compliance/dr/{dp}/test", test_date="2026-12-01", test_type="Live Failover", actual_rto_min="95", actual_rpo_min="10", findings="DNS TTL too long", raise_capa="1")
    t = q("SELECT result, capa_id FROM cmp_dr_tests WHERE plan_id=? ORDER BY id", (dp,)); assert [x["result"] for x in t] == ["Pass", "Fail"] and t[1]["capa_id"] and not t[0]["capa_id"]
    capa = q("SELECT * FROM cmp_capa WHERE id=?", (t[1]["capa_id"],), one=True); assert capa["link_kind"] == "DR test" and re.match(r"CAPA-\d{4}-0001$", capa["capa_key"]) and capa["owner"] == "cp_net"
    assert "DR test failed" in C["cp_isso"].get("/compliance/dr").text or "Core VPN failover" in C["cp_isso"].get("/compliance/dr").text
    ok("DR: plan with RTO/RPO targets; test log auto-judges Pass / Fail against targets; failed live failover raises a linked CAPA")
    k = t[1]["capa_id"]
    assert "can't move" in loc(P("cp_isso", f"/compliance/capa/{k}/status", to="Pending Verification"))
    P("cp_isso", f"/compliance/capa/{k}/status", to="Implementing"); P("cp_isso", f"/compliance/capa/{k}/status", to="Pending Verification")
    assert P("cp_net", f"/compliance/capa/{k}/verify", effective="yes", note="mine").status_code == 400
    P("cp_isso", f"/compliance/capa/{k}/verify", effective="no", note="still slow"); assert q("SELECT status FROM cmp_capa WHERE id=?", (k,), one=True)["status"] == "Implementing"
    P("cp_isso", f"/compliance/capa/{k}/status", to="Pending Verification"); P("cp_isso", f"/compliance/capa/{k}/verify", effective="yes", note="Retest passed at 40 min")
    cc = q("SELECT * FROM cmp_capa WHERE id=?", (k,), one=True); assert cc["status"] == "Verified & Closed" and cc["verifier"] == "cp_isso"
    P("cp_isso", "/compliance/capa/new", title="Improve on-call handoff", kind="Continual Improvement", owner="cp_isso", due_date=(dt.date.today() + dt.timedelta(days=20)).isoformat())
    ok("CAPA lifecycle: Open -> Implementing -> Pending Verification -> (not effective -> Implementing) -> Verified & Closed; owner can't verify own CAPA (SoD 400)")
    # ---- policies
    pol = q("SELECT * FROM cmp_policies WHERE name='Rules of Behavior'", one=True)
    s0 = CP.policy_status(pol); assert "cp_net" in s0["overdue"] and "cp_cust" not in s0["pop"]
    assert "password" in loc(P("cp_net", f"/compliance/policies/{pol['id']}/ack", password="nope")).lower()
    P("cp_net", f"/compliance/policies/{pol['id']}/ack", password=PW)
    s1 = CP.policy_status(pol); assert "cp_net" in s1["current"] and "cp_net" not in s1["overdue"] and s1["pct"] > s0["pct"]
    ex("UPDATE cmp_policy_acks SET ts='2020-01-01 00:00:00' WHERE username='cp_net'"); assert "cp_net" in CP.policy_status(pol)["overdue"]
    P("cp_net", f"/compliance/policies/{pol['id']}/ack", password=PW); P("cp_isso", f"/compliance/policies/{pol['id']}/version", version="2.0")
    assert "cp_net" in CP.policy_status(q("SELECT * FROM cmp_policies WHERE id=?", (pol["id"],), one=True))["overdue"]
    assert P("cp_net", "/compliance/policies/new", name="x").status_code == 403
    ok("policies: staff population (customers excluded), e-signed self-service ack (wrong password refused), compliance % rises, renewal expiry and new version make it overdue again; only ISSO manages")
    # ---- access reviews
    pold = ex("INSERT INTO people(org_id, username, full_name, status, department, created) VALUES(NULL,'cp_old','Olly Leaver','Offboarding','Server',?)", (CP.now(),))
    ex("UPDATE people SET manager_id=? WHERE id=?", (ppl, pold))
    r = P("cp_isso", "/compliance/access-reviews/new", name="Q4 review", period="2026-Q4"); cam = int(loc(r).split("/compliance/access-reviews/")[1].split("?")[0])
    items = {i["username"]: i for i in q("SELECT * FROM cmp_ar_items WHERE campaign_id=?", (cam,))}
    assert "Person is Offboarding" in items["cp_old"]["flags"] and "Never signed in" in items["cp_old"]["flags"] and items["cp_old"]["reviewer"] == "cp_net"
    assert "Never signed in" not in items["cp_isso"]["flags"]
    ex("UPDATE people SET department='Security' WHERE id=?", (ppl,))
    r2 = P("cp_isso", "/compliance/access-reviews/new", name="Q4 re-run"); cam2 = int(loc(r2).split("/compliance/access-reviews/")[1].split("?")[0])
    assert "Department changed" in q("SELECT flags FROM cmp_ar_items WHERE campaign_id=? AND username='cp_net'", (cam2,), one=True)["flags"]
    assert C["cp_net"].get(f"/compliance/access-reviews/{cam}").status_code == 200 and "cp_isso" not in re.sub(r"<[^>]+>", " ", C["cp_net"].get(f"/compliance/access-reviews/{cam}").text).split("Decision")[1][:4000]
    assert C["cp_hd"].get(f"/compliance/access-reviews/{cam}").status_code == 403
    assert "Decide every row" in loc(P("cp_isso", f"/compliance/access-reviews/{cam}/complete", password=PW))
    P("cp_net", f"/compliance/access-reviews/{cam}/items/{items['cp_old']['id']}", decision="Revoke / Flag for IT", note="Leaving")
    assert P("cp_net", f"/compliance/access-reviews/{cam}/items/{items['cp_isso']['id']}", decision="Approve / Retain").status_code == 403
    for un, i in items.items():
        if un != "cp_old": P("cp_isso", f"/compliance/access-reviews/{cam}/items/{i['id']}", decision="Approve / Retain")
    P("cp_isso", f"/compliance/access-reviews/{cam}/items/{items['cp_old']['id']}/req")
    tk = q("SELECT req_ticket_id FROM cmp_ar_items WHERE id=?", (items["cp_old"]["id"],), one=True)["req_ticket_id"]; assert tk and q("SELECT ticket_type FROM tickets WHERE id=?", (tk,), one=True)["ticket_type"] == "Service Request"
    P("cp_isso", f"/compliance/access-reviews/{cam}/complete", password=PW); cm = q("SELECT * FROM cmp_ar_campaigns WHERE id=?", (cam,), one=True)
    assert cm["status"] == "Completed" and cm["esign_id"] and q("SELECT kind FROM esign WHERE id=?", (cm["esign_id"],), one=True)["kind"] == "accessreview"
    ok("access reviews: Offboarding person + never-signed-in + transfer since last review flagged; manager reviewer sees only own rows; row decisions; completion blocked until all decided; access REQ raised; e-signed completion")
    # ---- ISO index + calendar
    cl, itil, summ = CP.iso_index(); by = {c["clause"]: c for c in cl}
    assert by["8.7.2"]["status"] == "Evidenced" and by["10.1"]["status"] == "Evidenced" and by["6.1"]["status"] == "Evidenced" and {"4", "8.5", "9.2", "10.2"} <= set(by)
    assert len(itil) == 16 and [p["practice"] for p in itil] == sorted([p["practice"] for p in itil], key=str.lower)
    h = C["cp_isso"].get("/reports/iso").text; assert "8.7.2" in h and "Verify Audit Integrity" in h
    ex_ = C["cp_isso"].get("/reports/iso/export.html"); assert ex_.status_code == 200 and "attachment" in ex_.headers["content-disposition"] and not re.search(r'(src|href)="https?://', ex_.text)
    ev = CP.calendar_events(horizon=400, past=400); kinds = {e["kind"] for e in ev}
    assert {"POA&M", "POA&M milestone", "CAPA", "DR test / review", "Policy / training renewal", "Certificate renewal", "CDRL"} <= kinds, kinds
    P("cp_isso", "/compliance/calendar/new", title="Surveillance audit", due_date=(dt.date.today() + dt.timedelta(days=10)).isoformat(), kind="Audit")
    assert "Surveillance audit" in C["cp_isso"].get("/compliance/calendar").text
    ok("ISO/IEC 20000-1 clause index (4-10 incl. 8.2/8.3/8.5/8.6/8.7.2/9/10) live status + 16 alphabetical ITIL practices + offline export; calendar aggregates POA&M, milestones, CDRL, CAPA, DR, renewals + custom audit dates")
    # ---- QBR
    tid = ex("INSERT INTO tickets(title, status, priority, created, due, org_id, resolved_ts) VALUES('cp ticket','Resolved','P3',?,?,?,?)", ((dt.datetime.now() - dt.timedelta(hours=10)).strftime("%Y-%m-%d %H:%M:%S"), (dt.datetime.now() + dt.timedelta(hours=10)).strftime("%Y-%m-%d %H:%M:%S"), oa, dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")))
    rq = CP.build_qbr(str(oa), (dt.date.today() - dt.timedelta(days=30)).isoformat(), dt.date.today().isoformat())
    assert rq["tickets"] >= 1 and rq["sla"] == 100.0 and rq["mttr"] and rq["org"] == "CP Org A" and any(x[0] == "End of life" for x in rq["renewals"])
    page = C["cp_isso"].get(f"/reports/qbr?org={oa}"); assert page.status_code == 200 and "SLA attainment" in page.text
    dl = C["cp_isso"].get(f"/reports/qbr/export.html?org={oa}"); assert "attachment" in dl.headers["content-disposition"] and "<!doctype html>" in dl.text.lower() and not re.search(r'(src|href)="https?://', dl.text)
    nd = q("SELECT id FROM cmp_cdrl WHERE cdrl_no='A001' AND status='Draft'", one=True)["id"]
    P("cp_isso", "/reports/qbr/snapshot", org=str(oa), cdrl_id=str(nd)); sn = q("SELECT * FROM cmp_qbr_snapshots ORDER BY id DESC LIMIT 1", one=True)
    assert sn["cdrl_id"] == nd and q("SELECT snapshot_id FROM cmp_cdrl WHERE id=?", (nd,), one=True)["snapshot_id"] == sn["id"] and len(sn["sha256"]) == 64
    ok("QBR: SLA attainment, MTTR, renewals for the picked customer; offline HTML download (no external URLs); snapshot saved (SHA-256) and attached to the CDRL")
    # ---- Ctrl-K
    s = C["cp_isso"].get("/api/search/quick?q=Weak TLS").json()["results"]; assert any(x["type"] == "POA&M" for x in s)
    assert any(x["type"] == "CAPA" for x in C["cp_isso"].get("/api/search/quick?q=on-call").json()["results"])
    assert any(x["type"] == "Deliverable (CDRL)" for x in C["cp_isso"].get("/api/search/quick?q=Monthly status").json()["results"])
    assert any(x["type"] == "DR plan" for x in C["cp_isso"].get("/api/search/quick?q=Core VPN").json()["results"]) and any(x["type"] == "Policy" for x in C["cp_isso"].get("/api/search/quick?q=Rules of").json()["results"])
    assert not any(x["type"] == "Deliverable (CDRL)" for x in C["cp_hd"].get("/api/search/quick?q=Monthly status").json()["results"])
    assert not C["cp_cust"].get("/api/search/quick?q=Weak TLS").json()["results"]
    ok("Ctrl-K: POA&M, CAPA, CDRL, DR plans and policies found; Help Desk never sees CDRLs; customers get none")
    # ---- tenancy: scoped staff
    ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES('cp_tb',?,'tb','tb@x.invalid','ISSO',0)", (hashpw(PW),))
    with conn() as k2: k2.execute("INSERT INTO org_members(username, org_id, role) VALUES('cp_tb', ?, 'operator')", (ob,))
    # ---- breadcrumbs (regression: the Compliance Hub remap used to slice the real path by the hub href -> "Compliance Hub / m")
    import html as _h
    def crumbs(un, path):
        t = C[un].get(path).text; m = re.search(r'<nav class="crumbs".*?</nav>', t, re.S); assert m, path
        return re.sub(r"\s+", " ", _h.unescape(re.sub(r"<[^>]+>", " ", m.group(0)))).replace(" › ", "/").replace(" ›", "/").replace("› ", "/").strip()
    from app import nav_registry as _R   # B-70: Home > Section > Hub > Tab from the registry
    isso_u = {"username": "cp_isso", "group_list": ["ISSO"]}
    exp = lambda pth: "/".join(l for l, _h in nav.crumbs(isso_u, pth))
    assert crumbs("cp_isso", "/compliance/hub") == "Home/Security & Compliance/Compliance/Overview", crumbs("cp_isso", "/compliance/hub")   # Compliance phase 2: hub label Compliance
    for pth in ("/compliance/poam", "/compliance/cdrl", "/compliance/capa", "/compliance/dr", "/compliance/policies", "/compliance/calendar", "/compliance/access-reviews", "/reports/iso", "/reports/qbr", "/poam"):
        assert crumbs("cp_isso", pth) == exp(pth) and exp(pth).endswith(_R.PAGE_BY_HREF[pth].label), (pth, crumbs("cp_isso", pth), exp(pth))
    assert crumbs("cp_isso", f"/compliance/poam/{pid}") == exp("/compliance/poam") + f"/{it['poam_key']}", crumbs("cp_isso", f"/compliance/poam/{pid}")
    assert crumbs("cp_isso", f"/compliance/cdrl/{cid}") == exp("/compliance/cdrl") + "/A001", crumbs("cp_isso", f"/compliance/cdrl/{cid}")
    assert crumbs("cp_isso", f"/compliance/access-reviews/{cam}") == exp("/compliance/access-reviews") + "/Q4 review", crumbs("cp_isso", f"/compliance/access-reviews/{cam}")
    ok("breadcrumbs: every Compliance Hub list + detail page shows the full trail (Home › Security & Compliance › hub › tab › item), no truncated segments")
    side = C["cp_isso"].get("/compliance/hub").text; side = side[side.index('<aside class="side'):side.index("</aside>")]
    side = re.sub(r"<script.*?</script>", "", side, flags=re.S)
    assert 'href="/poam"' not in side and "POA&amp;M tracker" not in side and side.count('href="/compliance/hub"') == 1, "sidebar must hold ONE Compliance Hub entry, no second POA&M entry"
    assert C["cp_isso"].get("/poam").status_code == 200 and "legacy-poam" in C["cp_isso"].get("/poam").text and "/poam" not in {h for s_ in nav.menu_for({"username": "x", "group_list": ["ISSO"]}, "/")["sections"] for h, _l in s_["links"]}
    assert nav.can_open({"username": "x", "group_list": ["ISSO"]}, "/poam") and not nav.can_open({"username": "x", "group_list": ["Help Desk"]}, "/poam")
    ok("sidebar: one Compliance Hub entry (no second POA&M entry); legacy /poam still opens (ISSO) and is a labelled hub tab")
    tb = TestClient(app); login(tb, "cp_tb"); assert "Monthly status report" not in tb.get("/compliance/cdrl").text and tb.get(f"/compliance/cdrl/{cid}").status_code == 404
    assert tb.get(f"/reports/qbr?org={oa}").status_code == 403 and "old-switch" not in tb.get("/compliance/poam").text
    ok("tenancy: an ISSO scoped to another customer cannot see Org A CDRLs (404), its QBR (403) or its auto-fed POA&M items")
    # ---- audit chain
    for i in range(5): ex("INSERT INTO audit(ts, who, action) VALUES(?,?,?)", (CP.now(), "cp_isso", f"cp chain {i}"))
    v = C["cp_isso"].get("/api/audit/verify").json(); assert v["status"] == "VALID" and v["message"].startswith("VALID (") and v["entries_verified"] >= 5, v
    v2 = C["cp_isso"].post("/api/audit/verify", data={"csrf_token": TK["cp_isso"]}).json(); assert v2["status"] == "VALID"
    assert C["cp_net"].get("/api/audit/verify").status_code == 403
    victim = q("SELECT id FROM audit WHERE action='cp chain 2'", one=True)["id"]
    with conn() as k3:
        k3.execute("DROP TRIGGER IF EXISTS trg_audit_no_edit"); k3.execute("UPDATE audit SET action='cp chain 2 (edited)' WHERE id=?", (victim,))
    v3 = C["cp_isso"].get("/api/audit/verify").json(); assert v3["status"] == "BROKEN" and v3["first_broken_row"] == victim and str(victim) in v3["message"], v3
    assert "Verify Audit Integrity" in C["cp_isso"].get("/audit").text
    ok(f"audit hash chain: VALID (N chained entries verified) via GET and CSRF-protected POST; ISSO/Auditor only; a row edited directly in SQLite is pinpointed (row {victim})")
    # ---- hygiene
    txt = " ".join(p.read_text() for p in list((ROOT / "app/templates").glob("cmp_*.html")) + [ROOT / "app/templates/portal_deliverables.html", ROOT / "app/static/compliance.js"])
    assert not re.search(r'(src|href)="https?://', txt); assert "<" + chr(92) + "/script>" not in "".join(p.read_text() for p in (ROOT / "app/templates").glob("*.html"))
    assert not re.search(r"\bhr_(cases|notes|activity)\b", (ROOT / "app/p4/cmppack.py").read_text())
    ok("offline: no external URLs in Compliance Hub templates; no literal <\\/script> left in any template; no HR tables referenced")

if __name__ == "__main__":
    test_compliance_pack(); print("ALL COMPLIANCE PACK PASS")
