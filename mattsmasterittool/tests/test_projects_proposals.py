"""Enterprise Project Management + New Business & Proposals (ISO/IEC 20000-1:2018 8.5.2 / 8.3.2 / 8.4.2; ITIL Version 5).
WBS hierarchy / edit / delete, FS dependency cycle prevention + critical path, Kanban status, RAID, e-signed gates, baselines, templates (Firewall Refresh +
Contract Transition), live MMIT links + readiness, 4-audience reports, customer portal acceptance (e-signed), proposals pipeline / scorecard / compliance /
pricing, Won -> Transition wizard (org, contract, budget, draft PR, project; atomic + idempotent), internal-only 403, Ctrl-K, CSRF, migration idempotence."""
import os, sys, tempfile, re, pathlib, datetime as dt
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = pathlib.Path(__file__).resolve().parent.parent; sys.path.insert(0, str(ROOT))
from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, hashpw, q, conn
def ok(m): print("PASS", m)
PW = "Pw-12345678!x"

def test_pm_sched_pure():
    from app.p4 import pm_sched as S
    assert S.would_cycle([(1, 2), (2, 3)], 3, 1) == [3, 1, 2, 3] and S.would_cycle([(1, 2)], 1, 3) is None and S.would_cycle([], 4, 4)
    ts = [{"id": 1, "start": "2027-03-01", "finish": "2027-03-05", "type": "task", "status": "Done"}, {"id": 2, "start": "2027-03-08", "finish": "2027-03-12", "type": "task", "status": "To Do"},
          {"id": 3, "start": "2027-03-01", "finish": "2027-03-02", "type": "task", "status": "To Do"}, {"id": 4, "start": "2027-03-12", "finish": "2027-03-12", "type": "milestone", "status": "To Do"}]
    sc = S.schedule(ts, [(1, 2, 0), (2, 4, 0)])
    assert sc[1]["critical"] and sc[2]["critical"] and sc[4]["critical"] and not sc[3]["critical"] and sc[3]["float"] > 0 and not sc[2]["waiting"]
    mv = S.reschedule([dict(t) for t in ts], [(3, 1, 0)]); assert mv[1] == ("2027-03-03", "2027-03-09"), mv
    assert S.workdays_between("2027-03-05", "2027-03-08") == 1
    ok("pm_sched: cycle detection (incl. self link), CPM critical path / float, reschedule keeps duration over weekends")

def test_projects_proposals():
  with TestClient(app, raise_server_exceptions=True):
    import app.main as _M, app.p4 as _p4
    for _m in _p4.mods(): _M.T.env.globals.update(getattr(_m, "JINJA", {}))
    from app.p4 import pm, proposals as BD, pm_templates as PT
    pid0 = ex("INSERT INTO projects(name, owner, start, finish, status) VALUES('Legacy', 'x', '2027-01-04', '2027-02-01', 'Active')")
    a = ex("INSERT INTO tasks(project_id, wbs, name, start, finish, pct, est_hours) VALUES(?, '1', 'Phase', '2027-01-04', '2027-01-08', 0, 0)", (pid0,))
    b = ex("INSERT INTO tasks(project_id, wbs, name, start, finish, pct, est_hours) VALUES(?, '1.1', 'Child', '2027-01-04', '2027-01-08', 100, 4)", (pid0,))
    with conn() as c: c.execute("UPDATE tasks SET status=NULL, parent_id=NULL WHERE project_id=?", (pid0,))
    pm.migrate(); pm.migrate(); BD.migrate(); BD.migrate()
    assert q("SELECT parent_id, status FROM tasks WHERE id=?", (b,), one=True) == {"parent_id": a, "status": "Done"} and q("SELECT COUNT(*) n FROM bd_criteria", one=True)["n"] == 7
    ok("migrations idempotent (run twice): legacy dotted WBS backfilled to parent_id, status derived from %, criteria seeded once")
    oa = ex("INSERT INTO orgs(name, parent_id, ts) VALUES('PP Org A', NULL, '2026-01-01')"); ob = ex("INSERT INTO orgs(name, parent_id, ts) VALUES('PP Org B', NULL, '2026-01-01')")
    for un, grp, plat in (("pp_adm", "Admin", 1), ("pp_pm", "PM", 0), ("pp_net", "Network", 0), ("pp_cust", "Customer", 0), ("pp_custb", "Customer", 0), ("pp_fin", "Finance", 0)):
        ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)", (un, hashpw(PW), un, un + "@x.invalid", grp, plat))
    with conn() as k:
        for un, o in (("pp_pm", oa), ("pp_net", oa), ("pp_cust", oa), ("pp_custb", ob), ("pp_fin", oa)): k.execute("INSERT INTO org_members(username, org_id, role) VALUES(?,?,'operator')", (un, o))
    def login(cl, un):
        tx = cl.get("/login").text; m = re.search(r'name="csrf_token" value="([^"]+)"', tx)
        cl.post("/login", data={"username": un, "password": PW, **({"csrf_token": m.group(1)} if m else {})})
    def tok(cl): return (re.search(r'name="csrf-token" content="([^"]+)"', cl.get("/about").text) or [None, ""])[1]
    C = {un: TestClient(app) for un in ("pp_adm", "pp_pm", "pp_net", "pp_cust", "pp_custb", "pp_fin")}
    for un, cl in C.items(): login(cl, un)
    TK = {un: tok(cl) for un, cl in C.items()}
    P = lambda un, url, **d: C[un].post(url, data={**d, "csrf_token": TK[un]}, follow_redirects=False)
    loc = lambda r: __import__("urllib.parse").parse.unquote_plus(r.headers.get("location", ""))
    # ---- templates
    names = [t["name"] for t in PT.catalog()]; assert names == sorted(names, key=str.lower) and {"Firewall Refresh", "Contract Transition / Onboarding", "Server Migration", "OS / Network Patch Rollout", "Data Center Decommission"} <= set(names)
    assert C["pp_pm"].get("/projects/templates").status_code == 200
    r = P("pp_pm", "/projects/from-template", template="Firewall Refresh", name="FW refresh A", start="2027-03-01", org_id=str(oa)); assert r.status_code == 200 and "tpl-preview" in r.text and not q("SELECT 1 FROM projects WHERE name='FW refresh A'", one=True)
    r = P("pp_pm", "/projects/from-template", template="Firewall Refresh", name="FW refresh A", start="2027-03-01", org_id=str(oa), confirm="1"); pid = int(loc(r).split("/projects/")[1].split("?")[0])
    ts = pm.tasks_of(pid); n = len(PT.TEMPLATES["Firewall Refresh"]["tasks"])
    assert len(ts) == n and q("SELECT COUNT(*) n FROM pm_deps WHERE project_id=?", (pid,), one=True)["n"] >= 20 and q("SELECT COUNT(*) n FROM pm_gates WHERE project_id=?", (pid,), one=True)["n"] == 4
    names_t = " ".join(t["name"] for t in ts); assert all(x in names_t for x in ("Flows", "Purchase order", "Lab / staging", "hardening", "CAB change", "Cutover", "Decommission and wipe"))
    sc = pm.sched(pid); crit = [t for t in ts if not t["summary"] and sc[t["id"]]["critical"]]; assert len(crit) >= 10 and ts[0]["start"] == "2027-03-01"
    ok(f"templates alphabetical; Firewall Refresh preview then create: {n} tasks, FS deps, 4 e-sign gates, {len(crit)} critical-path tasks auto-scheduled")
    # ---- WBS hierarchy / edit / delete / status
    ph = ts[0]["id"]
    r = P("pp_net", f"/projects/{pid}/task", name="Extra subtask", parent_id=str(ph), start="2027-03-01", finish="2027-03-02", est_hours="3"); assert r.status_code == 303
    sub = q("SELECT * FROM tasks WHERE name='Extra subtask'", one=True); assert sub["parent_id"] == ph and sub["wbs"].startswith("1.")
    sub2 = P("pp_net", f"/projects/{pid}/task", name="Nested", parent_id=str(sub["id"]), start="2027-03-02", finish="2027-03-02") and q("SELECT * FROM tasks WHERE name='Nested'", one=True); assert sub2["wbs"].startswith(sub["wbs"] + ".")
    assert P("pp_net", f"/tasks/{sub['id']}/edit", name="Extra subtask", parent_id=str(sub2["id"]), status="To Do").status_code == 400
    P("pp_net", f"/tasks/{sub['id']}/edit", name="Extra subtask renamed", status="Done", start="2027-03-01", finish="2027-03-03", est_hours="5", parent_id=str(ph)); s = q("SELECT * FROM tasks WHERE id=?", (sub["id"],), one=True)
    assert s["name"] == "Extra subtask renamed" and s["pct"] == 100 and s["status"] == "Done" and s["finish"] == "2027-03-03"
    assert "Blocked needs a reason" in loc(P("pp_net", f"/tasks/{sub2['id']}/edit", name="Nested", status="Blocked"))
    P("pp_net", f"/tasks/{sub['id']}/delete"); assert not q("SELECT 1 FROM tasks WHERE id IN (?,?)", (sub["id"], sub2["id"]), one=True)
    assert P("pp_cust", f"/tasks/{ts[1]['id']}/delete").status_code == 403 and P("pp_fin", f"/tasks/{ts[1]['id']}/status", status="Done").status_code == 403
    r = C["pp_net"].post(f"/tasks/{ts[2]['id']}/status", data={"status": "In Progress", "csrf_token": TK["pp_net"]}, headers={"Accept": "application/json"}); assert r.json()["ok"] and "predecessor" in r.json()["warn"]
    gate = next(t for t in ts if t["type"] == "gate"); assert P("pp_net", f"/tasks/{gate['id']}/status", status="Done").status_code == 409
    ok("WBS: add subtask + nested subtask (derived WBS), re-parent cycle refused, full edit (status/% sync), Blocked needs a reason, delete cascades subtasks, Kanban JSON move warns on unfinished predecessor, gate can't go Done unsigned, RBAC 403")
    # ---- deps
    t1, t2 = ts[1]["id"], ts[2]["id"]
    assert "loop" in loc(P("pp_pm", f"/projects/{pid}/deps", pred_id=str(t2), succ_id=str(t1))) and not q("SELECT 1 FROM pm_deps WHERE pred_id=? AND succ_id=?", (t2, t1), one=True)
    assert "loop" in loc(P("pp_pm", f"/projects/{pid}/deps", pred_id=str(t1), succ_id=str(t1)))
    with conn() as c: c.execute("UPDATE tasks SET start='2027-02-15', finish='2027-02-16' WHERE id=?", (t2,))
    P("pp_pm", f"/projects/{pid}/reschedule"); assert q("SELECT start FROM tasks WHERE id=?", (t2,), one=True)["start"] > q("SELECT finish FROM tasks WHERE id=?", (t1,), one=True)["finish"]
    gj = C["pp_pm"].get(f"/projects/{pid}/gantt.json").json(); assert gj["deps"] and any(t["critical"] for t in gj["tasks"]) and all("float" in t for t in gj["tasks"])
    ok("dependencies: cycle and self-link refused with the loop path, reschedule from dependencies, gantt.json carries deps + critical + float")
    # ---- RAID, baseline, links, gates
    P("pp_pm", f"/projects/{pid}/raid", kind="Issue", title="Vendor delay", probability="5", impact="4"); P("pp_pm", f"/projects/{pid}/raid", kind="Assumption", title="Racks available")
    rr = q("SELECT * FROM pm_raid WHERE project_id=? AND kind='Issue'", (pid,), one=True); assert rr["score"] == 20 and pm.summary(pid)["rag"] == "Red"
    P("pp_pm", f"/projects/{pid}/raid/{rr['id']}", status="Closed", probability="5", impact="4"); assert pm.summary(pid)["rag"] in ("Green", "Amber")
    P("pp_pm", f"/projects/{pid}/baseline", note="approved"); assert q("SELECT n FROM pm_baselines WHERE project_id=?", (pid,), one=True)["n"] == 1
    with conn() as c: c.execute("UPDATE tasks SET finish=date(finish, '+7 days') WHERE id=?", (t1,))
    assert pm.variance(q("SELECT * FROM tasks WHERE id=?", (t1,), one=True)) >= 4
    aid = ex("INSERT INTO assets(name, type, status, org_id, cost, model, vendor) VALUES('pp-fw-old', 'Firewall', 'up', ?, 9000, 'FW-100', 'Acme')", (oa,))
    hid = ex("INSERT INTO harden_runs(asset_id, status, ts) VALUES(?, 'Verified', '2027-01-01')", (aid,))
    chg = ex("INSERT INTO changes(title, status, org_id) VALUES('Cutover change', 'Approved', ?)", (oa,))
    for kind, ref in (("asset", "pp-fw-old"), ("harden", str(aid)), ("change", str(chg)), ("decom", str(aid)), ("flows", str(aid)), ("topology", str(aid))): P("pp_pm", f"/projects/{pid}/links", kind=kind, ref=ref, task_id=str(t1))
    L = pm.links_of(pid); st = {l["kind"]: l for l in L}
    assert st["harden"]["status"] == "Hardening Passed" and st["change"]["ok"] and not st["decom"]["ok"] and "no flow exporter" in st["flows"]["status"]
    chips = {c["label"]: c["ok"] for c in pm.readiness(L)}; assert chips["Change Approved"] and chips["Hardening Passed"] and not chips["Old hardware decommissioned"]
    ob_asset = ex("INSERT INTO assets(name, org_id) VALUES('pp-other', ?)", (ob,)); assert "Not found" in loc(P("pp_pm", f"/projects/{pid}/links", kind="asset", ref="pp-other"))
    r = P("pp_pm", f"/tasks/{t1}/pr"); rid = int(loc(r).split("/finance/requests/")[1].split("?")[0]); assert q("SELECT project_id, status FROM fin_requests WHERE id=?", (rid,), one=True) == {"project_id": pid, "status": "Draft"}
    assert any(l["kind"] == "fin_request" and l["ref_id"] == rid for l in pm.links_of(pid))
    ok("RAID scoring drives RAG (Issue 20 -> Red), baseline + variance, live links (CMDB, hardening, change, decommission, flows, topology) with readiness chips, out-of-tenant asset refused, 1-click draft PR from task")
    g1 = next(t for t in ts if t["name"].startswith("Gate 1"))
    assert "password" in loc(P("pp_pm", f"/projects/{pid}/gates/{g1['id']}/decide", decision="Passed", password="wrong")).lower()
    P("pp_pm", f"/projects/{pid}/gates/{g1['id']}/decide", decision="Passed", password=PW)
    gg = q("SELECT * FROM pm_gates WHERE task_id=?", (g1["id"],), one=True); assert gg["status"] == "Passed" and gg["esign_id"] and q("SELECT kind FROM esign WHERE id=?", (gg["esign_id"],), one=True)["kind"] == "pmgate"
    ok("stage gate e-signed (wrong password refused; pmgate in the hash-chained ledger) and task auto-Done")
    # ---- reports + customer portal acceptance
    for aud in ("pm", "engineering", "customer", "finance"): assert C["pp_pm"].get(f"/projects/{pid}/report/{aud}").status_code == 200, aud
    assert C["pp_net"].get(f"/projects/{pid}/report/finance").status_code == 403 and C["pp_pm"].get(f"/projects/{pid}/report/pm?fmt=csv").text.startswith("WBS")
    assert C["pp_cust"].get(f"/projects/{pid}").status_code == 403 and C["pp_cust"].get(f"/portal/projects/{pid}").status_code == 404
    P("pp_pm", f"/projects/{pid}/edit", name="FW refresh A", status="Active", phase="Executing", customer_visible="1")
    acc = next(t for t in ts if "acceptance" in t["name"].lower()); assert q("SELECT customer_signoff FROM pm_gates WHERE task_id=?", (acc["id"],), one=True)["customer_signoff"] == 1
    pg = C["pp_cust"].get(f"/portal/projects/{pid}"); assert pg.status_code == 200 and "Acceptance sign-off" in pg.text and "est_hours" not in pg.text
    assert C["pp_custb"].get(f"/portal/projects/{pid}").status_code == 404
    assert P("pp_custb", f"/portal/projects/{pid}/accept/{acc['id']}", decision="Accept", password=PW).status_code == 404
    P("pp_cust", f"/portal/projects/{pid}/accept/{acc['id']}", decision="Accept", password=PW)
    assert q("SELECT status FROM pm_gates WHERE task_id=?", (acc["id"],), one=True)["status"] == "Passed" and q("SELECT COUNT(*) n FROM esign WHERE kind='pmaccept'", one=True)["n"] == 1
    assert pm.check("acceptance_signed", pid)[0]
    ok("4-audience reports (Finance gated, CSV export), customer portal shows only own-tenant customer-visible project, e-signed acceptance (other tenant 404)")
    assert q("SELECT COUNT(*) n FROM pm_events WHERE project_id=?", (pid,), one=True)["n"] >= 10
    try:
        with conn() as c: c.execute("UPDATE pm_events SET action='x'")
        raise AssertionError("pm_events must be append-only")
    except Exception as e: assert "append-only" in str(e)
    ok("immutable project audit trail (pm_events append-only triggers)")
    # ---- proposals: internal-only
    for un in ("pp_cust", "pp_net"): assert C[un].get("/proposals").status_code == 403, un
    assert C["pp_pm"].get("/proposals").status_code == 200   # provider-side Business (PM / Finance) role may use Capture & growth
    assert P("pp_cust", "/proposals/new", name="x").status_code == 403 and P("pp_net", "/proposals/new", name="x").status_code == 403
    assert C["pp_adm"].post("/proposals/new", data={"name": "nocsrf"}).status_code in (400, 403) and not q("SELECT 1 FROM bd_opps WHERE name='nocsrf'", one=True)
    r = P("pp_adm", "/proposals/new", name="Network ops recompete", customer_name="Example Agency", opp_type="RFP", est_value="1000000", due_ts=(dt.date.today() + dt.timedelta(days=10)).isoformat())
    oid = int(loc(r).split("/proposals/")[1].split("?")[0]); o = q("SELECT * FROM bd_opps WHERE id=?", (oid,), one=True); assert o["number"] == "OPP-0001" and o["org_id"] is None
    d = BD.dashboard(); assert d["weighted"] == 100000 and len(d["deadlines"]) == 1
    page = C["pp_adm"].get("/proposals").text; assert all(__import__("html").escape(BD.GLOSSARY[k]).replace("&#x27;", "&#39;") in page for k in ("RFI", "RFP", "RFQ", "SOW", "BAFO"))
    ok("proposals internal-only: customers, tenant PM / Network 403 (GET and POST), CSRF enforced; OPP-0001 created; weighted pipeline + deadlines; RFI/RFP/RFQ/SOW/BAFO tooltips")
    crit = q("SELECT id, weight FROM bd_criteria")
    P("pp_adm", f"/proposals/{oid}/score", **{f"c_{c['id']}": "4" for c in crit}); pct, rec, _ = BD.score(oid); assert pct == 80 and rec == "Bid"
    P("pp_adm", f"/proposals/{oid}/decision", decision="Bid", password=PW); o = q("SELECT * FROM bd_opps WHERE id=?", (oid,), one=True)
    assert o["decision"] == "Bid" and o["stage"] == "Active Proposal" and q("SELECT COUNT(*) n FROM esign WHERE kind='bidnobid'", one=True)["n"] == 1
    P("pp_adm", f"/proposals/{oid}/requirements", lines="L.1 | Provide 24x7 NOC\nProvide monthly SLA report", req_type="Must")
    reqs = q("SELECT * FROM bd_requirements WHERE opp_id=? ORDER BY id", (oid,)); assert [r["ref"] for r in reqs] == ["L.1", "R-002"]
    P("pp_adm", f"/proposals/{oid}/requirements/{reqs[0]['id']}", response_status="Compliant", owner="pp_net"); assert q("SELECT response_status FROM bd_requirements WHERE id=?", (reqs[0]["id"],), one=True)["response_status"] == "Compliant"
    P("pp_adm", f"/proposals/{oid}/pricing", category="Hardware", model="Acme|FW-100", qty="2", markup_pct="10"); P("pp_adm", f"/proposals/{oid}/pricing", category="Labor", description="Transition labor", qty="400", unit_cost="100")
    lines, tot = BD.pricing(oid); assert lines[0]["source"] == "cmdb" and lines[0]["unit_cost"] == 9000 and tot["cost"] == 58000 and tot["price"] == 59800
    ok("scorecard weighted 80% -> Bid, decision e-signed (bidnobid) moves to Active Proposal; compliance matrix paste + status; BOM pricing with live CMDB cost lookup; margin math")
    assert "reason" in loc(P("pp_adm", f"/proposals/{oid}/stage", stage="Won")); assert C["pp_adm"].get(f"/proposals/{oid}/won", follow_redirects=False).status_code == 303
    P("pp_adm", f"/proposals/{oid}/edit", name="Network ops recompete", customer_name="Example Agency", opp_type="RFP", est_value="1000000", assumptions="Incumbent shares asset lists\nRemote access by day 10", risks="Short transition window", pop_start="2027-04-05", pop_months="36", scope_summary="NOC and patching")
    P("pp_adm", f"/proposals/{oid}/stage", stage="Won", reason="Technical fit")
    pv = C["pp_adm"].get(f"/proposals/{oid}/won"); assert pv.status_code == 200 and "Launch transition" in pv.text and "Draft PR: Acme FW-100" in pv.text and not q("SELECT 1 FROM orgs WHERE name='Example Agency'", one=True)
    before_pr = q("SELECT COUNT(*) n FROM fin_requests", one=True)["n"]
    r = P("pp_adm", f"/proposals/{oid}/won/launch", org_mode="new", org_name="Example Agency", start="2027-04-05", months="36", contract_value="1000000", budget="58000")
    tp = int(loc(r).split("/projects/")[1].split("?")[0]); org = q("SELECT id FROM orgs WHERE name='Example Agency'", one=True)["id"]
    prj = q("SELECT * FROM projects WHERE id=?", (tp,), one=True); assert prj["kind"] == "transition" and prj["org_id"] == org and prj["opp_id"] == oid and "Contract Transition" in prj["template"]
    cc = q("SELECT * FROM fin_customer_contracts WHERE opp_id=?", (oid,), one=True); assert cc["org_id"] == org and cc["value"] == 1000000
    assert q("SELECT amount FROM budgets WHERE org_id=?", (org,), one=True)["amount"] == 58000
    prs = q("SELECT * FROM fin_requests WHERE project_id=? AND source='proposal'", (tp,)); assert len(prs) == 1 and prs[0]["status"] == "Draft" and prs[0]["number"].startswith("PR-") and prs[0]["total_est"] == 18000
    assert q("SELECT COUNT(*) n FROM pm_raid WHERE project_id=?", (tp,), one=True)["n"] == 3 and len(pm.tasks_of(tp)) == len(PT.TEMPLATES["Contract Transition / Onboarding"]["tasks"])
    P("pp_adm", f"/proposals/{oid}/won/launch", org_mode="new", org_name="Example Agency"); assert q("SELECT COUNT(*) n FROM fin_requests", one=True)["n"] == before_pr + 1 and q("SELECT COUNT(*) n FROM projects WHERE opp_id=?", (oid,), one=True)["n"] == 1
    assert q("SELECT 1 FROM audit WHERE action LIKE ?", (f"%{o['number']} won -> transition launched%",), one=True)
    ok("Won -> Launch Transition: preview creates nothing; launch atomically creates customer org, revenue contract, FY budget, draft baseline-BOM PR, Contract Transition project (+RAID from assumptions/risks); re-run idempotent; audited")
    # ---- Ctrl-K + isolation
    j = C["pp_adm"].get("/api/search/quick?q=recompete").json()["results"]; assert any(x["type"] == "Proposal" for x in j)
    assert any(x["type"] == "Project" for x in C["pp_pm"].get("/api/search/quick?q=FW refresh").json()["results"])
    for un in ("pp_cust", "pp_net"): assert not any(x["type"] == "Proposal" for x in C[un].get("/api/search/quick?q=recompete").json()["results"]), un
    assert not any(x["type"] == "Project" for x in C["pp_custb"].get("/api/search/quick?q=FW refresh").json()["results"])
    from app.p4 import tenancy as ten
    with ten.as_scope({"allowed": {oa}, "roles": {oa: "operator"}, "admin_orgs": set(), "deny": False}) if hasattr(ten, "as_scope") else __import__("contextlib").nullcontext():
        pass
    ok("Ctrl-K: projects (tenant-scoped) and proposals (provider Business staff and global admin only; never for customers or Network staff)")
    # ---- nav
    from app import nav
    assert ("/proposals", "Proposals & pipeline") in nav.HUBS["projects"] and "/proposals" in nav.WS_EXTRA["pm"] and [l for _h, l in nav.HUBS["projects"]] == sorted([l for _h, l in nav.HUBS["projects"]], key=str.lower)
    assert C["pp_pm"].get(f"/projects/{pid}?tab=board").status_code == 200 and 'class="kboard"' in C["pp_pm"].get(f"/projects/{pid}?tab=board").text
    for tab in ("wbs", "gantt", "raid", "gates", "links", "raci", "reports"): assert C["pp_pm"].get(f"/projects/{pid}?tab={tab}").status_code == 200, tab
    assert C["pp_pm"].get(f"/projects/{pid0}").status_code in (200, 403, 404) and C["pp_adm"].get(f"/projects/{pid0}/export?fmt=xml").status_code == 200
    for v in ("board", "list", "deadlines"): assert C["pp_adm"].get(f"/proposals?view={v}").status_code == 200
    for t in ("overview", "scorecard", "compliance", "pricing", "activity"): assert C["pp_adm"].get(f"/proposals/{oid}?tab={t}").status_code == 200
    for f in ("gantt.js", "kanban.js"): assert "http://" not in open(ROOT / "app/static" / f).read().replace("http://www.w3.org/2000/svg", "") and "https://" not in open(ROOT / "app/static" / f).read()
    ok("hub tabs alphabetical + PM workspace; every project tab and proposal view renders; legacy MS Project export intact; static JS offline (no URLs)")
