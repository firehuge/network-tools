"""E-11 procure-to-pay core: acceptance tests 1-11 plus not_screened. Fictional vendors "Sample Networks Inc" and "Example Cameras Co";
the supply-chain screen is a test double (the real module lives on another branch) so every rule path is deterministic. No network."""
import os, sys, tempfile, re, pathlib, types, hashlib, json, datetime as dt, urllib.parse
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = pathlib.Path(__file__).resolve().parent.parent; sys.path.insert(0, str(ROOT))
from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, hashpw, q, conn
def ok(m): print("PASS", m)
PW = "Pw-12345678!x"
CALLS = []

def fake_screen(org_id, lines, charge_type="Direct", taa_required=False, export_flag=False):
    CALLS.append({"org_id": org_id, "lines": lines, "charge_type": charge_type, "taa": taa_required, "export": export_flag})
    f, steps = [], set()
    for i, l in enumerate(lines, 1):
        if (l.get("manufacturer") or "").lower().startswith("example cameras"):
            f.append({"line": i, "rule": "PROHIBITED", "severity": "Flagged", "detail": "prohibited source", "step": "Contracts", "clause": "52.204-25"}); steps.add("Contracts")
        if taa_required and charge_type == "Direct" and (l.get("country") or "").lower() not in ("united states", "canada"):
            f.append({"line": i, "rule": "TAA", "severity": "Flagged", "detail": "not a designated country", "step": "Contracts", "clause": "52.225-5"}); steps.add("Contracts")
    if export_flag: f.append({"line": 0, "rule": "EXPORT", "severity": "Review", "detail": "export", "step": "FSO", "clause": ""}); steps.add("FSO")
    st = "Flagged" if any(x["severity"] == "Flagged" for x in f) else "Review" if f else "Pass"
    return {"status": st, "findings": f, "steps": sorted(steps)}

def test_p2p():
  with TestClient(app, raise_server_exceptions=True):
    import app.main as _M, app.p4 as _p4
    for _m in _p4.mods(): _M.T.env.globals.update(getattr(_m, "JINJA", {}))
    from app.p4 import p2p as P2, finproc as F, milestones as MS
    from app.main_p2 import setset, setting
    saved = sys.modules.get("app.p4.supplychain"); had_attr = hasattr(_p4, "supplychain"); old_attr = getattr(_p4, "supplychain", None)
    fake = types.ModuleType("app.p4.supplychain"); fake.screen_request = fake_screen
    sys.modules["app.p4.supplychain"] = fake; setattr(_p4, "supplychain", fake)
    old_routing = setting("fin_routing", "legacy")
    try:
        _run(P2, F, MS, setset)
    finally:
        if saved is not None: sys.modules["app.p4.supplychain"] = saved
        else: sys.modules.pop("app.p4.supplychain", None)
        if had_attr: setattr(_p4, "supplychain", old_attr)
        elif hasattr(_p4, "supplychain"): delattr(_p4, "supplychain")
        setset("fin_routing", old_routing)

def _run(P2, F, MS, setset):
    from app import db as _db
    CON = "Contracts" if "Contracts" in _db.GROUPS else "ISSO"   # E-00 provisions Contracts; ISSO signs only before it
    users = (("pp_adm", "Admin", 1), ("pp_req", "Network", 0), ("pp_mgr", "PM", 0), ("pp_bo", "PM", 0), ("pp_it", "Server", 0), ("pp_con", CON, 0), ("pp_fin", "Finance", 0),
             ("pp_fin2", "Finance", 0), ("pp_del", "Help Desk", 0), ("pp_del2", "Help Desk", 0), ("pp_other", "Network", 0), ("pp_cust", "Customer", 0))
    for un, grp, plat in users:
        ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)", (un, hashpw(PW), un, un + "@x.invalid", grp, plat))
    U = {un: {"username": un, "name": un, "groups": g, "group_list": [g], "is_admin": False, "is_platform_admin": bool(p)} for un, g, p in users}
    oa = ex("INSERT INTO orgs(name, parent_id, ts) VALUES('PP Org A', NULL, '2026-01-01')"); ob = ex("INSERT INTO orgs(name, parent_id, ts) VALUES('PP Org B', NULL, '2026-01-01')")
    with conn() as k:
        for un, *_ in users:
            if un not in ("pp_adm", "pp_other"): k.execute("INSERT INTO org_members(username, org_id, role) VALUES(?, ?, 'operator')", (un, oa))
        k.execute("INSERT INTO org_members(username, org_id, role) VALUES('pp_other', ?, 'operator')", (ob,))
    mgr = ex("INSERT INTO people(username, full_name, status) VALUES('pp_mgr', 'Manager', 'Active')")
    ex("INSERT INTO people(username, full_name, status, manager_id) VALUES('pp_req', 'Requester', 'Active', ?)", (mgr,))
    # E-06 stand-ins when E-06 is not on this branch (real tables are used when it is)
    with conn() as k:
        k.execute("CREATE TABLE IF NOT EXISTS fin_customer_contracts(id INTEGER PRIMARY KEY, org_id INTEGER, opp_id INTEGER, name TEXT, kind TEXT, start TEXT, end_date TEXT, value REAL, status TEXT, notes TEXT, created TEXT)")
        k.execute("CREATE TABLE IF NOT EXISTS k_clins(id INTEGER PRIMARY KEY, contract_id INTEGER NOT NULL, clin TEXT NOT NULL, type TEXT, ceiling REAL DEFAULT 0, funded REAL DEFAULT 0, rate REAL)")
        k.execute("CREATE TABLE IF NOT EXISTS k_clauses(id INTEGER PRIMARY KEY, number TEXT NOT NULL, title TEXT, source TEXT DEFAULT 'FAR')")
        k.execute("CREATE TABLE IF NOT EXISTS k_contract_clauses(contract_id INTEGER NOT NULL, clause_id INTEGER NOT NULL, PRIMARY KEY(contract_id, clause_id))")
        k.execute("CREATE TABLE IF NOT EXISTS ec_items(id INTEGER PRIMARY KEY, org_id INTEGER, kind TEXT, ref_id TEXT, ref_label TEXT, regime TEXT DEFAULT 'Unknown', category TEXT, note TEXT)")
    kid = ex("INSERT INTO fin_customer_contracts(org_id, name, kind, value, status) VALUES(?, 'PP task order', 'Services', 500000, 'Active')", (oa,))
    try:
        from app.p4 import kcontracts as K
    except ImportError: K = None
    def clin(no, typ, funded):
        if K:
            cid = ex("INSERT INTO k_clins(contract_id, clin, type, ceiling) VALUES(?,?,?,?)", (kid, no, typ, 1000000))
            K.add_mod(U["pp_fin"], kid, f"P-{no}", "Funding", "2026-12-01", "funding", {no: funded}); return cid
        return ex("INSERT INTO k_clins(contract_id, clin, type, ceiling, funded) VALUES(?,?,?,?,?)", (kid, no, typ, 1000000, funded))
    c2 = clin("0002", "ODC", 50000)
    bl = ex("INSERT INTO fin_budget_lines(fy, cost_center, category, amount, owner, org_id) VALUES(2027, 'CC-100', 'Software', 100000, 'pp_bo', ?)", (oa,))
    bl_m = ex("INSERT INTO fin_budget_lines(fy, cost_center, category, amount, owner, org_id) VALUES(2027, 'CC-300', 'Hardware', 50000, 'pp_mgr', ?)", (oa,))
    def pr(u, title, lines, cat="Software", **charging):
        rid = F._create_pr(U[u], title, "test", "Other", cat, oa, lines=[{k2: v for k2, v in l.items() if k2 in ("description", "qty", "unit_cost", "line_kind", "part_no")} for l in lines], project_id=charging.pop("project_id", None))
        for l, row in zip(lines, P2.lines_of(rid)):
            assert P2.set_line(U[u], rid, row["id"], line_type=l.get("line_type"), manufacturer=l.get("manufacturer"), country_of_origin=l.get("country"), networked=l.get("networked"),
                               warranty_months=l.get("warranty_months"), support_end=l.get("support_end")) is None
        if charging: assert P2.set_charging(U[u], rid, **charging) is None
        return rid
    def loc(resp): return urllib.parse.unquote_plus(resp.headers.get("location", ""))
    def submit(u, rid): return loc(F.pr_submit(rid, u=U[u]))
    def decide(u, rid, decision="Approved", comment=""): return loc(F.pr_decide(rid, u=U[u], decision=decision, comment=comment, password=PW))
    def chain(rid): return q("SELECT * FROM fin_approvals WHERE subject_kind='request' AND subject_id=? ORDER BY step", (rid,))
    P2.migrate()

    # AT1
    setset("fin_routing", "v2")
    r1 = pr("pp_req", "SaaS subscription", [{"description": "SaaS seats", "qty": 1, "unit_cost": 30000, "line_kind": "License", "line_type": "SaaS/Cloud", "manufacturer": "Sample Networks Inc", "country": "United States"}],
            charge_type="Direct", contract_id=kid, clin_id=c2, cost_center="CC-100", budget_line_id=bl)
    prev = P2.plan(q("SELECT * FROM fin_requests WHERE id=?", (r1,), one=True))
    want = [("Manager", "pp_mgr"), ("Budget owner", "pp_bo"), ("IT review", None), ("Contracts", None), ("Finance", None)]
    assert [(s["group_name"], s["assignee"]) for s in prev["steps"]] == want, prev
    m = submit("pp_req", r1); assert "Submitted" in m, m
    assert [(a["group_name"], a["assignee"]) for a in chain(r1)] == want and [a["label"] for a in chain(r1)] == [s["label"] for s in prev["steps"]]
    rr = q("SELECT * FROM fin_requests WHERE id=?", (r1,), one=True); assert rr["supply_chain_status"] == "Pass" and json.loads(rr["supply_chain_detail"])["status"] == "Pass"
    assert CALLS[-1]["charge_type"] == "Direct" and CALLS[-1]["lines"][0]["category"] == "SaaS" and CALLS[-1]["org_id"] == oa
    ok("AT1: 30,000 SaaS line Direct to CLIN 0002 routes manager -> budget owner -> IT review -> Contracts -> Finance; preview equals the chain created at submit; screen result stored")
    # AT2
    r2 = pr("pp_req", "Rack shelf", [{"description": "shelf", "qty": 1, "unit_cost": 500, "line_kind": "Hardware", "line_type": "Hardware"}], cat="Hardware refresh",
            charge_type="Indirect", cost_center="CC-300", budget_line_id=bl_m)
    p2 = P2.plan(q("SELECT * FROM fin_requests WHERE id=?", (r2,), one=True))
    assert [(s["group_name"], s["assignee"]) for s in p2["steps"]] == [("Manager", "pp_mgr"), ("Contracts", None), ("Finance", None)] and any("signs once" in n for n in p2["notes"]), p2
    submit("pp_req", r2); assert "Approved" in decide("pp_mgr", r2)
    assert F.current_step(r2)["group_name"] == "Contracts"
    ok("AT2: manager who is also the budget owner signs once; the chain moves on to the next distinct signer")
    # AT3 (+ sign AT1 through)
    t = dt.date.today()
    assert P2.add_delegation(U["pp_fin"], "pp_fin", "pp_del", t.isoformat(), (t + dt.timedelta(days=5)).isoformat(), "leave")[1] is None
    assert P2.add_delegation(U["pp_bo"], "pp_bo", "pp_del2", (t + dt.timedelta(days=10)).isoformat(), (t + dt.timedelta(days=15)).isoformat(), "later")[1] is None
    assert P2.add_delegation(U["pp_req"], "pp_fin", "pp_req", t.isoformat(), t.isoformat())[1]   # can't delegate someone else's approvals
    try: decide("pp_it", r1); raise AssertionError("IT signed the manager step")
    except Exception as e: assert getattr(e, "status_code", 0) == 403, e
    assert "Approved" in decide("pp_mgr", r1)
    try: decide("pp_del2", r1); raise AssertionError("delegation outside its window")
    except Exception as e: assert getattr(e, "status_code", 0) == 403, e
    assert "Approved" in decide("pp_bo", r1) and "Approved" in decide("pp_it", r1) and "Approved" in decide("pp_con", r1)
    assert "Approved" in decide("pp_del", r1), "delegate"
    last = chain(r1)[-1]; assert (last["approver"], last["on_behalf_of"], last["decision"]) == ("pp_del", "pp_fin", "Approved")
    led = q("SELECT signer, comment FROM esign WHERE kind='finreq' AND ref=? ORDER BY id DESC LIMIT 1", (str(r1),), one=True); assert led["signer"] == "pp_del" and "on behalf of pp_fin" in led["comment"]
    assert q("SELECT status FROM fin_requests WHERE id=?", (r1,), one=True)["status"] == "Approved"
    r3 = F._create_pr(U["pp_del"], "Own request", "x", "Other", "Other", oa, lines=[{"description": "cable", "qty": 1, "unit_cost": 50, "line_kind": "Other"}])
    submit("pp_del", r3); assert "Approved" in decide("pp_con", r3)
    assert F.current_step(r3)["group_name"] == "Finance" and "own request" in decide("pp_del", r3)
    ok("AT3: delegate signs on behalf of the delegator inside the window (ledger + step show both); outside the window refused; delegate's own PR refused")
    # AT4
    r4 = pr("pp_req", "More SaaS", [{"description": "seats", "qty": 1, "unit_cost": 25000, "line_kind": "License", "line_type": "SaaS/Cloud"}], charge_type="Direct", contract_id=kid, clin_id=c2, cost_center="CC-100")
    m = submit("pp_req", r4); assert "CLIN 0002 has $20,000.00 funded remaining" in m and q("SELECT status FROM fin_requests WHERE id=?", (r4,), one=True)["status"] == "Draft", m
    ok("AT4: Direct charge over the CLIN's funded balance is blocked and shows the remaining amount")
    # AT5 (legacy routing: the screen still adds its step)
    setset("fin_routing", "legacy")
    r5 = pr("pp_req", "Cameras", [{"description": "camera", "qty": 2, "unit_cost": 1000, "line_kind": "Hardware", "line_type": "Hardware", "manufacturer": "Example Cameras Co", "networked": True}], cat="Security")
    submit("pp_req", r5); rr = q("SELECT * FROM fin_requests WHERE id=?", (r5,), one=True)
    assert rr["supply_chain_status"] == "Flagged" and "PROHIBITED" in rr["supply_chain_detail"]
    assert [a["group_name"] for a in chain(r5)] == ["Contracts"] + F.policy_steps(2000, "Security", oa), [a["group_name"] for a in chain(r5)]
    ok("AT5: prohibited manufacturer -> Flagged and a Contracts step added (waivers are signed in the supply-chain module)")
    # AT6
    cl = ex("INSERT INTO k_clauses(number, title, source) VALUES('52.225-5', 'Trade Agreements', 'FAR')")
    ex("INSERT INTO k_contract_clauses(contract_id, clause_id) VALUES(?,?)", (kid, cl))
    line6 = [{"description": "router", "qty": 1, "unit_cost": 900, "line_kind": "Hardware", "line_type": "Hardware", "manufacturer": "Sample Networks Inc", "country": "Examplestan"}]
    r6 = pr("pp_req", "Router direct", line6, cat="Network", charge_type="Direct", contract_id=kid, clin_id=c2)
    r6b = pr("pp_req", "Router indirect", line6, cat="Network", charge_type="Indirect", cost_center="CC-100")
    submit("pp_req", r6); assert CALLS[-1]["taa"] is True and q("SELECT supply_chain_status s FROM fin_requests WHERE id=?", (r6,), one=True)["s"] == "Flagged"
    submit("pp_req", r6b); assert CALLS[-1]["taa"] is False and q("SELECT supply_chain_status s FROM fin_requests WHERE id=?", (r6b,), one=True)["s"] == "Pass"
    ok("AT6: TAA clause on the contract + non-designated country -> Flagged on a Direct PR; the same line on an Indirect PR has no TAA flag")
    # AT7
    raw = b"%PDF-1.4 sample quote 192.0.2.20"
    aid, e = P2.attach(U["pp_req"], r1, "quote.pdf", raw); assert not e
    a = q("SELECT * FROM fin_attachments WHERE id=?", (aid,), one=True); assert a["sha256"] == hashlib.sha256(raw).hexdigest() and a["size"] == len(raw)
    def login(cl, un):
        tx = cl.get("/login").text; mm = re.search(r'name="csrf_token" value="([^"]+)"', tx)
        cl.post("/login", data={"username": un, "password": PW, **({"csrf_token": mm.group(1)} if mm else {})})
    def tok(cl): return (re.search(r'name="csrf-token" content="([^"]+)"', cl.get("/about").text) or [None, ""])[1]
    CL = {un: TestClient(app) for un in ("pp_adm", "pp_req", "pp_other", "pp_fin", "pp_cust")}
    for un, cl in CL.items(): login(cl, un)
    TK = {un: tok(cl) for un, cl in CL.items()}
    g = CL["pp_req"].get(f"/finance/attachments/{aid}"); assert g.status_code == 200 and g.content == raw
    assert CL["pp_other"].get(f"/finance/attachments/{aid}").status_code == 404
    up = CL["pp_req"].post(f"/finance/requests/{r2}/attach", data={"subject_kind": "request", "csrf_token": TK["pp_req"]}, files={"file": ("q2.pdf", b"%PDF-1.4 two", "application/pdf")}, follow_redirects=False)
    assert up.status_code in (302, 303) and q("SELECT 1 FROM fin_attachments WHERE request_id=? AND filename='q2.pdf'", (r2,), one=True)
    ok("AT7: quote PDF attached with SHA-256; another tenant's user gets 404 on the file; upload form works")
    # AT8 + AT11
    setset("fin_routing", "v2")
    pid = ex("INSERT INTO projects(name, owner, status) VALUES('PP refresh project', 'pp_adm', 'Active')")
    r8 = pr("pp_req", "Two switches", [{"description": "switch", "part_no": "SN-24", "qty": 2, "unit_cost": 3000, "line_kind": "Hardware", "line_type": "Hardware", "manufacturer": "Sample Networks Inc",
                                         "country": "United States", "networked": True, "warranty_months": 36, "support_end": "2031-12-31"}], cat="Network", charge_type="Indirect", cost_center="CC-100", export_flag=True, project_id=pid)
    submit("pp_req", r8); groups8 = [a["group_name"] for a in chain(r8)]
    assert "FSO" in groups8 and groups8.index("FSO") < groups8.index("Finance"), groups8
    ex("UPDATE fin_approvals SET decision='Approved', approver='pp_adm' WHERE subject_kind='request' AND subject_id=?", (r8,)); ex("UPDATE fin_requests SET status='Approved' WHERE id=?", (r8,))
    assert "issued" in loc(F.po_issue(r8, u=U["pp_fin2"], po_number="", terms="Net 30", ship_to="", password=PW))
    o = q("SELECT * FROM fin_orders WHERE request_id=?", (r8,), one=True); line = q("SELECT * FROM fin_order_lines WHERE order_id=?", (o["id"],), one=True)
    aids = F.receive_line(U["pp_fin2"], o, line, 2, ["SN0001", "SN0002"], [], "In Stock", "")
    assert len(aids) == 2
    w = P2._add_months(dt.date.today(), 36).isoformat()
    for x in aids:
        a = q("SELECT * FROM assets WHERE id=?", (x,), one=True)
        assert (a["request_id"], a["order_id"], a["warranty_end"], a["support_end"], a["export_controlled"]) == (r8, o["id"], w, "2031-12-31", 1), a
        pp = P2.procurement_panel(x); assert pp["request"]["number"] and pp["order"]["po_number"] == o["po_number"] and pp["project"]["name"] == "PP refresh project" and pp["asset"]["cost"] == 3000
        assert q("SELECT 1 FROM ec_items WHERE kind='asset' AND ref_id=?", (str(x),), one=True)
    assert "p2p_support" in MS.schedules() and {i[0] for i in MS.source_items("p2p_support")} >= set(aids)
    page = CL["pp_adm"].get(f"/assets/{aids[0]}"); assert page.status_code == 200 and "Procurement" in page.text and o["po_number"] in page.text and "PP refresh project" in page.text
    ok("AT8: receiving 2 switches creates 2 CIs with PR, PO, project, cost, warranty_end = receipt + 36 months; support_end feeds milestone reminders; CI page shows the panel")
    ok("AT11: export-flagged PR adds the FSO step; the received assets are tagged controlled (and in E-09 ec_items)")
    # AT9
    r9 = pr("pp_req", "Licenses", [{"description": "lic", "qty": 1, "unit_cost": 20000, "line_kind": "License", "line_type": "Software"}], charge_type="Indirect", cost_center="CC-100", budget_line_id=bl)
    ex("UPDATE fin_requests SET status='Ordered' WHERE id=?", (r9,))
    o9 = ex("INSERT INTO fin_orders(org_id, po_number, request_id, status, total, created) VALUES(?, 'PO-PP-9', ?, 'Received', 20000, '2026-12-01')", (oa, r9))
    ex("INSERT INTO fin_invoices(org_id, order_id, invoice_no, amount, status) VALUES(?,?, 'INV-9', 20000, 'Paid')", (oa, o9))
    b = [x for x in P2.budget_rollup(2027) if x["line"]["id"] == bl][0]
    assert (b["budget"], b["committed"], b["actual"], b["remaining"]) == (100000, 30000, 20000, 50000), b
    bp = CL["pp_fin"].get("/finance/budget?fy=2027"); assert bp.status_code == 200 and "$50,000" in bp.text and "$30,000" in bp.text
    ok("AT9: CC-100 budget 100k, committed 30k, actual 20k, remaining 50k on the budget page (budget_rollup is the number source)")
    # AT10
    setset("fin_routing", "legacy")
    def legacy_pr(title):
        return F._create_pr(U["pp_req"], title, "x", "Other", "Network", oa, lines=[{"description": "patch panel", "qty": 1, "unit_cost": 5000, "line_kind": "Other"}])
    ra, rb = legacy_pr("legacy A"), legacy_pr("legacy B")
    hooks = dict(F.HOOKS); F.HOOKS.clear()
    try: submit("pp_req", ra)
    finally: F.HOOKS.update(hooks)
    submit("pp_req", rb)
    sa, sb = [(a["label"], a["group_name"], a["assignee"]) for a in chain(ra)], [(a["label"], a["group_name"], a["assignee"]) for a in chain(rb)]
    assert sa == sb == [(f"Step {i}: {g}", g, None) for i, g in enumerate(F.policy_steps(5000, "Network", oa), 1)], (sa, sb)
    before = (q("SELECT COUNT(*) n FROM fin_rules", one=True)["n"], q("SELECT COUNT(*) n FROM fin_budget_lines", one=True)["n"], [r["name"] for r in q("PRAGMA table_info(fin_requests)")])
    P2.migrate(); P2.migrate(); F.migrate()
    assert before == (q("SELECT COUNT(*) n FROM fin_rules", one=True)["n"], q("SELECT COUNT(*) n FROM fin_budget_lines", one=True)["n"], [r["name"] for r in q("PRAGMA table_info(fin_requests)")])
    ok("AT10: with legacy routing a PR gets exactly the old fin_policy chain (same as without E-11); migrations run twice without change")
    # not_screened: the supply-chain module is missing -> never a silent pass
    sys.modules["app.p4.supplychain"] = None
    import app.p4 as _p4
    if hasattr(_p4, "supplychain"): delattr(_p4, "supplychain")
    rn = legacy_pr("no screen"); submit("pp_req", rn)
    rr = q("SELECT * FROM fin_requests WHERE id=?", (rn,), one=True)
    assert rr["supply_chain_status"] == "not_screened" and "not installed" in rr["supply_chain_detail"]
    assert any(a["label"] == "Supply-chain review (not screened)" and a["group_name"] == "Contracts" for a in chain(rn)), chain(rn)
    ok("supply-chain module missing: status not_screened and a Supply-chain review step is added (never a silent pass)")
    # pages + RBAC
    for path in ("/finance/budget", "/finance/rules", "/approvals/delegations"): assert CL["pp_cust"].get(path).status_code == 403, path
    assert CL["pp_req"].get("/finance/budget").status_code == 403 and CL["pp_req"].get("/approvals/delegations").status_code == 200
    rp = CL["pp_fin"].get(f"/finance/rules?rid={r1}"); assert rp.status_code == 200 and "Simulator" in rp.text
    dp = CL["pp_req"].get(f"/finance/requests/{r2}/details"); assert dp.status_code == 200 and "Approval chain preview" in dp.text and "q2.pdf" in dp.text
    assert CL["pp_other"].get(f"/finance/requests/{r2}/details").status_code == 404
    assert "/details" in CL["pp_req"].get(f"/finance/requests/{r2}").text
    bad = CL["pp_fin"].post("/finance/rules", data={"name": "typo", "match": '{"amount_min": 5}', "steps": '[{"kind": "group", "ref": "Finance"}]', "csrf_token": TK["pp_fin"]}, follow_redirects=False)
    assert "Unknown match keys" in urllib.parse.unquote_plus(bad.headers.get("location", ""))
    assert CL["pp_adm"].post("/finance/rules/mode", data={"mode": "v2", "csrf_token": TK["pp_adm"]}, follow_redirects=False).status_code in (302, 303)
    ok("pages: budget / rules / delegations / request details render; customer-side 403; other tenant 404; rule editor refuses unknown keys")
    print("ALL P2P UNIT PASS")

if __name__ == "__main__": test_p2p()
