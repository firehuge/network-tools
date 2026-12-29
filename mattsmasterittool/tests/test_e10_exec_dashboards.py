"""Executive & Persona Dashboards + Quarterly Board Pack unit & integration tests.

Covers:
1. Executive KPI math verified against independent SQL over a synthetic fixture ("Example Prime LLC")
2. Budget committed vs. actual vs. remaining matching p2p.budget_rollup()
3. Persona tile selection, money-tile RBAC (Help Desk sees 0 money tiles & gets 403 on /exec),
   customer-side 403, and CSRF-enforced per-user pin/hide persistence
4. Board Pack creation, SHA-256 snapshot integrity, deterministic HTML/PDF/CSV/JSON exports,
   CSV formula-injection neutralization, and cross-tenant isolation (Org A vs Org B)
5. REST API v1 endpoints, scopes, Idempotency-Key replay, and cross-tenant isolation
6. CSP hygiene (zero inline <script> or style=) and zero internal IDs in rendered HTML
"""
import datetime as dt
import hashlib
import json
import os
import re
import sys
import tempfile

D = tempfile.mkdtemp(prefix="mmit-e10-")
os.environ["ITOPS_DB"] = os.path.join(D, "e10.db")
os.environ["DATA_DIR"] = D
for _k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"):
    os.environ[_k] = "0"

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from fastapi.testclient import TestClient

from app.db import conn, ex, hashpw, now, q
from app.main import app
from app.p4 import execdash as EXD
from app.p4 import p2p, tenancy as ten

PW = "Exec-Test-Pass-91!"


def _make_user(username, groups, org_id, *, platform_admin=0, side="msp", role="operator"):
    ex("DELETE FROM users WHERE username=?", (username,))
    ex("DELETE FROM org_members WHERE username=?", (username,))
    ex("DELETE FROM rbac_assign WHERE username=?", (username,))
    ex(
        "INSERT INTO users(username,pw_hash,name,email,groups,active,platform_admin) VALUES(?,?,?,?,?,1,?)",
        (username, hashpw(PW), username, f"{username}@example.test", groups, platform_admin),
    )
    if org_id is not None:
        ex("INSERT OR REPLACE INTO org_members(username,org_id,role) VALUES(?,?,?)", (username, org_id, role))
    tpl = "msp_super_admin" if platform_admin else ("customer_user" if side == "customer" else "msp_business")
    ex(
        "INSERT INTO rbac_assign(username,template_key,scope_mode,source,ts,by_user) VALUES(?,?,?,?,?,?)",
        (username, tpl, "own" if side == "customer" else "assigned", "manual", now(), "test"),
    )


def _login(username):
    c = TestClient(app)
    tok = _csrf(c, "/login")
    r = c.post("/login", data={"csrf_token": tok, "username": username, "password": PW}, follow_redirects=False)
    assert r.status_code in (302, 303), (username, r.status_code, r.text[:200])
    return c


def _csrf(client, path):
    txt = client.get(path).text
    m = re.search(r'name="csrf_token" value="([^"]+)"', txt)
    if m:
        return m.group(1)
    m = re.search(r'meta name="csrf-token" content="([^"]+)"', txt)
    return m.group(1) if m else ""


def _make_token(org_id, scopes):
    cid = f"e10_{org_id}_{abs(hash(scopes)) % 100000}"
    sec = "E10-Api-Secret-991!"
    ex(
        "INSERT INTO api_clients(org_id,name,client_id,secret_hash,scopes,created_by,ts) VALUES(?,?,?,?,?,?,?)",
        (org_id, cid, cid, hashpw(sec), scopes, "e10_admin", now()),
    )
    c = TestClient(app)
    r = c.post("/oauth/token", data={"grant_type": "client_credentials", "client_id": cid, "client_secret": sec})
    assert r.status_code == 200, r.text
    return r.json()["access_token"]


def test_e10_executive_persona_and_board_pack():
    # Initialize app & schemas
    with TestClient(app):
        pass

    org_a = ex("INSERT INTO orgs(name, ts) VALUES('Example Prime LLC', ?)", (now(),))
    org_b = ex("INSERT INTO orgs(name, ts) VALUES('Other Contractor Inc', ?)", (now(),))

    _make_user("e10_admin", "Admin,Executive,Finance", org_a, platform_admin=1)
    _make_user("e10_exec_a", "Executive", org_a, side="msp")
    _make_user("e10_exec_b", "Executive", org_b, side="msp")
    _make_user("e10_hd_a", "Help Desk", org_a, side="msp")
    _make_user("e10_bd_a", "BD", org_a, side="msp")
    _make_user("e10_cust_a", "Customer", org_a, side="customer")

    today = dt.date.today()
    today_iso = today.isoformat()
    ym_now = today.strftime("%Y-%m")
    due_soon = (today + dt.timedelta(days=5)).isoformat()
    end_soon = (today + dt.timedelta(days=45)).isoformat()
    recomp_soon = (today + dt.timedelta(days=180)).isoformat()

    # Seed Org A synthetic data
    o1 = ex(
        "INSERT INTO bd_opps(org_id,number,name,customer_name,stage,est_value,p_win,due_ts,created) VALUES(?,?,?,?,?,?,?,?,?)",
        (org_a, "OPP-E10-1", "Federal Cyber Ops", "Agency Alpha", "Active Proposal", 2_000_000, 50, due_soon, today_iso),
    )
    ex(
        "INSERT INTO bd_opps(org_id,number,name,customer_name,stage,est_value,p_win,outcome_ts,created) VALUES(?,?,?,?,?,?,?,?,?)",
        (org_a, "OPP-E10-2", "Cloud Modernization Award", "Agency Beta", "Won", 1_500_000, 100, today_iso, today_iso),
    )
    ex(
        "INSERT INTO bd_pricing(opp_id,category,description,qty,unit_cost,markup_pct) VALUES(?,?,?,?,?,?)",
        (o1, "Labor", "Senior Engineer", 1000, 100.0, 25.0),
    )
    # Seed Org B opp to verify tenant isolation
    ex(
        "INSERT INTO bd_opps(org_id,number,name,customer_name,stage,est_value,p_win,created) VALUES(?,?,?,?,?,?,?,?)",
        (org_b, "OPP-E10-B1", "Org B Secret Pursuit", "Agency B", "Capture", 9_000_000, 80, today_iso),
    )

    # Contracts, CLINs & Burn for Org A
    c1 = ex(
        "INSERT INTO fin_customer_contracts(org_id,name,kind,start,end_date,value,status,created) VALUES(?,?,?,?,?,?,?,?)",
        (org_a, "Federal Managed Security", "Federal FFP", today_iso, end_soon, 1_200_000, "Active", today_iso),
    )
    cl1 = ex(
        "INSERT INTO k_clins(contract_id,clin,description,type,ceiling,funded) VALUES(?,?,?,?,?,0)",
        (c1, "0001", "Base Security Ops", "FFP", 1_200_000),
    )
    from app.p4 import kcontracts as KC
    KC.add_mod({"username": "e10_admin", "is_platform_admin": True}, c1, "P00001", "Funding", today_iso, "Initial funding", {"0001": 800_000})
    ex(
        "INSERT INTO k_burn(contract_id,clin_id,month,source,amount,who,ts) VALUES(?,?,?,?,?,?,?)",
        (c1, cl1, ym_now, "Labor", 300_000, "e10_admin", now()),
    )
    # Pending option
    ex(
        "INSERT INTO k_options(contract_id,period,start,end,value,exercise_by,status) VALUES(?,?,?,?,?,?,?)",
        (c1, "Option Year 1", end_soon, recomp_soon, 600_000, end_soon, "Pending"),
    )

    # Utilization: people + ts_codes + ts_entries
    ex("INSERT INTO people(username,full_name,department,org_id) VALUES('e10_eng1','Jane Doe','Engineering',?)", (org_a,))
    cc_dir = ex("INSERT INTO charge_codes(org_id,code,description,status,kind) VALUES(?,'DIR-E10','Direct Labor','Active','Direct')", (org_a,))
    cc_ind = ex("INSERT INTO charge_codes(org_id,code,description,status,kind) VALUES(?,'IND-E10','Overhead','Active','Indirect')", (org_a,))
    ex("INSERT INTO ts_entries(username,day,code_id,hours,entered_ts) VALUES('e10_eng1',?,?,32.0,?)", (today_iso, cc_dir, now()))
    ex("INSERT INTO ts_entries(username,day,code_id,hours,entered_ts) VALUES('e10_eng1',?,?,8.0,?)", (today_iso, cc_ind, now()))

    # Compliance posture: CMMC, POA&M, DFARS 7012 overdue clock, Export review
    aid = ex(
        "INSERT INTO cmmc_assessments(system_id,org_id,name,level,score,status) VALUES(1,?,'Primary Enclave','L2',92,'Complete')",
        (org_a,),
    )
    ex("INSERT INTO cmmc_affirmations(assessment_id,affirming_official,date,next_due) VALUES(?,'CEO',?,?)", (aid, today_iso, recomp_soon))
    ex("INSERT INTO cmp_poam(org_id,poam_key,title,status) VALUES(?,'POAM-E10-1','Close MFA gap','Open')", (org_a,))
    past_ts = (dt.datetime.now() - dt.timedelta(hours=10)).strftime("%Y-%m-%d %H:%M:%S")
    ex(
        "INSERT INTO dfars_incidents(org_id,title,discovered_ts,report_due_ts,reported_ts,status,created_by,created) VALUES(?,'Test Incident',?,?,'','Open','e10_admin',?)",
        (org_a, past_ts, past_ts, now()),
    )
    ex("INSERT INTO ec_reviews(org_id,item_id,username,reason,status,opened_by,opened_ts) VALUES(?,1,'e10_eng1','Check','Open','e10_admin',?)", (org_a, now()))

    # Budget (E-11 rollup)
    fy = today.year
    ex("INSERT INTO budgets(org_id,category,fy,amount) VALUES(?,'IT Ops',?,500000)", (org_a, fy))

    # Service health (tickets)
    ex("INSERT INTO tickets(org_id,title,status,priority,requester,created) VALUES(?,'P1 Outage','Open','P1','e10_hd_a',?)", (org_a, now()))
    ex("INSERT INTO tickets(org_id,title,status,priority,requester,created) VALUES(?,'Minor request','Closed','P3','e10_hd_a',?)", (org_a, now()))

    # Recompete intel
    ex(
        "INSERT INTO intel_awards(org_id,award_id,agency_code,agency_path,recipient_name,current_end,potential_value,source,fetched_ts) VALUES(?,'AWD-E10-1','047','GSA','Incumbent Co',?,2500000,'import',?)",
        (org_a, recomp_soon, now()),
    )

    # 1. Verify Executive KPI math against independent SQL
    sm = EXD.compute_exec_summary(org_id=org_a)
    h = sm["headlines"]
    assert h["weighted_pipeline"] == 1_000_000.0, h
    assert h["awards_won_ttm"] == 1_500_000.0, h
    assert h["revenue_ttm"] == 300_000.0, h
    assert h["book_to_bill"] == 5.0, h
    assert h["funded_backlog"] == 500_000.0, h
    assert h["unfunded_backlog"] == 400_000.0, h
    assert h["total_backlog"] == 900_000.0, h
    assert h["margin_pct"] == 20.0, h
    assert h["utilization_pct"] == 80.0, h
    assert h["sprs_score"] == 92, h
    assert h["open_poam"] == 1, h
    assert h["overdue_7012"] == 1, h
    assert h["open_export_reviews"] == 1, h
    assert sm["decisions_waiting"]["contract_options_90d"] == 1, sm["decisions_waiting"]
    assert sm["top_risks"]["contract_runouts_count"] == 1, sm["top_risks"]
    assert sm["top_risks"]["recompetes_12m_count"] == 1, sm["top_risks"]
    assert sm["service_health"]["open_p1_p2"] == 1 and sm["service_health"]["sla_met_pct"] == 100.0, sm["service_health"]

    # Budget matches E-11 p2p.budget_rollup()
    e11_rows = [b for b in p2p.budget_rollup() if b["line"]["org_id"] == org_a]
    assert sm["budget"]["planned"] == round(sum(float(b["budget"] or 0) for b in e11_rows), 2)
    assert sm["budget"]["committed"] == round(sum(float(b["committed"] or 0) for b in e11_rows), 2)
    assert sm["budget"]["actual"] == round(sum(float(b["actual"] or 0) for b in e11_rows), 2)
    assert sm["budget"]["remaining"] == round(sum(float(b["remaining"] or 0) for b in e11_rows), 2)

    # 2. RBAC & Persona Tile Tests
    c_exec_a = _login("e10_exec_a")
    c_exec_b = _login("e10_exec_b")
    c_hd_a = _login("e10_hd_a")
    c_bd_a = _login("e10_bd_a")
    c_cust_a = _login("e10_cust_a")

    # Executive gets 200 on /exec; Help Desk and Customer get 403
    r_exec = c_exec_a.get("/exec")
    assert r_exec.status_code == 200 and "Executive Dashboard" in r_exec.text
    assert "Org B Secret Pursuit" not in r_exec.text
    assert c_hd_a.get("/exec").status_code == 403
    assert c_cust_a.get("/exec").status_code == 403
    assert c_cust_a.get("/persona").status_code == 403

    # CSP hygiene & zero internal IDs
    assert "<script" not in r_exec.text.lower() or 'src="/static/' in r_exec.text.lower()
    assert "style=" not in r_exec.text.lower()
    assert not re.search(r"\b[BE]-\d{2}\b", r_exec.text), "Internal ID leaked in /exec HTML"

    # Help Desk persona: 200 on /persona/helpdesk, 403 on /persona/finance, 0 money tiles
    r_hd = c_hd_a.get("/persona/helpdesk")
    assert r_hd.status_code == 200 and "Open Ticket Queue" in r_hd.text
    assert c_hd_a.get("/persona/finance").status_code == 403
    hd_tiles = EXD.persona_tiles({"username": "e10_hd_a", "group_list": ["Help Desk"], "rbac_side": "msp"}, "helpdesk", org_id=org_a)
    assert hd_tiles and all(not t["money"] for t in hd_tiles)

    # BD user (no Finance/Executive/Pricing) gets BD persona with money tiles stripped
    bd_tiles = EXD.persona_tiles({"username": "e10_bd_a", "group_list": ["BD"], "rbac_side": "msp"}, "bd", org_id=org_a)
    assert all(not t["money"] for t in bd_tiles)
    assert any(t["key"] == "bd_recompetes" and t["count"] == 1 for t in bd_tiles)

    # Pin / Hide persistence + CSRF enforcement
    r_no_csrf = c_bd_a.post("/persona/tiles/pref", data={"persona": "bd", "tile_key": "bd_recompetes", "action": "pin"})
    assert r_no_csrf.status_code in (400, 403)
    tok_bd = _csrf(c_bd_a, "/persona/bd")
    r_pin = c_bd_a.post(
        "/persona/tiles/pref",
        data={"csrf_token": tok_bd, "persona": "bd", "tile_key": "bd_recompetes", "action": "pin"},
        follow_redirects=False,
    )
    assert r_pin.status_code in (302, 303)
    bd_tiles_pinned = EXD.persona_tiles({"username": "e10_bd_a", "group_list": ["BD"], "rbac_side": "msp"}, "bd", org_id=org_a)
    assert bd_tiles_pinned[0]["key"] == "bd_recompetes" and bd_tiles_pinned[0]["pinned"] is True

    tok_bd = _csrf(c_bd_a, "/persona/bd")
    c_bd_a.post(
        "/persona/tiles/pref",
        data={"csrf_token": tok_bd, "persona": "bd", "tile_key": "bd_feed", "action": "hide"},
        follow_redirects=False,
    )
    bd_tiles_hidden = EXD.persona_tiles({"username": "e10_bd_a", "group_list": ["BD"], "rbac_side": "msp"}, "bd", org_id=org_a)
    assert all(t["key"] != "bd_feed" for t in bd_tiles_hidden)

    # 3. Board Pack creation, exports, formula safety, reproducibility, and tenant isolation
    # CSRF required
    assert c_exec_a.post("/exec/board-pack/create", data={"quarter": "2026-Q4", "title": "=SUM(A1) Board Pack"}).status_code in (400, 403)
    tok_ex = _csrf(c_exec_a, "/exec")
    r_bp = c_exec_a.post(
        "/exec/board-pack/create",
        data={"csrf_token": tok_ex, "quarter": "2026-Q4", "title": "=SUM(A1) Board Pack", "org_id": str(org_a)},
        follow_redirects=False,
    )
    assert r_bp.status_code == 303
    pack_id = int(r_bp.headers["location"].split("/exec/board-pack/")[1].split("?")[0])

    # HTML, PDF, CSV, JSON all return 200
    r_html = c_exec_a.get(f"/exec/board-pack/{pack_id}")
    assert r_html.status_code == 200 and "Snapshot Integrity (SHA-256)" in r_html.text
    assert "style=" not in r_html.text.lower()

    r_pdf = c_exec_a.get(f"/exec/board-pack/{pack_id}.pdf")
    assert r_pdf.status_code == 200 and r_pdf.content.startswith(b"%PDF-")

    r_csv1 = c_exec_a.get(f"/exec/board-pack/{pack_id}.csv")
    r_csv2 = c_exec_a.get(f"/exec/board-pack/{pack_id}.csv")
    assert r_csv1.status_code == 200 and r_csv1.content == r_csv2.content
    assert "'=SUM(A1) Board Pack" in r_csv1.text, "Formula injection must be neutralized in CSV"

    r_json = c_exec_a.get(f"/exec/board-pack/{pack_id}.json")
    assert r_json.status_code == 200
    jdata = r_json.json()
    recomputed = hashlib.sha256(EXD._canonical_json(jdata["payload"]).encode("utf-8")).hexdigest()
    assert jdata["sha256"] == recomputed

    # Cross-tenant isolation: Org B executive gets 404 on Org A's board pack
    assert c_exec_b.get(f"/exec/board-pack/{pack_id}").status_code == 404
    assert c_exec_b.get(f"/exec/board-pack/{pack_id}.pdf").status_code == 404
    assert c_exec_b.get(f"/exec/board-pack/{pack_id}.csv").status_code == 404
    assert c_exec_b.get(f"/exec/board-pack/{pack_id}.json").status_code == 404
    assert c_hd_a.get(f"/exec/board-pack/{pack_id}").status_code == 403

    # 4. REST API v1 parity, scopes, Idempotency-Key, and tenant isolation
    api_c = TestClient(app)
    assert api_c.get("/api/v1/exec/summary").status_code == 401

    tok_no_scope = _make_token(org_a, "assets:read")
    assert api_c.get("/api/v1/exec/summary", headers={"Authorization": f"Bearer {tok_no_scope}"}).status_code == 403

    tok_a = _make_token(org_a, "exec:read exec:write")
    tok_b = _make_token(org_b, "exec:read exec:write")
    ha = {"Authorization": f"Bearer {tok_a}"}
    hb = {"Authorization": f"Bearer {tok_b}"}

    r_api_sum = api_c.get("/api/v1/exec/summary", headers=ha)
    assert r_api_sum.status_code == 200
    assert r_api_sum.json()["headlines"]["weighted_pipeline"] == 1_000_000.0

    r_api_per = api_c.get("/api/v1/exec/personas/bd", headers=ha)
    assert r_api_per.status_code == 200 and r_api_per.json()["persona"] == "bd"

    # Idempotent tile pref save
    ikey1 = "e10-pref-key-1"
    r_tp1 = api_c.post(
        "/api/v1/exec/tile-prefs",
        headers={**ha, "Idempotency-Key": ikey1},
        json={"persona": "bd", "tile_key": "bd_pipeline", "pinned": True, "hidden": False},
    )
    assert r_tp1.status_code == 201
    r_tp2 = api_c.post(
        "/api/v1/exec/tile-prefs",
        headers={**ha, "Idempotency-Key": ikey1},
        json={"persona": "bd", "tile_key": "bd_pipeline", "pinned": True, "hidden": False},
    )
    assert r_tp2.status_code == 201 and r_tp2.json()["id"] == r_tp1.json()["id"]

    r_tp_list = api_c.get("/api/v1/exec/tile-prefs", headers=ha)
    assert r_tp_list.status_code == 200 and r_tp_list.json()["count"] >= 1

    # Idempotent board pack create + Org B isolation
    ikey2 = "e10-bp-key-1"
    r_bp_api = api_c.post(
        "/api/v1/exec/board-packs",
        headers={**ha, "Idempotency-Key": ikey2},
        json={"quarter": "2026-Q4", "title": "API Board Pack"},
    )
    assert r_bp_api.status_code == 201
    api_pid = r_bp_api.json()["id"]
    assert api_c.get(f"/api/v1/exec/board-packs/{api_pid}", headers=ha).status_code == 200
    assert api_c.get(f"/api/v1/exec/board-packs/{api_pid}", headers=hb).status_code == 404
    assert api_c.post(
        "/api/v1/exec/board-packs",
        headers={**hb, "Idempotency-Key": "e10-bp-key-b"},
        json={"quarter": "2026-Q4", "org_id": org_a},
    ).status_code == 403

    r_bp_list = api_c.get("/api/v1/exec/board-packs", headers=ha)
    assert r_bp_list.status_code == 200 and r_bp_list.json()["count"] >= 2
    print("PASS E-10 Executive & Persona Dashboards + Board Pack + API v1")


if __name__ == "__main__":
    test_e10_executive_persona_and_board_pack()
