"""People & Org Directory + Confidential HR cases (ISO/IEC 20000-1:2018 5.3 / 7.2 / 8.6.2 / 8.7.3; ITIL Version 5).
Directory CRUD + manager cycle prevention + org chart + team / customer memberships (suggestions only, never auto-granted) + assigned
stockroom hardware; HR encryption at rest (raw SQLite has no plaintext); strict 404 isolation for non-HR staff AND global admins not in HR;
requester sees own cases and never internal HR notes; SSN / card guardrail (hard reject on People / HR, soft warning on tickets);
Send to IT (REQ) strips HR notes, details and separation reason; Ctrl-K never returns HR cases; CSRF; migration idempotence."""
import os, sys, tempfile, re, pathlib, sqlite3
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = pathlib.Path(__file__).resolve().parent.parent; sys.path.insert(0, str(ROOT))
from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, hashpw, q, conn
def ok(m): print("PASS", m)
PW = "Pw-12345678!x"
MARK = "zq-hr-marker-7731"; NOTE = "zq-internal-note-4410"; REASON = "zq-separation-reason-9902"

def test_pii_guard_pure():
    from app.p4 import pii_guard as G
    hits = {"123-45-6789": ["ssn"], "my SSN is 123456789": ["ssn"], "social security 123 45 6789": ["ssn"], "4111 1111 1111 1111": ["card"], "5500-0000-0000-0004": ["card"]}
    miss = ["call 555-123-4567", "123-45-678", "2026-12-13", "10.20.30.40", "ticket 123456789", "4111 1111 1111 1112", "0000000000000", "serial 1234567890123"]
    for t, r in hits.items(): assert G.check(t) == r, t
    for t in miss: assert G.check(t) == [], t
    assert G.luhn("79927398713") and not G.luhn("79927398710")
    ok("pii_guard: SSN dashed + labelled 9-digit, Luhn cards; near-misses (phones, dates, IPs, 8-digit, bad Luhn, repeated digits) pass")

def test_only_hr_module_reads_hr_tables():
    bad = [p.name for p in (ROOT / "app").rglob("*.py") if p.name != "hr.py" and re.search(r"\bhr_(cases|notes|activity)\b", p.read_text(errors="replace"))]
    assert not bad, bad
    ok("static: no module except app/p4/hr.py references hr_cases / hr_notes / hr_activity (search, reports, exports, API cannot reach them)")

def test_people_hr():
  with TestClient(app, raise_server_exceptions=True):
    import app.main as _M, app.p4 as _p4
    for _m in _p4.mods(): _M.T.env.globals.update(getattr(_m, "JINJA", {}))
    from app.p4 import people as PE, hr as HR, tenancy as ten
    from app import nav
    PE.migrate(); PE.migrate(); HR.migrate(); HR.migrate()
    assert q("SELECT COUNT(*) n FROM teams", one=True)["n"] == 6 and [t["name"] for t in q("SELECT name FROM teams ORDER BY lower(name)")] == ["Finance", "Help Desk", "ISSO", "Network", "PM", "Server"]
    ok("migrations idempotent (run twice): six function teams seeded once with matching ticket queues")
    cols = " ".join(r["name"] for r in q("PRAGMA table_info(people)")).lower()
    assert not any(x in cols for x in ("ssn", "birth", "dob", "salary", "pay", "bank", "home", "medical")); ok("people schema has no SSN / DOB / home address / pay / banking / medical columns")
    from app.db import GROUPS, canon_groups
    assert "HR" in GROUPS and canon_groups("human resources") == ["HR"] and "HR" in nav.STAFF_ROLES; ok("HR is an official staff group (aliases hr / human resources)")
    oa = ex("INSERT INTO orgs(name, parent_id, ts) VALUES('PH Org A', NULL, '2026-01-01')")
    for un, grp, plat in (("ph_adm", "Admin", 1), ("ph_hr", "HR", 0), ("ph_emp", "Network", 0), ("ph_hd", "Help Desk", 0), ("ph_cust", "Customer", 0)):
        ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)", (un, hashpw(PW), un, un + "@x.invalid", grp, plat))
    with conn() as k: k.execute("INSERT INTO org_members(username, org_id, role) VALUES('ph_cust', ?, 'viewer')", (oa,))
    def login(cl, un):
        tx = cl.get("/login").text; m = re.search(r'name="csrf_token" value="([^"]+)"', tx)
        cl.post("/login", data={"username": un, "password": PW, **({"csrf_token": m.group(1)} if m else {})})
    def tok(cl): return (re.search(r'name="csrf-token" content="([^"]+)"', cl.get("/about").text) or [None, ""])[1]
    C = {un: TestClient(app) for un in ("ph_adm", "ph_hr", "ph_emp", "ph_hd", "ph_cust")}
    for un, cl in C.items(): login(cl, un)
    TK = {un: tok(cl) for un, cl in C.items()}
    P = lambda un, url, **d: C[un].post(url, data={**d, "csrf_token": TK[un]}, follow_redirects=False)
    loc = lambda r: __import__("urllib.parse").parse.unquote_plus(r.headers.get("location", ""))
    # ---- CSRF
    assert C["ph_hr"].post("/people/new", data={"full_name": "No Token"}, follow_redirects=False).status_code == 403 and not q("SELECT 1 FROM people WHERE full_name='No Token'", one=True)
    assert C["ph_emp"].post("/hr/new", data={"category": "Other", "title": "x"}, follow_redirects=False).status_code == 403
    ok("CSRF: People and HR POSTs without a token are refused (403) and change nothing")
    # ---- directory CRUD
    pid = lambda r: int(loc(r).split("/people/")[1].split("?")[0])
    ceo = pid(P("ph_hr", "/people/new", full_name="Ada Chief", title="Director", department="Operations", location="HQ", work_email="ada@x.invalid"))
    mgr = pid(P("ph_hr", "/people/new", full_name="Ben Manager", title="Network Manager", department="Network", location="HQ", manager_id=str(ceo)))
    eng = pid(P("ph_adm", "/people/new", full_name="Cy Engineer", title="Engineer", department="Network", location="Remote", manager_id=str(mgr), username="ph_emp", work_email="ph_emp@x.invalid"))
    assert P("ph_emp", "/people/new", full_name="Nope").status_code == 403; ok("directory: HR and global admin add people; regular staff cannot (403)")
    r = P("ph_hr", f"/people/{ceo}/save", full_name="Ada Chief", status="Active", manager_id=str(eng)); assert r.status_code == 400 and "reports" in r.text
    assert P("ph_hr", f"/people/{ceo}/save", full_name="Ada Chief", status="Active", manager_id=str(ceo)).status_code == 400
    assert q("SELECT manager_id FROM people WHERE id=?", (ceo,), one=True)["manager_id"] is None and PE.would_cycle(mgr, eng) and not PE.would_cycle(eng, ceo)
    ok("manager cycle prevention: self-manager and subtree loops rejected (400), data unchanged")
    assert P("ph_emp", f"/people/{eng}/save", work_phone="555-0100", location="Remote", timezone="America/Chicago", title="Hacked").status_code == 303
    e = q("SELECT * FROM people WHERE id=?", (eng,), one=True); assert e["work_phone"] == "555-0100" and e["title"] == "Engineer"
    assert P("ph_emp", f"/people/{mgr}/save", work_phone="1").status_code == 403; ok("self-service: own work phone / location / timezone only; title untouched; others' records 403")
    roots, kids = PE.tree(q("SELECT * FROM people")); assert [r["full_name"] for r in roots][0] == "Ada Chief" and [k["id"] for k in kids[mgr]] == [eng]
    oc = C["ph_emp"].get("/people/org-chart"); assert oc.status_code == 200 and "Cy Engineer" in oc.text and "<details" in oc.text and "/static/orgchart.js" in oc.text
    assert "Cy Engineer" not in C["ph_emp"].get("/people/org-chart?dept=Operations").text and C["ph_emp"].get("/people/org-chart.json").json()
    assert not re.search(r"https?://", (ROOT / "app/static/orgchart.js").read_text() + (ROOT / "app/templates/people_org.html").read_text())
    ok("org chart: tree from manager links, department filter, collapsible <details> (no-JS), offline (no external URLs)")
    d = C["ph_emp"].get("/people?q=engineer").text; assert "Cy Engineer" in d and "Ada Chief" not in d; assert "Cy Engineer" in C["ph_emp"].get("/people.csv").text
    # ---- teams / customers: suggestions only
    net = q("SELECT id FROM teams WHERE name='Network'", one=True)["id"]; srv = q("SELECT id FROM teams WHERE name='Server'", one=True)["id"]
    assert P("ph_hr", f"/people/{eng}/team", team_id=str(srv), member_role="Lead").status_code == 303
    assert P("ph_hr", f"/people/{eng}/team", team_id=str(net)).status_code == 303 and P("ph_hr", f"/people/{eng}/customer", org_id=str(oa)).status_code == 303
    assert q("SELECT groups FROM users WHERE username='ph_emp'", one=True)["groups"] == "Network" and not q("SELECT 1 FROM org_members WHERE username='ph_emp'", one=True)
    sg = q("SELECT * FROM people_sync_queue WHERE username='ph_emp' AND status='Pending' ORDER BY id"); assert {s["kind"] for s in sg} == {"role", "customer"} and len(sg) == 2
    assert [m["username"] for m in PE.queue_members("Server")] == ["ph_emp"] and PE.queue_members("Server", org_id=oa) and not PE.queue_members("Finance")
    assert P("ph_hr", f"/people/suggestions/{sg[0]['id']}", action="apply").status_code == 403
    assert P("ph_adm", f"/people/suggestions/{sg[0]['id']}", action="apply").status_code == 303 and "Server" in q("SELECT groups FROM users WHERE username='ph_emp'", one=True)["groups"]
    ok("teams + customer memberships: feed queue / routing pickers; role and customer access only as suggestions; a global admin applies one at a time")
    # ---- stockroom hardware on profile
    aid = ex("INSERT INTO assets(name, model, serial, lifecycle_state, assigned_to) VALUES('LT-0042', 'Laptop 14', 'SN-PH-1', 'Assigned', 'Cy Engineer')")
    ex("INSERT INTO assets(name, lifecycle_state, assigned_to) VALUES('LT-OLD', 'Retired', 'Cy Engineer')")
    pv = C["ph_adm"].get(f"/people/{eng}").text; assert "LT-0042" in pv and "SN-PH-1" in pv and "LT-OLD" not in pv; assert "LT-0042" not in C["ph_cust"].get(f"/people/{eng}").text
    ok("profile card shows hardware assigned in the stockroom (Assigned only, viewer's tenant scope)")
    # ---- guardrail
    for url, data in (("/people/new", {"full_name": "Dee 123-45-6789"}), (f"/people/{eng}/save", {"work_phone": "4111 1111 1111 1111"}), ("/hr/new", {"category": "Other", "title": "help", "body": "my ssn 123456789"})):
        r = P("ph_hr", url, **data); assert r.status_code == 400 and "Social Security" in r.text, (url, r.status_code)
    assert not q("SELECT 1 FROM people WHERE full_name LIKE 'Dee%'", one=True) and q("SELECT COUNT(*) n FROM hr_cases", one=True)["n"] == 0
    assert q("SELECT COUNT(*) n FROM audit WHERE action LIKE 'pii_guard hit%'", one=True)["n"] >= 3 and not q("SELECT 1 FROM audit WHERE action LIKE '%123-45-6789%' OR action LIKE '%4111%'", one=True)
    r = P("ph_adm", "/tickets/new", title="Printer jam", description="card 4111 1111 1111 1111 left by printer"); assert r.status_code == 303 and "Social Security or payment card" in loc(r) and q("SELECT 1 FROM tickets WHERE title='Printer jam'", one=True)
    assert "pii-notice" in C["ph_emp"].get("/tickets/new").text and "piiwarn.js" in C["ph_emp"].get("/tickets/new").text
    ok("SSN / card guardrail: hard 400 with plain-English message on People + HR (nothing stored, audit has rule only); soft non-blocking warning on tickets")
    # ---- HR cases: encryption + isolation
    r = P("ph_emp", "/hr/new", category="Offboarding", title=f"Leaving {MARK}", body=f"details {MARK}", reason=REASON, subject_person_id=str(eng), effective_date="2027-02-26")
    cid = int(loc(r).split("/hr/")[1].split("?")[0]); no = q("SELECT case_no FROM hr_cases WHERE id=?", (cid,), one=True)["case_no"]; assert re.match(r"HR-\d{4}-0001$", no)
    assert P("ph_hr", f"/hr/{cid}/reply", note=f"internal {NOTE}", visibility="internal").status_code == 303
    assert P("ph_hr", f"/hr/{cid}/reply", note="We received your request", visibility="requester").status_code == 303
    raw = sqlite3.connect(os.environ["ITOPS_DB"]); dump = "\n".join(raw.iterdump()); raw.close()
    assert MARK not in dump and NOTE not in dump and REASON not in dump and "We received your request" not in dump
    assert HR.dec(q("SELECT title_enc FROM hr_cases WHERE id=?", (cid,), one=True)["title_enc"]) == f"Leaving {MARK}"
    ok("encryption at rest: raw SQLite dump has no plaintext subject, details, reason, notes or activity (Fernet app key)")
    for un in ("ph_adm", "ph_hd"):
        for path in (f"/hr/{cid}",):
            assert C[un].get(path).status_code == 404, un
        for url, d in ((f"/hr/{cid}/reply", {"note": "x"}), (f"/hr/{cid}/update", {"status": "Closed"}), (f"/hr/{cid}/send-to-it", {})):
            assert P(un, url, **d).status_code == 404, (un, url)
        assert MARK not in C[un].get("/hr").text and MARK not in C[un].get("/hr?view=queue").text
    assert C["ph_cust"].get(f"/hr/{cid}").status_code == 403 and C["ph_cust"].get("/hr").status_code == 403 and C["ph_cust"].get("/people").status_code == 403
    assert C["ph_adm"].get("/hr/999999").status_code == 404
    ok("strict isolation: global admin NOT in HR and Help Desk get 404 on the case and every case action; queue hidden; customers 403 on /people and /hr")
    rq = C["ph_emp"].get(f"/hr/{cid}").text; assert MARK in rq and "We received your request" in rq and NOTE not in rq and REASON not in rq
    assert MARK in C["ph_emp"].get("/hr").text and "HR queue" not in C["ph_emp"].get("/hr").text
    hq = C["ph_hr"].get("/hr?view=queue").text; assert MARK in hq and NOTE in C["ph_hr"].get(f"/hr/{cid}").text
    assert P("ph_emp", f"/hr/{cid}/update", status="Closed").status_code == 404
    ok("requester sees own case + requester-visible replies only (never internal notes or reason); HR sees queue + notes; requester cannot manage")
    # ---- never in tickets / search / approvals / drawer / portal
    for un in ("ph_adm", "ph_hd", "ph_emp", "ph_hr"):
        for path in ("/tickets", "/api/search/quick?q=Leaving", f"/api/search/quick?q={no}", "/api/activity/drawer", "/approvals", "/portal", "/search?q=Leaving", "/audit"):
            r = C[un].get(path); assert MARK not in r.text and NOTE not in r.text, (un, path)
    assert any(x["href"] == "/hr?view=queue" for x in C["ph_hr"].get("/api/activity/drawer").json()["notifications"])
    assert not any("HR" in x["sub"] for x in C["ph_adm"].get("/api/activity/drawer").json()["notifications"])
    assert any(x["type"] == "Person" for x in C["ph_emp"].get("/api/search/quick?q=Engineer").json()["results"]) and not any(x["type"] == "Person" for x in C["ph_cust"].get("/api/search/quick?q=Engineer").json()["results"])
    ok("HR cases never appear in tickets, Ctrl-K, approvals, portal, search or audit; drawer shows HR members only a count; Ctrl-K finds people (not for customers)")
    # ---- Send to IT
    assert P("ph_hr", f"/hr/{cid}/send-to-it").status_code == 303
    t = q("SELECT * FROM tickets WHERE id=(SELECT it_ticket_id FROM hr_cases WHERE id=?)", (cid,), one=True)
    blob = t["title"] + t["description"]
    assert t["ticket_key"].startswith("REQ-") and t["ticket_type"] == "Service Request" and t["group_name"] == "Help Desk"
    assert "Offboarding" in t["title"] and "Cy Engineer" in blob and "LT-0042" in blob and "Network" in blob and "PH Org A" in blob and "2027-02-26" in blob
    assert MARK not in blob and NOTE not in blob and REASON not in blob and "received your request" not in blob
    assert P("ph_hr", f"/hr/{cid}/send-to-it").status_code == 303 and q("SELECT COUNT(*) n FROM tickets WHERE source='hr'", one=True)["n"] == 1
    assert q("SELECT status FROM people WHERE id=?", (eng,), one=True)["status"] == "Offboarding"
    assert P("ph_emp", f"/people/{mgr}/send-to-it", kind="Onboarding").status_code == 403
    r = P("ph_hr", f"/people/{mgr}/send-to-it", kind="Onboarding", effective_date="2027-03-01"); assert r.status_code == 303 and "REQ-" in loc(r)
    assert not q("SELECT 1 FROM audit WHERE action LIKE ?", (f"%{MARK}%",), one=True)
    ok("Send to IT: one REQ (Help Desk) with work details, teams, customers and hardware; HR notes, details and separation reason stripped; idempotent; profile button HR / admin only")
    # ---- tenancy + nav
    assert ten.MODULE_ACCESS["/people"] == "tenant" and ten.MODULE_ACCESS["/hr"] == "tenant" and "people" in ten.ORG_TABLES
    labels = [l for _h, l in nav.HUBS["people"]]; assert labels[:3] == ["HR requests", "People directory", "Org chart"]
    hub = [t["l"] for t in __import__("app.p4.qol", fromlist=["hub_for"]).hub_for({"username": "ph_emp", "group_list": ["Network"]}, "/people")]; assert hub == ["HR requests", "People directory", "Org chart"], hub
    assert nav.default_workspace({"username": "x", "group_list": ["HR"]}) == "people" and nav.default_workspace({"is_platform_admin": True}) == "all"
    ok("tenancy inventory, alphabetical People hub tabs, People / HR workspace (global admins stay on All Tools)")
