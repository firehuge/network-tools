"""Security batch 1 (items 1-3): /export and /api honour active filters and tenancy; XLSX and CSV cells that start with a formula
trigger are neutralised; /api/audit enforces the same global-admin rule as /export/audit. Script style (own temp DB), no network."""
import os, sys, tempfile, re, io, csv, json
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT)
from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, hashpw, q, now
def ok(m): print("PASS", m)
PW = "Pw-12345678!x"
FORMULA = '=HYPERLINK("http://x.invalid","click")'

def login(cl, un):
    t = cl.get("/login").text; m = re.search(r'name="csrf_token" value="([^"]+)"', t)
    cl.post("/login", data={"username": un, "password": PW, **({"csrf_token": m.group(1)} if m else {})})

with TestClient(app) as plat, TestClient(app) as ta, TestClient(app) as tb:
    for un, g, pa in (("padm", "Admin", 1), ("ta", "Network", 0), ("tb", "Network", 0)):
        ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)", (un, hashpw(PW), un, f"{un}@x.invalid", g, pa))
    O = {}
    for n in ("A", "B"):
        O[n] = ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", (f"Org {n}", None, now()))
    ex("INSERT INTO org_members(username,org_id,role) VALUES(?,?,?)", ("ta", O["A"], "tenant_admin"))
    ex("INSERT INTO org_members(username,org_id,role) VALUES(?,?,?)", ("tb", O["B"], "readonly"))
    def tk(title, status, org, grp="Network"):
        return ex("INSERT INTO tickets(title,description,requester,group_name,priority,status,created,org_id) VALUES(?,?,?,?,?,?,?,?)", (title, "d", "r", grp, "P3", status, now(), org))
    tk("A-open-1", "New", O["A"]); tk("A-open-2", "New", O["A"]); tk("A-closed", "Closed", O["A"], "Server"); tk(FORMULA, "New", O["A"]); tk("B-secret-ticket", "New", O["B"])
    ex("INSERT INTO audit(ts,who,action) VALUES(?,?,?)", (now(), "someone", "AUDIT-MARKER-global"))
    login(plat, "padm"); login(ta, "ta"); login(tb, "tb")

    def rows(cl, url):
        r = cl.get(url); assert r.status_code == 200, (url, r.status_code)
        # ignore demo tickets the isolated e2e server seeds (MMIT_E2E=1); this test counts only the rows it created
        return [x for x in csv.DictReader(io.StringIO(r.content.decode("utf-8-sig"))) if not (x.get("title") or "").startswith("DEMO: ")]

    # --- item 1: filters honoured, tenancy respected
    allr = rows(plat, "/export/tickets?fmt=csv"); assert len(allr) == 5; ok("unfiltered export keeps every row for a global admin")
    r = rows(plat, "/export/tickets?fmt=csv&f_status==Closed"); assert [x["title"] for x in r] == ["A-closed"], r; ok("export honours =exact column filter")
    r = rows(plat, "/export/tickets?fmt=csv&f_status=!=New"); assert [x["title"] for x in r] == ["A-closed"]; ok("export honours != filter")
    r = rows(plat, "/export/tickets?fmt=csv&f_title=open"); assert sorted(x["title"] for x in r) == ["A-open-1", "A-open-2"]; ok("export honours contains filter")
    r = rows(plat, "/export/tickets?fmt=csv&q=secret"); assert [x["title"] for x in r] == ["B-secret-ticket"]; ok("export honours q keyword search")
    r = rows(plat, "/export/tickets?fmt=csv&f_group_name=Network&sort=title&dir=desc&cols=title,status"); assert list(r[0].keys()) == ["title", "status"] and [x["title"] for x in r][0] > [x["title"] for x in r][-1]; ok("export honours cols, sort and dir")
    assert plat.get("/export/tickets?fmt=csv&f_nosuchcolumn=x").status_code == 400; ok("filter on a column the export lacks -> 400, never a silent unfiltered export")
    a = rows(ta, "/export/tickets?fmt=csv"); assert "B-secret-ticket" not in [x["title"] for x in a] and len(a) == 4; ok("tenant A export never contains tenant B rows")
    assert "B-secret-ticket" not in ta.get("/export/tickets?fmt=csv&q=secret").text; ok("tenant A + keyword filter cannot reach tenant B rows")
    b = rows(tb, "/export/tickets?fmt=csv"); assert [x["title"] for x in b] == ["B-secret-ticket"]; ok("tenant B sees only its own rows")
    j = ta.get("/api/tickets?f_status==Closed").json(); assert [x["title"] for x in j] == ["A-closed"]; ok("/api/<report> honours the same filters and tenancy")

    # --- item 2: formula injection (CSV + XLSX)
    csvt = plat.get("/export/tickets?fmt=csv").content.decode("utf-8-sig"); assert "\n=HYPERLINK" not in csvt and ",=HYPERLINK" not in csvt and "'=HYPERLINK" in csvt; ok("CSV neutralises a leading =")
    from openpyxl import load_workbook
    r = plat.get("/export/tickets?fmt=xlsx"); assert r.status_code == 200
    ws = load_workbook(io.BytesIO(r.content)).active
    cells = [c for row in ws.iter_rows() for c in row if isinstance(c.value, str) and "HYPERLINK" in c.value]
    assert cells and all(c.data_type == "s" and c.value.startswith("'=") for c in cells), [(c.data_type, c.value) for c in cells]; ok("XLSX: =HYPERLINK cell is stored as text with a leading apostrophe, never a formula")
    from openpyxl import Workbook
    from app import csvsafe
    csvsafe.install()
    wb = Workbook(); w = wb.active
    for v in ("=1+1", "+1+1", "-1+1", "@SUM(1)", "\t=1", "\r=1", "plain", "-3.5", "+12", 7, None):
        w.append([v])
    got = [(c.value, c.data_type) for (c,) in w.iter_rows()]
    assert [g[0] for g in got[:6]] == ["'=1+1", "'+1+1", "'-1+1", "'@SUM(1)", "'\t=1", "'\r=1"] and all(g[1] == "s" for g in got[:6]); assert got[6][0] == "plain" and got[7][0] == "-3.5" and got[8][0] == "+12" and got[9][0] == 7; ok("every openpyxl worksheet append is guarded centrally; plain text and numbers untouched")

    # --- item 3: /api/audit
    for cl, who in ((ta, "tenant admin"), (tb, "read-only member")):
        assert cl.get("/api/audit").status_code == 403 and cl.get("/export/audit").status_code == 403, who
        assert "AUDIT-MARKER-global" not in cl.get("/api/audit").text
    ok("/api/audit and /export/audit both 403 for tenant users, nothing leaked")
    __import__("app.main", fromlist=["x"])._EXPORT_HITS.clear()  # the 10/min export limiter is tested in test_export_formats
    r = plat.get("/api/audit"); assert r.status_code == 200 and "AUDIT-MARKER-global" in r.text and plat.get("/export/audit").status_code == 200; ok("global admin keeps /api/audit and /export/audit")
    anon = TestClient(app); assert anon.get("/api/audit", follow_redirects=False).status_code in (302, 303, 401, 403) and anon.get("/export/tickets", follow_redirects=False).status_code in (302, 303, 401, 403); ok("signed out -> no data")
    # --- extras: viewer path, customer-only accounts, Jira/MS Project honour filters, export links carry the page's filters
    assert ta.get("/reports/view/audit").status_code == 403 and ta.get("/reports/view/audit/export?fmt=csv").status_code == 403; ok("report viewer and its export also refuse audit for tenants")
    assert plat.get("/reports/view/audit").status_code == 200; ok("global admin keeps the audit report viewer")
    ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,0)", ("cust1", hashpw(PW), "c", "c@x.invalid", "Customer"))
    ex("INSERT INTO org_members(username,org_id,role) VALUES(?,?,?)", ("cust1", O["A"], "operator"))
    with TestClient(app) as cu:
        login(cu, "cust1")
        for path in ("/export/tickets?fmt=csv", "/api/tickets", "/api/assets", "/export/audit", "/api/audit"):
            assert cu.get(path).status_code == 403, path
    ok("portal (customer-only) accounts cannot read /export or /api reports")
    jr = list(csv.DictReader(io.StringIO(plat.get("/export/tickets?fmt=jira&f_status==Closed").content.decode("utf-8-sig")))); assert [x["Summary"] for x in jr] == ["A-closed"]; ok("Jira export honours filters")
    jr = list(csv.DictReader(io.StringIO(ta.get("/export/tickets?fmt=jira").content.decode("utf-8-sig")))); assert "B-secret-ticket" not in [x["Summary"] for x in jr]; ok("Jira export respects tenancy")
    html = plat.get("/tickets?f_status==Closed&q=A-").text
    assert "/export/tickets?fmt=csv&amp;f_status=%3DClosed&amp;q=A-" in html or "/export/tickets?fmt=csv&f_status=%3DClosed&q=A-" in html, re.findall(r'/export/tickets[^"]*', html)[:3]; ok("tickets page export links carry the active list filters")
print("ALL SECURITY-BATCH-1 EXPORT TESTS PASS")
