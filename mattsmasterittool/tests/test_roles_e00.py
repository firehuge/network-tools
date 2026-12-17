"""E-00 business access groups: BD, Contracts, Executive, FSO, Pricing, Proposal, TimeApprover.
Each exists in the official role list (alphabetical) and can be assigned by a global admin; a user who has only one of them is
provider staff, not a portal customer (staff menu gate + MSP side in the access model); existing groups keep their permissions."""
import os, sys, tempfile, re, pathlib
D = tempfile.mkdtemp(prefix="mmit-e00-"); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = pathlib.Path(__file__).resolve().parent.parent; sys.path.insert(0, str(ROOT))
from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, hashpw, q, GROUPS, BUSINESS_GROUPS, canon_groups
from app import nav
from app.p4 import rbac, tenancy as ten
def ok(m): print("PASS", m)
PW = "E00-Roles-Pass-77!"
NEW = ("BD", "Contracts", "Executive", "FSO", "Pricing", "Proposal", "TimeApprover")
OLD = ["Admin", "Network", "Server", "ISSO", "Help Desk", "Finance", "PM", "Auditor", "Customer", "HR"]
# Permission tuples of existing groups, as on main before E-00 (a change here means an existing group's access moved).
OLD_STAFF = {"Admin", "Network", "Server", "ISSO", "Help Desk", "Finance", "PM", "Auditor", "HR"}

with TestClient(app) as boot:
    assert set(NEW) <= set(GROUPS) and set(NEW) == set(BUSINESS_GROUPS); ok("all seven business groups are official roles")
    assert set(OLD) <= set(GROUPS) and len(GROUPS) == len(OLD) + len(NEW); ok("every existing group is still an official role")
    assert GROUPS == sorted(GROUPS, key=str.lower); ok("official role list is alphabetical")
    assert set(NEW) <= nav.STAFF_ROLES and OLD_STAFF <= nav.STAFF_ROLES and "Customer" not in nav.STAFF_ROLES; ok("business groups are staff roles; existing staff roles unchanged")
    for a, g in (("bd", "BD"), ("Time Approver", "TimeApprover"), ("proposals", "Proposal"), ("fso", "FSO")):
        assert canon_groups(a) == [g], a
    ok("aliases map to the official business group names")

    # existing groups: staff/customer classification and access-model side unchanged
    for g in OLD:
        cust = nav.is_customer_only({"username": "x", "group_list": [g]})
        assert cust == (g == "Customer"), g
    for g in ("Network", "Server", "ISSO", "Help Desk", "Finance", "PM", "Auditor", "HR"):
        assert rbac.legacy_template(g, 0, 0, [])[0].startswith("msp_"), g
    assert rbac.legacy_template("Customer", 0, 0, []) == ("customer_user", "own")
    assert rbac.legacy_template("Finance", 0, 0, [])[0] == "msp_business" and rbac.legacy_template("HR", 0, 0, [])[0] == "msp_hr"
    ok("existing groups: staff vs customer classification and template mapping unchanged")

    oa = ex("INSERT INTO orgs(name, parent_id, ts) VALUES('E00 Org A', NULL, '2026-01-01')")
    for un, grp, plat in [("e00_adm", "Admin", 1), ("e00_cust", "Customer", 0), ("e00_net", "Network", 0)] + \
            [("e00_" + g.lower(), g, 0) for g in NEW] + [("e00_mix", "Customer,FSO", 0)]:
        ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)", (un, hashpw(PW), un, un + "@example.invalid", grp, plat))
        if not plat:
            with __import__("app.db", fromlist=["conn"]).conn() as k:
                k.execute("INSERT INTO org_members(username, org_id, role) VALUES(?, ?, 'operator')", (un, oa))
    rbac.migrate()

    def login(un):
        cl = TestClient(app); tx = cl.get("/login").text; m = re.search(r'name="csrf_token" value="([^"]+)"', tx)
        r = cl.post("/login", data={"username": un, "password": PW, **({"csrf_token": m.group(1)} if m else {})}, follow_redirects=True)
        assert "Sign out" in r.text, un; return cl
    def tok(cl): return (re.search(r'name="csrf-token" content="([^"]+)"', cl.get("/about").text) or [None, ""])[1]

    adm = login("e00_adm"); T = tok(adm)
    page = adm.get("/settings").text
    for g in NEW:
        assert f'value="{g}"' in page, g
        un = "e00_new_" + g.lower()
        r = adm.post("/users/save", data={"username": un, "password": PW, "name": un, "groups": g, "csrf_token": T}, follow_redirects=False)
        assert r.status_code in (200, 303), (g, r.status_code)
        assert q("SELECT groups FROM users WHERE username=?", (un,), one=True)["groups"] == g, g
    ok("each business group is offered in the Settings user editor and can be assigned by a global admin")
    r = adm.post("/users/save", data={"username": "e00_nocsrf", "password": PW, "groups": "BD"}, follow_redirects=False)
    assert r.status_code in (400, 403) and not q("SELECT 1 FROM users WHERE username='e00_nocsrf'", one=True); ok("user save without CSRF token is refused")
    det = adm.get("/admin/users").text
    uid = q("SELECT id FROM users WHERE username='e00_bd'", one=True)["id"]
    d = adm.get(f"/admin/users/{uid}").text
    assert all(f">{g}<" in d or f'value="{g}"' in d for g in NEW); ok("business groups are offered as extra roles on Admin > Users")

    # business-only users are staff, not customers
    for g in NEW:
        un = "e00_" + g.lower()
        assert not nav.is_customer_only({"username": un, "group_list": [g]}), g
        assert ten.scope_for_user(un)["msp"] is True, g
        assert rbac.side_of_user_row(q("SELECT * FROM users WHERE username=?", (un,), one=True)) == "msp", g
        cl = login(un)
        r = cl.get("/people", follow_redirects=False)
        assert "This page is for IT staff" not in r.text, (g, r.status_code)
    assert not nav.is_customer_only({"username": "e00_mix", "group_list": ["Customer", "FSO"]})
    ok("a user with only a business group is provider staff (not a portal customer, MSP side)")

    cust = login("e00_cust")
    assert cust.get("/people", follow_redirects=False).status_code == 403; ok("customer-only account is still refused staff pages")
    net = login("e00_net")
    assert net.get("/people", follow_redirects=False).status_code == 200; ok("existing Network staff still open staff pages")

    # follow-up: business-only users are a narrower "MSP Business" scope, not full IT staff
    from app.db import conn as _conn
    ob = ex("INSERT INTO orgs(name, parent_id, ts) VALUES('E00 Org B', NULL, '2026-01-01')")
    ex("INSERT INTO assets(name,type,org_id) VALUES('e00-asset-A','Server',?)", (oa,))
    ex("INSERT INTO assets(name,type,org_id) VALUES('e00-asset-B','Server',?)", (ob,))
    idA = q("SELECT id FROM assets WHERE name='e00-asset-A'", one=True)["id"]; idB = q("SELECT id FROM assets WHERE name='e00-asset-B'", one=True)["id"]
    ADMIN = ("/settings", "/admin/users", "/settings/access", "/orgs", "/setup/customer", "/settings/security", "/settings/sso",
             "/diagnostics", "/settings/backup", "/auditors", "/admin/crypto", "/apidocs")
    IT = ("/netcfg", "/logs", "/monitoring", "/vulns", "/scans", "/compliance", "/compliance/hub", "/findings", "/fwrules", "/ipsec",
          "/ipam", "/certs", "/cloud", "/jobs", "/library", "/frameworks", "/circuits", "/software", "/ports", "/change/cab",
          "/compliance/poam", "/findings/export", "/assets/lifecycle/eol", "/audit", "/vault", "/backups")
    BIZ = ("/", "/assets", "/tickets", "/finance", "/projects", "/reports", "/people", "/changes", "/kb")
    for g in NEW:
        un = "e00_" + g.lower(); cl = login(un)
        assert nav.is_business_only({"username": un, "group_list": [g]}), g
        bad = [p for p in ADMIN + IT if cl.get(p, follow_redirects=False).status_code not in (403, 404)]
        assert not bad, (g, bad)
        menu = cl.get("/", follow_redirects=True).text
        assert not [p for p in ("/netcfg", "/settings", "/admin/users") if f'href="{p}"' in menu], g   # sidebar
        opened = [p for p in BIZ if cl.get(p, follow_redirects=False).status_code == 200]
        assert "/assets" in opened and "/finance" in opened, (g, opened)
        # own tenant yes, other tenant no (direct id, list, search, export)
        assert cl.get(f"/assets/{idA}", follow_redirects=False).status_code == 200, g
        assert cl.get(f"/assets/{idB}", follow_redirects=False).status_code in (303, 403, 404), g
        for p in ("/assets", "/search?q=e00-asset", "/api/search/quick?q=e00-asset", "/assets.csv", "/export/assets.csv", "/reports"):
            t = cl.get(p, follow_redirects=False).text
            assert "e00-asset-B" not in t, (g, p)
        assert ten.scope_for_user(un)["allowed"] == {oa}, g
    ok("business-only users: admin, settings, user management and IT / security / compliance pages answer 403 and are hidden from the menu")
    ok("business-only users: own tenant asset opens; the other tenant's asset is refused and never listed, searched, exported or reported")
    # negative: business-only user cannot change users
    bd = login("e00_bd"); TB = tok(bd)
    r = bd.post("/users/save", data={"username": "e00_escalate", "password": PW, "groups": "Admin", "csrf_token": TB}, follow_redirects=False)
    assert r.status_code in (403, 404) and not q("SELECT 1 FROM users WHERE username='e00_escalate'", one=True); ok("business-only user cannot create users")
    # a business group added to an IT staff role does not narrow that role
    ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES('e00_netbd',?,'x','x@example.invalid','Network,BD',0)", (hashpw(PW),))
    with _conn() as k: k.execute("INSERT INTO org_members(username, org_id, role) VALUES('e00_netbd', ?, 'operator')", (oa,))
    nb = login("e00_netbd")
    assert not nav.is_business_only({"username": "e00_netbd", "group_list": ["Network", "BD"]})
    assert nb.get("/netcfg", follow_redirects=False).status_code == net.get("/netcfg", follow_redirects=False).status_code; ok("Network + BD keeps Network access")

    # Admin decision: business-only users keep /assets, read-only and limited to business fields
    with _conn() as k:
        k.execute("UPDATE assets SET ip='192.0.2.77', serial='SER-SENS-4242', vendor='SensVendor', model='SensModel', os_version='SensOS 9', snmp_community='comm-sens-1', "
                  "owner_group='Finance', cost=4242, po_ref='PO-E00-1', eol_date='2030-01-31', hw_eol_date='2031-02-28', os_eol_date='2029-03-31' WHERE id=?", (idA,))
        k.execute("INSERT INTO contracts(name, kind, renewal_date, asset_id, org_id) VALUES('E00 warranty', 'Warranty', '2032-06-30', ?, ?)", (idA, oa))
    SENS = ("192.0.2.77", "SER-SENS-4242", "SensVendor", "SensModel", "SensOS 9", "comm-sens-1")
    BIZF = ("e00-asset-A", "Finance", "4,242", "PO-E00-1", "2030-01-31", "2031-02-28", "2029-03-31", "2032-06-30")
    for g in NEW:
        cl = login("e00_" + g.lower())
        lst = cl.get("/assets"); det = cl.get(f"/assets/{idA}")
        assert lst.status_code == 200 and det.status_code == 200, (g, lst.status_code, det.status_code)
        for t in (lst.text, det.text):
            miss = [b for b in BIZF if b not in t]; assert not miss, (g, miss, (t[t.find("<table"):t.find("</table>")+8] if "<table" in t else t[:1500]))
            leak = [x for x in SENS if x in t]; assert not leak, (g, leak)
        srch = cl.get("/search?q=e00-asset-A").text; quick = cl.get("/api/search/quick?q=e00-asset-A").text
        assert "e00-asset-A" in srch and "e00-asset-A" in quick, g
        for nm, t in (("srch", srch), ("quick", quick), ("s-ip", cl.get("/search?q=192.0.2.77").text.replace("192.0.2.77", "")), ("q-ip", cl.get("/api/search/quick?q=192.0.2.77").text.replace("192.0.2.77", "")), ("s-ser", cl.get("/search?q=SER-SENS-4242").text.replace("SER-SENS-4242", ""))):
            leak = [x for x in SENS if x in t]; assert not leak, (g, nm, leak, [t[max(0, t.find(x)-200):t.find(x)+80] for x in leak])
        assert "e00-asset-A" not in cl.get("/search?q=192.0.2.77").text, g
        csvt = cl.get("/export/assets").text
        assert "PO-E00-1" in csvt and "e00-asset-A" in csvt and not [x for x in SENS if x in csvt], (g, csvt[:600], cl.get("/export/assets", follow_redirects=False).status_code)
        import io as _io, openpyxl as _ox
        wb = _ox.load_workbook(_io.BytesIO(cl.get("/export/assets?fmt=xlsx").content)); xs = " ".join(str(c.value) for row in wb.active.iter_rows() for c in row)
        assert "PO-E00-1" in xs and not [x for x in SENS if x in xs], g
        js = cl.get("/export/assets?fmt=json").text
        assert "PO-E00-1" in js and not [x for x in SENS if x in js], g
        assert cl.get("/export/eol_budget").status_code == 403, g
        T2 = tok(cl)
        for path, data in (("/assets/save", {"name": "e00-evil", "id": str(idA)}), ("/assets/save", {"name": "e00-evil"}), (f"/assets/{idA}/delete", {}),
                           ("/assets/import", {}), ("/assets/lifecycle/bulk-lookup", {"ids": str(idA)}), (f"/assets/{idA}/criticality", {"criticality": "High"})):
            r = cl.post(path, data={**data, "csrf_token": T2}, follow_redirects=False)
            assert r.status_code == 403, (g, path, r.status_code)
        assert not q("SELECT 1 FROM assets WHERE name='e00-evil'", one=True) and q("SELECT name FROM assets WHERE id=?", (idA,), one=True)["name"] == "e00-asset-A", g
        assert cl.get("/assets/0", follow_redirects=False).status_code == 403, g
        for path in (f"/assets/{idA}/lifecycle", f"/assets/{idA}/config", "/assets/lifecycle/eol", "/netcfg/" + str(idA), f"/api/assets/{idA}/interfaces", f"/api/assets/{idA}/metrics"):
            assert cl.get(path, follow_redirects=False).status_code == 403, (g, path, cl.get(path, follow_redirects=False).status_code)
    ok("business-only users: asset list and detail show the business fields (name, type, owner, cost, PR/PO, warranty, lifecycle dates) and no IP, serial, vendor, model, OS or credentials")
    ok("business-only users: search, quick search, CSV, XLSX and JSON exports carry business fields only; lookups by IP or serial find nothing; asset-detail exports answer 403")
    ok("business-only users: asset create, edit, delete, import, bulk and other mutations, the new-asset form and asset sub-routes answer 403")
    net2 = login("e00_netbd"); full = net2.get(f"/assets/{idA}").text
    assert "192.0.2.77" in full and "SER-SENS-4242" in full; ok("Network + BD still sees the full asset detail")
    assert "192.0.2.77" in net.get("/assets").text; ok("Network still sees IPs on the asset list")

    # business-role route prefixes for E-01 / E-06 / E-07 / E-11 are open to business-only users (pages land later; role checks stay per page)
    ROUTES = ("/proposals/capture", "/proposals/capture/filter", "/proposals/feed", "/proposals/feed/decide", "/proposals/feed/import", "/proposals/searches",
              "/proposals/vehicles", "/proposals/forecasts/import", "/proposals/1/capture", "/proposals/1/capture/fields", "/proposals/1/capture/gates",
              "/contracts", "/contracts/new", "/contracts/1", "/contracts/1/edit", "/contracts/1/clins", "/contracts/clauses", "/contracts/vehicles",
              "/time", "/time/entry", "/time/correct", "/time/1/certify", "/time/reports", "/time/reports/export", "/time/approve", "/time/1/approve",
              "/finance/budget", "/finance/rules", "/finance/rules/mode", "/approvals/delegations", "/approvals/delegations/revoke",
              "/finance/requests/1", "/finance/requests/1/decide", "/finance/requests/1/details", "/finance/attachments/1",
              "/finance/requests/1/charging", "/finance/requests/1/linedetail", "/finance/requests/1/attach")
    for g in NEW:
        bu = {"username": "e00_" + g.lower(), "group_list": [g]}
        bad = [p for p in ROUTES if not nav.business_may_open(bu, p)]
        assert not bad, (g, bad)
        cl = login("e00_" + g.lower())
        blocked = [p for p in ROUTES if "Business roles can use" in cl.get(p, follow_redirects=False).text]
        assert not blocked, (g, blocked)
    assert not nav.business_may_open({"username": "x", "group_list": ["BD"]}, "/settings") and not nav.business_may_open({"username": "x", "group_list": ["BD"]}, "/netcfg")
    ok("business-role route prefixes for E-01, E-06, E-07 and E-11 are allowed for business-only users; admin and IT pages stay blocked")
print("ALL PASS test_roles_e00")
