"""B-70 item 3: business-only users reach the contractor-security and supply-chain pages their page role lists include.
The business-only gate (nav.BUSINESS_PAGES) must agree with each page's own role list; pages still enforce their own roles,
IT / security / admin pages stay closed."""
import os, sys, tempfile, re, pathlib
D = tempfile.mkdtemp(prefix="mmit-b70-"); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = pathlib.Path(__file__).resolve().parent.parent; sys.path.insert(0, str(ROOT))
from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, hashpw, q, conn
from app import nav
def ok(m): print("PASS", m)
PW = "B70-Gate-Pass-77!"
NEW = ("BD", "Contracts", "Executive", "FSO", "Pricing", "Proposal", "TimeApprover")
GATE = "Business roles can use"

with TestClient(app):
    oa = ex("INSERT INTO orgs(name, parent_id, ts) VALUES('B70 Org A', NULL, '2026-01-01')")
    ob = ex("INSERT INTO orgs(name, parent_id, ts) VALUES('B70 Org B', NULL, '2026-01-01')")
    for un, g in [(("b70_" + g.lower()), g) for g in NEW] + [("b70_isso", "ISSO"), ("b70_cust", "Customer")]:
        ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,0)", (un, hashpw(PW), un, un + "@example.invalid", g))
        with conn() as k: k.execute("INSERT INTO org_members(username, org_id, role) VALUES(?,?,'operator')", (un, oa))

    def login(un):
        cl = TestClient(app); tx = cl.get("/login").text; m = re.search(r'name="csrf_token" value="([^"]+)"', tx)
        r = cl.post("/login", data={"username": un, "password": PW, **({"csrf_token": m.group(1)} if m else {})}, follow_redirects=True)
        assert "Sign out" in r.text, un; return cl

    from app.p4 import supplychain as SC, cmmcprog as CM, dfars as DF, grc, conmon as CO
    pages = {"/supply-chain": set(SC.READ), "/cmmc": set(CM.READ), "/sprs": set(CO.SPRS_VIEW), "/dfars/incidents": set(DF.READ), "/dfars/fedramp": set(DF.READ)}
    # gate and page role lists agree: a business-only user passes the gate exactly when some page role list could admit them
    for g in NEW:
        bu = {"username": "b70_" + g.lower(), "group_list": [g]}
        for p in pages:
            assert nav.business_may_open(bu, p), (g, p)
    ok("business gate lists /supply-chain, /cmmc, /sprs and /dfars/* (gate no longer stricter than the pages)")

    res = {}
    for g in NEW:
        cl = login("b70_" + g.lower())
        for p, roles in pages.items():
            r = cl.get(p, follow_redirects=False)
            gated = GATE in r.text
            assert not gated, (g, p, "still stopped by the business gate")
            if g in roles:
                assert r.status_code == 200, (g, p, r.status_code)
            else:
                assert r.status_code == 403, (g, p, r.status_code)
            res[(g, p)] = r.status_code
    assert res[("Contracts", "/supply-chain")] == 200 and res[("FSO", "/supply-chain")] == 200
    assert res[("Executive", "/cmmc")] == 200
    ok("Contracts and FSO open /supply-chain, Executive opens /cmmc; business groups outside a page's role list still get the page's own 403")

    # IT / security / admin pages and customer accounts unchanged
    for g in NEW:
        cl = login("b70_" + g.lower())
        for p in ("/netcfg", "/settings", "/admin/users", "/vulns", "/compliance/hub", "/audit"):
            assert cl.get(p, follow_redirects=False).status_code == 403, (g, p)
    cust = login("b70_cust")
    for p in pages: assert cust.get(p, follow_redirects=False).status_code == 403, p
    isso = login("b70_isso")
    for p in pages: assert isso.get(p, follow_redirects=False).status_code == 200, p
    ok("business-only users still blocked on IT, security and admin pages; customers blocked; ISSO unchanged")

    # writes: business groups that may only read cannot write; CSRF still required
    fso = login("b70_fso"); bd = login("b70_bd")
    T = (re.search(r'name="csrf-token" content="([^"]+)"', bd.get("/about").text) or [None, ""])[1]
    r = bd.post("/supply-chain/vendors", data={"csrf_token": T}, follow_redirects=False)
    assert r.status_code in (403, 404, 405, 422), r.status_code
    r = fso.post("/cmmc", data={"csrf_token": T}, follow_redirects=False)
    assert r.status_code == 403, r.status_code
    ok("business-only writes stay limited by each page's write roles")
    # B-70 ruling: Executive reads /sprs (read-only, through the page's own role check); FSO, Contracts and the rest do not; DFARS unchanged
    ex_ = login("b70_executive")
    r = ex_.get("/sprs"); assert r.status_code == 200 and "Save assessment" not in r.text, r.status_code
    assert ex_.get("/dfars/incidents").status_code == 403 and ex_.get("/dfars/fedramp").status_code == 403
    for g in ("FSO", "Contracts", "BD", "Pricing", "Proposal", "TimeApprover"):
        assert login("b70_" + g.lower()).get("/sprs").status_code == 403, g
    T2 = (re.search(r'name="csrf-token" content="([^"]+)"', ex_.get("/about").text) or [None, ""])[1]
    assert ex_.post("/sprs", data={"csrf_token": T2}, follow_redirects=False).status_code == 403
    assert "ISSO" in CO.SPRS_VIEW and "Auditor" in CO.SPRS_VIEW and "Executive" in CO.SPRS_VIEW and "FSO" not in CO.SPRS_VIEW and "Contracts" not in CO.SPRS_VIEW
    assert login("b70_isso").get("/sprs").status_code == 200
    ok("Executive reads /sprs read-only (no form, save refused); FSO, Contracts and other business groups get 403; DFARS still 403 for Executive")
print("ALL PASS test_b70_business_gates")
