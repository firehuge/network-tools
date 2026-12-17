"""Supply-chain gating by the E-00 business groups (lf23): FSO actions -> FSO, affirmation -> Executive (E-08 RBAC), waivers -> Contracts, FSO, ISSO (E-11),
DFARS -> ISSO (E-08 "ISSO: full"). Positive and negative case per group, platform admin keeps everything, business-only users reach the pages through the MSP Business scope,
CSRF still required, cross-tenant writes refused."""
from sc_harness import *
from app.main import app
from fastapi.testclient import TestClient
from app.db import ex, q, now

NAMES = ["padm", "fsoa", "fsob", "cona", "conb", "exea", "exeb", "isa", "isb", "pma", "aud", "bd", "cust"]
SPEC = [("padm", "Admin", 1, None, ""), ("fsoa", "FSO", 0, "A", "tenant_admin"), ("fsob", "FSO", 0, "B", "tenant_admin"),
        ("cona", "Contracts", 0, "A", "tenant_admin"), ("conb", "Contracts", 0, "B", "tenant_admin"), ("exea", "Executive", 0, "A", "tenant_admin"), ("exeb", "Executive", 0, "B", "tenant_admin"),
        ("isa", "ISSO", 0, "A", "tenant_admin"), ("isb", "ISSO", 0, "B", "tenant_admin"), ("pma", "PM", 0, "A", "tenant_admin"), ("aud", "Auditor", 0, "A", "viewer"),
        ("bd", "BD", 0, "A", "tenant_admin"), ("cust", "Customer", 0, "A", "viewer")]
XT = (403, 404)
with TestClient(app) as boot:
    O, _ = users(SPEC)
    SA = ex("INSERT INTO grc_systems(name,kind,org_id,created) VALUES(?,?,?,?)", ("Enclave A", "system", O["A"], now()))
    SB = ex("INSERT INTO grc_systems(name,kind,org_id,created) VALUES(?,?,?,?)", ("Enclave B", "system", O["B"], now()))
    VA = ex("INSERT INTO vendors(name,org_id) VALUES(?,?)", ("Sample Networks Inc", O["A"]))
CL = {n: TestClient(app) for n in NAMES}
for n in NAMES: login(CL[n], n)
def T(n, page):
    if CL[n].get(page).status_code == 403:   # page refused by role: take the token from a page the user can open
        page = next(p for p in ("/supply-chain", "/vendors", "/portal", "/tickets") if CL[n].get(p).status_code == 200)
    return tok(CL[n], page)
def P(n, url, data=None, page="/supply-chain", csrf=True, **kw):
    d = dict(data or {})
    if csrf: d["csrf_token"] = T(n, page)
    return CL[n].post(url, data=d, follow_redirects=False, **kw)
def G(n, url): return CL[n].get(url).status_code

# --- the MSP Business scope lets the business-only groups reach the pages; each page's own role check still applies
assert G("exea", "/cmmc") == 200 and G("cona", "/supply-chain") == 200 and G("fsoa", "/export-control") == 200 and G("fsoa", "/supply-chain") == 200
assert G("bd", "/supply-chain") == 403 and G("bd", "/cmmc") == 403 and G("cust", "/supply-chain") == 403 and G("cust", "/cmmc") == 403
ok("business-only FSO, Contracts and Executive reach the supply-chain pages; BD and customers do not")

# --- E-08 CMMC: ISSO writes, Executive reads and affirms, Contracts / FSO cannot
assert P("isa", "/cmmc", {"system_id": SA, "level": "L2 Self", "name": "Enclave A"}, "/cmmc").status_code == 303
A1 = q("SELECT id FROM cmmc_assessments WHERE org_id=?", (O["A"],), one=True)["id"]
for n in ("exea", "cona", "fsoa", "bd"):
    assert P(n, "/cmmc", {"system_id": SA, "level": "L2 Self"}, "/cmmc").status_code == 403, n
assert G("exea", f"/cmmc/{A1}") == 200 and G("cona", f"/cmmc/{A1}") == 403 and G("fsoa", f"/cmmc/{A1}") == 403 and G("exeb", f"/cmmc/{A1}") == 403
assert P("isa", f"/cmmc/{A1}/objective", {"objective": "3.1.1", "result": "Met"}, "/cmmc").status_code in (303, 400)
assert P("exea", f"/cmmc/{A1}/objective", {"objective": "3.1.1", "result": "Met"}, "/cmmc").status_code == 403
assert P("isa", f"/cmmc/{A1}/complete", {"has_ssp": "1"}, "/cmmc").status_code == 303
assert q("SELECT completed FROM cmmc_assessments WHERE id=?", (A1,), one=True)["completed"]
af = {"password": PW, "sprs_ref": "REF-G"}
for n in ("cona", "fsoa", "aud", "pma", "bd"):
    assert P(n, f"/cmmc/{A1}/affirm", af, "/cmmc").status_code == 403, n
assert P("isa", f"/cmmc/{A1}/affirm", af, "/cmmc").status_code == 403   # the assessor
assert P("exeb", f"/cmmc/{A1}/affirm", af, "/cmmc").status_code in XT   # another tenant's Executive
assert P("exea", f"/cmmc/{A1}/affirm", af, "/cmmc", csrf=False).status_code == 403
assert not q("SELECT 1 FROM cmmc_affirmations")
assert P("exea", f"/cmmc/{A1}/affirm", af, "/cmmc").status_code == 303
a = q("SELECT * FROM cmmc_affirmations", one=True); assert a and a["affirming_official"] == "exea" and a["esign_id"]
ok("CMMC: Executive affirms (e-signed); Contracts, FSO, Auditor, PM, BD, the assessor, another tenant's Executive and a missing CSRF token are refused; business groups cannot write objectives")

# --- E-08 DFARS: ISSO full; no business group is given DFARS writes by the spec
f = {"title": "Sample intrusion", "system_id": SA, "discovered": "2026-12-10 09:00", "cui": "1", "contracts": ""}
for n in ("cona", "fsoa", "exea", "aud", "bd"):
    assert P(n, "/dfars/incidents", f, "/dfars/incidents").status_code == 403, n
assert P("isa", "/dfars/incidents", f, "/dfars/incidents").status_code == 303
assert P("padm", "/dfars/incidents", {**f, "title": "Admin incident"}, "/dfars/incidents").status_code == 303
assert G("aud", "/dfars/incidents") == 200 and G("cona", "/dfars/incidents") == 403
ok("DFARS incidents: ISSO and platform admin open them; Contracts, FSO, Executive, Auditor and BD are refused")

# --- E-09 export control: FSO writes; ISSO only reads; Contracts is not given export item writes here
it = {"kind": "Project", "ref_label": "Sample sensor project", "regime": "ITAR", "org_id": O["A"]}
for n in ("isa", "cona", "exea", "aud", "pma", "bd"):
    assert P(n, "/export-control/items", it, "/export-control").status_code == 403, n
assert P("fsoa", "/export-control/items", it, "/export-control", csrf=False).status_code == 403
assert P("fsob", "/export-control/items", it, "/export-control").status_code in XT   # another tenant's FSO
assert P("fsoa", "/export-control/items", it, "/export-control").status_code == 303
assert P("padm", "/export-control/items", {**it, "ref_label": "Admin item"}, "/export-control").status_code == 303
IID = q("SELECT id FROM ec_items WHERE ref_label='Sample sensor project'", one=True)["id"]
assert G("isa", "/export-control") == 200 and G("cona", "/export-control") == 403
pe = {"username": "pma", "us_person": "yes"}
assert P("isa", "/export-control/people", pe, "/export-control").status_code == 403 and P("cona", "/export-control/people", pe, "/export-control").status_code == 403
assert P("fsoa", "/export-control/people", pe, "/export-control").status_code == 303 and G("fsoa", "/export-control/people") == 200 and G("isa", "/export-control/people") == 403
assert P("isa", "/export-control/check", {"item_id": IID, "username": "pma"}, "/export-control").status_code == 200
for n in ("isa", "cona", "exea", "aud"):
    assert P(n, "/export-control/screen", {"kind": "partner", "name": "Sample partner", "org_id": O["A"]}, "/export-control").status_code == 403, n
assert P("pma", "/export-control/screen", {"kind": "partner", "name": "Sample partner", "org_id": O["A"]}, "/export-control").status_code in (303, 409)
ok("export control: FSO adds items and keeps the people records; ISSO reads and runs the access check but cannot write, screen or see people records; Contracts, Executive, Auditor refused; cross-tenant FSO and missing CSRF refused; platform admin writes")

# --- E-11 supply chain: prohibited list / reviews FSO or ISSO; waivers decided by Contracts, FSO or ISSO
pr = {"name": "Acme Optics", "clause": "Customer entry", "org_id": O["A"]}
for n in ("cona", "exea", "aud", "pma", "bd"):
    assert P(n, "/supply-chain/prohibited", pr).status_code == 403, n
assert P("fsoa", "/supply-chain/prohibited", pr, csrf=False).status_code == 403
assert P("fsob", "/supply-chain/prohibited", pr).status_code in XT
assert P("fsoa", "/supply-chain/prohibited", pr).status_code == 303
assert P("isa", "/supply-chain/prohibited", {**pr, "name": "Acme Imaging"}).status_code == 303
ans = {}
assert G("exea", "/supply-chain") == 200 and G("cona", "/supply-chain") == 200
w = {"subject": "Huawei", "rule": "PROHIBITED", "reason": "Sample reason for the exception", "authority_ref": "AGENCY-WAIVER-SAMPLE", "org_id": O["A"]}
def new_waiver(by="pma"):
    assert P(by, "/supply-chain/waivers", w).status_code == 303
    return q("SELECT MAX(id) m FROM sc_waivers", one=True)["m"]
d = {"decision": "approve", "password": PW}
W1 = new_waiver()
for n in ("exea", "aud", "pma", "bd"):
    assert P(n, f"/supply-chain/waivers/{W1}/decide", d).status_code == 403, n
for n in ("conb", "fsob", "isb", "exeb"):
    assert P(n, f"/supply-chain/waivers/{W1}/decide", d).status_code in XT, n
assert P("cona", f"/supply-chain/waivers/{W1}/decide", d, csrf=False).status_code == 403
assert q("SELECT status FROM sc_waivers WHERE id=?", (W1,), one=True)["status"] == "Pending"
assert P("cona", f"/supply-chain/waivers/{W1}/decide", d).status_code == 303
assert q("SELECT status, decided_by FROM sc_waivers WHERE id=?", (W1,), one=True) == {"status": "Approved", "decided_by": "cona"}
W2 = new_waiver(); assert P("fsoa", f"/supply-chain/waivers/{W2}/decide", {**d, "decision": "reject"}).status_code == 303
assert q("SELECT status, decided_by FROM sc_waivers WHERE id=?", (W2,), one=True) == {"status": "Rejected", "decided_by": "fsoa"}
W3 = new_waiver(); assert P("isa", f"/supply-chain/waivers/{W3}/decide", d).status_code == 303
W4 = new_waiver(); assert P("padm", f"/supply-chain/waivers/{W4}/decide", d).status_code == 303
W5 = new_waiver("fsoa"); assert P("fsoa", f"/supply-chain/waivers/{W5}/decide", d).status_code == 403   # no self-approval
from app.p4 import approvals; assert approvals.verify()["ok"]
ok("supply chain: FSO and ISSO keep the prohibited list; Contracts, FSO, ISSO and platform admin decide waivers with e-sign; Executive, Auditor, PM, BD, other tenants, self-approval and missing CSRF are refused")
print("ALL PASS")
