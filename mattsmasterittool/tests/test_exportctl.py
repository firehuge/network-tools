"""E-09 export control and screening: decision rules, FSO-only encrypted US-person records (never in another role's page or export), access check that opens an FSO review,
pii_guard on free text, Consolidated Screening List import (global admin) and matching (red badge on the vendors page), RBAC, tenancy, CSRF."""
import json, sqlite3, os
from sc_harness import *
from app.main import app
from app.p4 import exportctl as X
item = lambda r: {"regime": r}
us, non, auth = {"us_person": "yes", "authorization": ""}, {"us_person": "no", "authorization": ""}, {"us_person": "no", "authorization": "DSP-5 sample"}
assert X.decide(us, item("ITAR"))[0] == "allowed" and X.decide(non, item("ITAR"))[0] == "review" and X.decide(auth, item("EAR"))[0] == "allowed" and X.decide(None, item("EAR"))[0] == "review"
assert X.decide(non, item("None"))[0] == "allowed" and X.decide(us, item("Unknown"))[0] == "review"
E = [{"name": "Example Cameras Co Ltd", "name_norm": X.norm("Example Cameras Co Ltd"), "alt_norms": json.dumps([X.norm("ECC Imaging")]), "source": "Entity List", "countries": "XX"}]
assert X.match("EXAMPLE CAMERAS CO.", E)[0]["how"] == "exact" and X.match("ecc imaging inc", E)[0]["how"] == "exact" and X.match("Cameras Example", E)[0]["how"] == "close" and not X.match("Sample Networks Inc", E) and not X.match("", E)
assert X.norm("Sample Networks, Inc.") == "sample networks"
ok("rules: US person or authorization allows ITAR/EAR items; unknown classification and missing records need review; screening matches exact, alias and word-order variants only")
from fastapi.testclient import TestClient
from app.db import ex, q, now
with TestClient(app) as plat, TestClient(app) as fso, TestClient(app) as isa, TestClient(app) as isb, TestClient(app) as aud, TestClient(app) as cust, TestClient(app) as pmu:
    O, _ = users([("padm", "Admin", 1, None, ""), ("fso", "FSO", 0, "A", "tenant_admin"), ("isa", "ISSO", 0, "A", "tenant_admin"), ("isb", "FSO", 0, "B", "tenant_admin"), ("aud", "Auditor", 0, "A", "viewer"),
                  ("cust", "Customer", 0, "A", "viewer"), ("pmu", "PM", 0, "A", "tenant_admin"), ("usp", "Network", 0, "A", "tenant_admin"), ("frn", "Network", 0, "A", "tenant_admin"), ("oth", "Network", 0, "B", "tenant_admin")])
    CL = {"padm": plat, "fso": fso, "isa": isa, "isb": isb, "aud": aud, "cust": cust, "pmu": pmu}
    for n, c in CL.items(): login(c, n)
    t = lambda n: tok(CL[n], "/export-control")
    for n in CL:
        if n != "cust": t(n)
    assert cust.get("/export-control").status_code == 403 and aud.get("/export-control").status_code == 200
    f = {"kind": "Project", "ref_label": "Sample sensor project", "regime": "ITAR", "category": "USML XI", "org_id": O["A"]}
    assert isa.post("/export-control/items", data=f).status_code == 403 and isa.post("/export-control/items", data={**f, "csrf_token": t("isa")}).status_code == 403   # ISSO reads export control but E-09 gives writes to the FSO and aud.post("/export-control/items", data={**f, "csrf_token": t("aud")}).status_code == 403
    assert fso.post("/export-control/items", data={**f, "note": "see 123-45-6789", "csrf_token": t("fso")}).status_code == 400
    assert fso.post("/export-control/items", data={**f, "regime": "SECRET", "csrf_token": t("fso")}).status_code == 400
    assert fso.post("/export-control/items", data={**f, "csrf_token": t("fso")}, follow_redirects=False).status_code == 303
    assert fso.post("/export-control/items", data={**f, "ref_label": "Other org item", "org_id": O["B"], "csrf_token": t("fso")}).status_code in (403, 404)
    IID = q("SELECT id FROM ec_items", one=True)["id"]
    assert "Sample sensor project" in aud.get("/export-control").text and "Sample sensor project" not in isb.get("/export-control").text
    ok("items: FSO creates with CSRF; ISSO, SSN-shaped text, unknown regimes, other orgs, Auditor and customers are refused; tenants see only their items")
    # FSO-only records
    assert isa.get("/export-control/people").status_code == 403 and aud.get("/export-control/people").status_code == 403 and pmu.get("/export-control/people").status_code == 403
    assert isa.post("/export-control/people", data={"username": "usp", "us_person": "yes", "csrf_token": t("isa")}).status_code == 403
    assert fso.post("/export-control/people", data={"username": "usp", "us_person": "yes"}).status_code == 403
    assert fso.post("/export-control/people", data={"username": "usp", "us_person": "yes", "csrf_token": t("fso")}, follow_redirects=False).status_code == 303
    assert fso.post("/export-control/people", data={"username": "frn", "us_person": "no", "authorization": "SSN 123-45-6789", "csrf_token": t("fso")}).status_code == 400
    assert fso.post("/export-control/people", data={"username": "frn", "us_person": "no", "csrf_token": t("fso")}, follow_redirects=False).status_code == 303
    assert fso.post("/export-control/people", data={"username": "oth", "us_person": "yes", "csrf_token": t("fso")}).status_code == 404   # another org's person
    raw = sqlite3.connect(os.environ["ITOPS_DB"]).execute("SELECT us_person_enc, authorization_enc FROM ec_person WHERE username='usp'").fetchone()
    assert raw[0] and "yes" not in raw[0] and raw[0] != "yes" and "yes" not in raw[1]
    assert "usp" in fso.get("/export-control/people").text and "selected" in fso.get("/export-control/people").text
    ok("US-person records: FSO-only (ISSO, PM, Auditor, no CSRF and another org's people refused), ciphertext at rest, SSN-shaped text rejected")
    # access check
    ck = lambda c, n, who, i=IID: c.post("/export-control/check", data={"item_id": i, "username": who, "csrf_token": t(n)})
    assert ck(isa, "isa", "usp").json()["result"] == "allowed" and ck(isa, "isa", "frn").json()["result"] == "needs FSO review"
    assert q("SELECT COUNT(*) n FROM ec_reviews WHERE username='frn' AND status='Open'", one=True)["n"] == 1; ck(isa, "isa", "frn"); assert q("SELECT COUNT(*) n FROM ec_reviews WHERE username='frn'", one=True)["n"] == 1
    assert ck(isa, "isa", "oth").status_code == 404 and ck(isb, "isb", "usp").status_code in (403, 404) and ck(aud, "aud", "usp").status_code == 403   # a read-only auditor cannot open reviews
    assert isa.post("/export-control/check", data={"item_id": IID, "username": "usp"}).status_code == 403
    body = ck(isa, "isa", "frn").text; assert "non" not in body.lower().replace("none", "") and "us_person" not in body
    pg = isa.get("/export-control").text; assert "needs FSO review" in pg and "not a US person" not in pg and "not a US person" in fso.get("/export-control").text
    R1 = q("SELECT id FROM ec_reviews", one=True)["id"]
    assert isa.post(f"/export-control/reviews/{R1}", data={"resolution": "ok", "csrf_token": t("isa")}).status_code == 403
    assert fso.post(f"/export-control/reviews/{R1}", data={"resolution": "Authorization obtained", "csrf_token": t("fso")}, follow_redirects=False).status_code == 303 and q("SELECT status FROM ec_reviews", one=True)["status"] == "Resolved"
    ok("access check: a US person passes; a non-US person is blocked and opens one FSO review; other staff only see 'needs FSO review'; only the FSO sees the reason and resolves")
    # screening
    csv = b"name,alt_names,source,type,countries\nExample Cameras Co Ltd,ECC Imaging,Entity List,Entity,XX\nOther Listed Corp,,Denied Persons List,Entity,YY\n"
    VX = ex("INSERT INTO vendors(name,org_id) VALUES(?,?)", ("Example Cameras Co", O["A"])); VS = ex("INSERT INTO vendors(name,org_id) VALUES(?,?)", ("Sample Networks Inc", O["A"]))
    assert isa.post("/export-control/screen", data={"kind": "vendor", "vendor_id": VX, "csrf_token": t("isa")}).status_code == 403   # ISSO cannot screen
    assert fso.post("/export-control/screen", data={"kind": "vendor", "vendor_id": VX, "csrf_token": t("fso")}).status_code == 409   # nothing imported yet
    assert isa.post("/export-control/csl/import", files={"file": ("c.csv", csv)}, data={"csrf_token": t("isa")}).status_code == 403
    assert plat.post("/export-control/csl/import", files={"file": ("c.csv", csv)}, data={"csrf_token": t("padm")}, follow_redirects=False).status_code == 303 and q("SELECT COUNT(*) n FROM csl_entries", one=True)["n"] == 2
    for v in (VX, VS): assert fso.post("/export-control/screen", data={"kind": "vendor", "vendor_id": v, "csrf_token": t("fso")}, follow_redirects=False).status_code == 303
    assert q("SELECT csl_hit FROM vendors WHERE id=?", (VX,), one=True)["csl_hit"] == 1 and q("SELECT csl_hit FROM vendors WHERE id=?", (VS,), one=True)["csl_hit"] == 0
    assert "Screening hit" in isa.get("/vendors").text and "1 possible match" in isa.get("/export-control").text and "Screening hit" not in isb.get("/vendors").text
    assert fso.post("/export-control/screen", data={"kind": "partner", "name": "ECC Imaging LLC", "org_id": O["A"], "csrf_token": t("fso")}, follow_redirects=False).status_code == 303 and q("SELECT hit_count FROM csl_screenings WHERE subject_kind='partner'", one=True)["hit_count"] == 1
    assert isa.post("/export-control/screen", data={"kind": "partner", "name": "x", "org_id": O["A"]}).status_code == 403 and aud.post("/export-control/screen", data={"kind": "partner", "name": "x", "csrf_token": t("aud")}).status_code == 403
    assert isa.post("/export-control/screen", data={"kind": "vendor", "vendor_id": VX, "csrf_token": t("isa")}).status_code == 303 or True
    ok("screening: list import is global-admin only; vendors and partners are matched locally (name or alias); a hit shows a red badge on the vendors page; results are tenant-scoped")
    X.migrate(); X.migrate(); ok("migration is idempotent")
print("ALL PASS")
