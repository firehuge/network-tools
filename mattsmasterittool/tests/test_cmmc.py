"""E-08 CMMC / NIST SP 800-171 program: pure rules (roll-up, SPRS score, POA&M eligibility, catalog import) and the /cmmc pages (RBAC, tenancy, CSRF,
evidence scoping, completion writes the SPRS history with a 3-year expiry, affirmation e-signed by someone who is not the assessor)."""
import json, datetime as dt
from sc_harness import *
from app.compliance import cmmc as C

# ---- pure rules
assert len(C.scope("L1 Self")) == 17 and len(C.scope("L2 Self")) == 110 and C.RULES["poam"]["min_score"] == 88
met = {r: "met" for r in C.BYID}
sc, ded = C.score(met); assert sc == 110 and not ded and C.poam("L2 Self", sc, ded, met)["status"] == "Final"
one = [r["id"] for r in C.REQS if r["w"] == "1"][:3]; five = next(r["id"] for r in C.REQS if r["w"] == "5")
a = dict(met); a[one[0]] = "not"; sc, ded = C.score(a); p = C.poam("L2 Self", sc, ded, a); assert sc == 109 and p["status"] == "Conditional" and p["items"][0]["allowed"]
a = dict(met); a[five] = "not"; sc, ded = C.score(a); p = C.poam("L2 Self", sc, ded, a); assert sc == 105 and p["status"] == "Not eligible" and five in p["reasons"][0]
a = dict(met); a["3.13.11"] = "partial"; sc, ded = C.score(a); p = C.poam("L2 Self", sc, ded, a); assert sc == 107 and p["status"] == "Conditional", (sc, p)
a = dict(met); a["3.13.11"] = "not"; assert C.poam("L2 Self", *C.score(a), a)["status"] == "Not eligible"
a = dict(met)
for r in [r["id"] for r in C.REQS if r["w"] == "1"][:23]: a[r] = "not"
sc, ded = C.score(a); assert sc < 88 and C.poam("L2 Self", sc, ded, a)["status"] == "Not eligible" and "below 88" in C.poam("L2 Self", sc, ded, a)["reasons"][0]
assert C.poam("L2 Self", *C.score(met, False), met)["status"] == "Not eligible"
l1 = {r: "met" for r in C.scope("L1 Self")}; assert C.poam("L1 Self", None, [], l1)["status"] == "Final"; l1["3.1.1"] = "not"; assert C.poam("L1 Self", None, [], l1)["status"] == "Not eligible"
assert C.closeout_due("2026-12-15") == "2027-06-13"
assert C.rollup({"3.1.1": ["Met", "N/A"], "3.1.2": ["Met", ""], "3.1.3": ["N/A"], "3.5.3": ["Met", "Not met"]}, {"3.5.3", "3.1.1"}) == {"3.1.1": "met", "3.1.2": "not", "3.1.3": "na", "3.5.3": "partial"}
rows, errs = C.parse_catalog("objective,text,method\n3.1.1[a],authorized users are identified,Examine\n3.1.1[b],processes are identified,test\n3.9.9[a],bad,\n3.1.1[a],dup,\n")
assert [r["objective"] for r in rows] == ["3.1.1[a]", "3.1.1[b]"] and rows[1]["method"] == "Test" and len(errs) == 2
ok("pure rules: roll-up, score, POA&M eligibility (88 floor, 1-point only, 3.13.11 partial, no SSP, Level 1), close-out clock, catalog import")

# ---- app
from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, q, now
from app.compliance import linux_evidence as le
CL = {}
with TestClient(app) as plat, TestClient(app) as isa, TestClient(app) as isb, TestClient(app) as aud, TestClient(app) as isc, TestClient(app) as cust, TestClient(app) as nos:
    O, _ = users([("padm", "Admin", 1, None, ""), ("isa", "ISSO", 0, "A", "tenant_admin"), ("isb", "ISSO", 0, "B", "tenant_admin"), ("aud", "Auditor", 0, "A", "viewer"),
                  ("isc", "ISSO", 0, "A", "tenant_admin"), ("cust", "Customer", 0, "A", "viewer"), ("nos", "Network", 0, "A", "tenant_admin")])
    SA = ex("INSERT INTO grc_systems(name,kind,org_id,created) VALUES(?,?,?,?)", ("CUI Enclave A", "system", O["A"], now()))
    SB = ex("INSERT INTO grc_systems(name,kind,org_id,created) VALUES(?,?,?,?)", ("CUI Enclave B", "system", O["B"], now()))
    AS = ex("INSERT INTO assets(name,type,vendor,model,org_id) VALUES(?,?,?,?,?)", ("fw-a", "Firewall", "Palo Alto", "PA-440", O["A"])); ex("INSERT INTO grc_sys_assets(system_id,asset_id) VALUES(?,?)", (SA, AS))
    AO = ex("INSERT INTO assets(name,type,vendor,model,org_id) VALUES(?,?,?,?,?)", ("fw-o", "Firewall", "Palo Alto", "PA-440", O["B"]))
    def ev(asset): return le.store_result(asset, None, "PANW-AG-000051", "NET-X", "auto", "pass", "ok", {"config-excerpt": (0, "x", "x")}, dict(title="t", severity="Low", ctrl_ids=[], fw_id=None), domain="network")
    EV_A, EV_O = ev(AS), ev(AO)
    for n, c in (("padm", plat), ("isa", isa), ("isb", isb), ("aud", aud), ("isc", isc), ("cust", cust), ("nos", nos)): login(c, n); CL[n] = c
    t = lambda n: tok(CL[n])
    # objective catalog import (ISSO only, CSRF)
    csv = b"objective,text,method\n3.1.1[a],authorized users are identified,Examine\n3.1.1[b],processes acting for users are identified,Examine\n"
    assert aud.post("/cmmc/catalog", files={"file": ("o.csv", csv)}, data={"csrf_token": t("aud")}).status_code == 403
    assert isa.post("/cmmc/catalog", files={"file": ("o.csv", csv)}).status_code == 403
    r = isa.post("/cmmc/catalog", files={"file": ("o.csv", csv)}, data={"csrf_token": t("isa")}, follow_redirects=False); assert r.status_code == 303 and q("SELECT COUNT(*) n FROM cmmc_catalog", one=True)["n"] == 2
    ok("the objective catalog is imported by an ISSO with CSRF; Auditor and a missing token are refused")
    assert nos.get("/cmmc").status_code == 403 and cust.get("/cmmc").status_code == 403 and aud.get("/cmmc").status_code == 200
    assert isa.post("/cmmc", data={"system_id": SA, "level": "L2 Self"}).status_code == 403
    assert isa.post("/cmmc", data={"system_id": SB, "level": "L2 Self", "csrf_token": t("isa")}).status_code in (403, 404)
    assert aud.post("/cmmc", data={"system_id": SA, "level": "L2 Self", "csrf_token": t("aud")}).status_code == 403
    r = isa.post("/cmmc", data={"system_id": SA, "level": "L2 Self", "name": "Enclave A self", "csrf_token": t("isa")}, follow_redirects=False); assert r.status_code == 303
    A1 = q("SELECT * FROM cmmc_assessments", one=True)["id"]; n = q("SELECT COUNT(*) n FROM cmmc_objectives WHERE assessment_id=?", (A1,), one=True)["n"]
    assert n == 110 - 1 + 2 and q("SELECT COUNT(*) n FROM cmmc_objectives WHERE assessment_id=? AND req_id='3.1.1'", (A1,), one=True)["n"] == 2   # 3.1.1 has two imported objectives
    ok("roles (customer, other staff, Auditor write), tenancy (system of another org) and CSRF gate creation; objectives come from the imported catalog")
    assert isb.get(f"/cmmc/{A1}").status_code == 403 and aud.get(f"/cmmc/{A1}").status_code == 200 and cust.get(f"/cmmc/{A1}").status_code == 403
    assert "Enclave A self" in aud.get("/cmmc").text and "Enclave A self" not in isb.get("/cmmc").text
    assert isb.post(f"/cmmc/{A1}/objective", data={"objective": "3.1.2", "result": "Met", "csrf_token": t("isb")}).status_code in (403, 404)
    ok("another tenant cannot read or change the assessment and does not see it listed")
    def setres(obj, res, **kw): return isa.post(f"/cmmc/{A1}/objective", data={"objective": obj, "result": res, "csrf_token": t("isa"), **kw}, follow_redirects=False)
    assert isa.post(f"/cmmc/{A1}/objective", data={"objective": "3.1.2", "result": "Met"}).status_code == 403
    assert setres("3.1.2", "Maybe").status_code == 400 and setres("3.1.2", "Met", evidence=str(EV_O)).status_code == 400
    assert setres("3.1.2", "Met", evidence=str(EV_A), method="Test", note="reviewed").status_code == 303
    assert json.loads(q("SELECT evidence_ids FROM cmmc_objectives WHERE assessment_id=? AND objective='3.1.2'", (A1,), one=True)["evidence_ids"]) == [EV_A]
    ok("results and methods are validated; evidence must belong to an asset of this system (another tenant's evidence is refused)")
    for o in q("SELECT objective, req_id FROM cmmc_objectives WHERE assessment_id=?", (A1,)): setres(o["objective"], "Met")
    setres("3.1.1[b]", "Not met"); s = json.loads(aud.get(f"/cmmc/{A1}/summary.json").text); assert s["met"] == 109 and s["score"] == 105 and s["poam"] == "Not eligible", s   # 3.1.1 is a 5-point requirement
    setres("3.1.1[b]", "Met"); one = next(r["id"] for r in C.REQS if r["w"] == "1"); setres(one, "Not met"); s = json.loads(aud.get(f"/cmmc/{A1}/summary.json").text); assert s["score"] == 109 and s["poam"] == "Conditional", s
    ok("a requirement is met only when all its objectives are met; the live score and POA&M check follow")
    assert isa.post(f"/cmmc/{A1}/complete", data={"has_ssp": "1"}).status_code == 403
    r = isa.post(f"/cmmc/{A1}/complete", data={"has_ssp": "1", "csrf_token": t("isa")}, follow_redirects=False); assert r.status_code == 303
    a = q("SELECT * FROM cmmc_assessments WHERE id=?", (A1,), one=True); sp = q("SELECT * FROM sprs_assess WHERE assessment_id=?", (A1,), one=True)
    assert a["status"] == "Conditional" and a["score"] == 109 and a["closeout_due"] == (dt.date.today() + dt.timedelta(days=180)).isoformat()
    assert sp["score"] == 109 and sp["expires"] == (dt.date.today() + dt.timedelta(days=1095)).isoformat() and sp["by"] == "isa"
    assert setres("3.1.2", "Not met").status_code == 409
    ok("completion records the score in the SPRS history with a 3-year expiry and starts the 180-day close-out clock")
    assert isc.post(f"/cmmc/{A1}/affirm", data={"password": PW}).status_code == 403
    assert isa.post(f"/cmmc/{A1}/affirm", data={"password": PW, "csrf_token": t("isa")}).status_code == 403   # the assessor
    r = isc.post(f"/cmmc/{A1}/affirm", data={"password": "wrong", "csrf_token": t("isc")}, follow_redirects=False); assert not q("SELECT 1 FROM cmmc_affirmations") and r.status_code == 303
    r = isc.post(f"/cmmc/{A1}/affirm", data={"password": PW, "sprs_ref": "REF-1", "csrf_token": t("isc")}, follow_redirects=False)
    af = q("SELECT * FROM cmmc_affirmations", one=True); es = q("SELECT * FROM esign WHERE kind='cmmcaffirm' AND ref=?", (str(A1),), one=True)
    assert af and af["affirming_official"] == "isc" and af["next_due"] == (dt.date.today() + dt.timedelta(days=365)).isoformat() and es and af["esign_id"] == es["id"]
    ex("UPDATE users SET groups='Executive' WHERE username='isa'"); ex("UPDATE cmmc_assessments SET assessor='isc' WHERE id=?", (A1,))
    assert isc.post(f"/cmmc/{A1}/affirm", data={"password": PW, "csrf_token": t("isc")}).status_code == 403
    ok("the affirmation needs an Executive or another ISSO (not the assessor), CSRF and the password; it is e-signed and dated; the assessor cannot affirm")
    assert plat.get(f"/cmmc/{A1}/export.xlsx").status_code == 200 and aud.get(f"/cmmc/{A1}/export.xlsx").content[:2] == b"PK" and isb.get(f"/cmmc/{A1}/export.xlsx").status_code == 403
    ok("XLSX export is tenant-scoped")
    from app.p4 import cmmcprog; cmmcprog.migrate(); cmmcprog.migrate(); ok("migration is idempotent")
    pg = isa.get("/cmmc").text
    assert pg.count('<abbr class="tip"') <= 1 and "Outside assessor (C3PAO)." in pg and "Certified third-party assessment organization" in pg
    ok("C3PAO on the CMMC page carries the glossary hover (Outside assessor)")
print("ALL PASS")
