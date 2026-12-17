"""E-08 DFARS 252.204-7012 incident clock (72 h report, 90-day image preservation, malware, contracts) and the FedRAMP check for CUI cloud vendors:
clock maths, RBAC, tenancy, CSRF, MIR scoping, marketplace import (global admin only), matching and the vendor-page flag."""
import datetime as dt, json
from sc_harness import *
from app.main import app   # the web app first: p4 modules import it
from app.p4 import dfars as D
inc = dict(discovered_ts="2026-12-10 09:00:00", report_due_ts="2026-12-13 09:00:00", reported_ts="", dibnet_report_no="", image_preserved_until="2027-03-10", malware_submitted_ts="", malware_na=0, affected_contracts="[]")
at = lambda s: dt.datetime.strptime(s, "%Y-%m-%d %H:%M")
assert D.clock(inc, at("2026-12-11 09:00"))["state"] == "open" and D.clock(inc, at("2026-12-13 00:00"))["state"] == "due soon"
c = D.clock(inc, at("2026-12-13 10:30")); assert c["state"] == "overdue" and c["hours_left"] == -1.5
assert D.clock({**inc, "reported_ts": "2026-12-12 10:00:00", "dibnet_report_no": "X1"}, at("2026-12-20 00:00"))["state"] == "reported"
assert D.clock(inc, at("2026-12-11 09:00"))["checklist"][2][1] is True and D.clock({**inc, "image_preserved_until": "2027-02-01"}, at("2026-12-11 09:00"))["checklist"][2][1] is False
assert D.norm("Sample Cloud, Inc.") == D.norm("SAMPLE CLOUD INC") == "sample cloud"
assert D.flag({"holds_cui": 0}) == "" and D.flag({"holds_cui": 1, "fedramp_level": "Low", "fedramp_status": "Authorized"}) and not D.flag({"holds_cui": 1, "fedramp_level": "Moderate", "fedramp_status": "Authorized"}) and not D.flag({"holds_cui": 1, "fedramp_equiv_ref": "3PAO letter 12"})
ok("clock: 72 h to report, overdue and reported states, 90-day image rule, name matching and the FedRAMP flag rule")
from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, q, now
with TestClient(app) as plat, TestClient(app) as isa, TestClient(app) as isb, TestClient(app) as aud, TestClient(app) as cust:
    O, _ = users([("padm", "Admin", 1, None, ""), ("isa", "ISSO", 0, "A", "tenant_admin"), ("isb", "ISSO", 0, "B", "tenant_admin"), ("aud", "Auditor", 0, "A", "viewer"), ("cust", "Customer", 0, "A", "viewer")])
    CL = {"padm": plat, "isa": isa, "isb": isb, "aud": aud, "cust": cust}
    for n, c in CL.items(): login(c, n)
    t = lambda n: tok(CL[n], "/dfars/incidents")
    for n in ("isa", "isb", "aud", "padm"): t(n)
    SA = ex("INSERT INTO grc_systems(name,kind,org_id,created) VALUES(?,?,?,?)", ("Enclave A", "system", O["A"], now())); SB = ex("INSERT INTO grc_systems(name,kind,org_id,created) VALUES(?,?,?,?)", ("Enclave B", "system", O["B"], now()))
    MA = ex("INSERT INTO mirs(short,org_id) VALUES(?,?)", ("Sample incident", O["A"])); MB = ex("INSERT INTO mirs(short,org_id) VALUES(?,?)", ("Other org", O["B"]))
    assert cust.get("/dfars/incidents").status_code == 403 and aud.get("/dfars/incidents").status_code == 200
    f = {"title": "Sample intrusion", "system_id": SA, "discovered": "2026-12-10 09:00", "mir_id": MA, "cui": "1", "contracts": "N00000-26-C-0001, HQ0000-26-C-0002"}
    assert isa.post("/dfars/incidents", data=f).status_code == 403 and aud.post("/dfars/incidents", data={**f, "csrf_token": t("aud")}).status_code == 403
    assert isa.post("/dfars/incidents", data={**f, "system_id": SB, "mir_id": "", "csrf_token": t("isa")}).status_code in (403, 404)
    assert isa.post("/dfars/incidents", data={**f, "mir_id": MB, "csrf_token": t("isa")}).status_code in (400, 403, 404) and isa.post("/dfars/incidents", data={**f, "discovered": "yesterday", "csrf_token": t("isa")}).status_code == 400
    assert isa.post("/dfars/incidents", data={**f, "csrf_token": t("isa")}, follow_redirects=False).status_code == 303
    I = q("SELECT * FROM dfars_incidents", one=True); assert I["report_due_ts"] == "2026-12-13 09:00:00" and I["image_preserved_until"] == "2027-03-10" and json.loads(I["affected_contracts"]) == ["HQ0000-26-C-0002", "N00000-26-C-0001"]
    ok("an ISSO opens an incident for a system in their org; the 72-hour clock, 90-day image date and alphabetical contracts are set; other orgs' systems and MIRs, bad times, Auditor, customer and a missing CSRF token are refused")
    assert isb.post(f"/dfars/incidents/{I['id']}", data={"dibnet_report_no": "X", "csrf_token": t("isb")}).status_code in (403, 404) and "Sample intrusion" not in isb.get("/dfars/incidents").text and "Sample intrusion" in aud.get("/dfars/incidents").text
    assert isa.post(f"/dfars/incidents/{I['id']}", data={"image_preserved_until": "2027-01-01", "csrf_token": t("isa")}).status_code == 400
    assert isa.post(f"/dfars/incidents/{I['id']}", data={"close": "1", "csrf_token": t("isa")}).status_code == 409
    assert isa.post(f"/dfars/incidents/{I['id']}", data={"dibnet_report_no": "DIB-123", "reported": "2026-12-11 14:00", "malware_na": "1", "csrf_token": t("isa")}, follow_redirects=False).status_code == 303
    assert isa.post(f"/dfars/incidents/{I['id']}", data={"close": "1", "csrf_token": t("isa")}, follow_redirects=False).status_code == 303 and q("SELECT status FROM dfars_incidents", one=True)["status"] == "Closed"
    assert isa.post(f"/dfars/incidents/{I['id']}", data={"dibnet_report_no": "Z", "csrf_token": t("isa")}).status_code == 409
    ok("update: tenant-scoped, images kept 90 days, closing needs the DIBNet report time and number, closed incidents are read-only")
    # FedRAMP
    VA = ex("INSERT INTO vendors(name,org_id) VALUES(?,?)", ("Sample Cloud, Inc.", O["A"])); VX = ex("INSERT INTO vendors(name,org_id) VALUES(?,?)", ("Example Hosting LLC", O["A"])); VB = ex("INSERT INTO vendors(name,org_id) VALUES(?,?)", ("Sample Cloud, Inc.", O["B"]))
    csv = b"name,package_id,impact_level,status\nSample Cloud Inc,FR0000000001,Moderate,Authorized\nLow Cloud LLC,FR0000000002,Low,Authorized\nBad Row,,,\n"
    assert isa.post("/dfars/fedramp/import", files={"file": ("m.csv", csv)}, data={"csrf_token": t("isa")}).status_code == 403 and plat.post("/dfars/fedramp/import", files={"file": ("m.csv", csv)}).status_code == 403
    assert plat.post("/dfars/fedramp/import", files={"file": ("m.csv", csv)}, data={"csrf_token": t("padm")}, follow_redirects=False).status_code == 303 and q("SELECT COUNT(*) n FROM fedramp_marketplace", one=True)["n"] == 2
    assert isa.post(f"/dfars/fedramp/{VA}", data={"holds_cui": "1", "csrf_token": t("isa")}, follow_redirects=False).status_code == 303
    assert isa.post(f"/dfars/fedramp/{VX}", data={"holds_cui": "1", "csrf_token": t("isa")}, follow_redirects=False).status_code == 303
    assert isb.post(f"/dfars/fedramp/{VA}", data={"holds_cui": "1", "csrf_token": t("isb")}).status_code in (403, 404) and aud.post(f"/dfars/fedramp/{VA}", data={"csrf_token": t("aud")}).status_code == 403
    va, vx = q("SELECT * FROM vendors WHERE id=?", (VA,), one=True), q("SELECT * FROM vendors WHERE id=?", (VX,), one=True)
    assert va["fedramp_level"] == "Moderate" and va["fedramp_package_id"] == "FR0000000001" and not D.flag(va) and D.flag(vx) and vx["fedramp_level"] is None
    page = isa.get("/dfars/fedramp").text; assert "Example Hosting LLC" in page and "Flagged" in page and page.count("Sample Cloud") == 1   # the other org's vendor is not listed
    assert isa.post(f"/dfars/fedramp/{VX}", data={"holds_cui": "1", "equiv_ref": "3PAO equivalence letter", "csrf_token": t("isa")}).status_code in (200, 303) and not D.flag(q("SELECT * FROM vendors WHERE id=?", (VX,), one=True))
    ok("FedRAMP: marketplace import is global-admin only; vendors that hold CUI are matched by name; below Moderate without equivalence evidence is flagged; tenants see only their vendors")
    ex("UPDATE vendors SET fedramp_equiv_ref=NULL WHERE id=?", (VX,)); assert "Holds CUI without FedRAMP" in isa.get("/vendors").text; ok("the vendors page shows the FedRAMP flag")
    D.migrate(); D.migrate(); ok("migration is idempotent")
print("ALL PASS")
