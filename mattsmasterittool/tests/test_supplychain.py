"""E-11 supply-chain rules: prohibited-source matching and seed list, TAA, deterministic vendor rating, screening gate (acceptance tests 5 and 6), SBOM hashing and component screening,
Contracts-signed waivers (reason required, e-signed, no self-approval), RBAC, tenancy and CSRF."""
import json
from sc_harness import *
from app.main import app
from app.compliance import supplychain as S
# --- pure rules
P = [{"id": 1, "name": "Huawei Technologies Company", "name_norm": S.norm("Huawei Technologies Company"), "alias_norms": json.dumps(["huawei"]), "clause": "52.204-25", "scope": ""},
     {"id": 2, "name": "Kaspersky Lab", "name_norm": "kaspersky", "alias_norms": "[]", "clause": "52.204-23", "scope": ""}]
assert S.match_prohibited("HUAWEI", P)[0]["how"] == "exact" and S.match_prohibited("Huawei Cloud Computing Ltd", P)[0]["how"] == "contains" and not S.match_prohibited("Sample Networks Inc", P) and not S.match_prohibited("", P)
ALL = {q["id"]: "yes" for q in S.QUESTIONS}
assert S.rating(ALL)["rating"] == "Low" and S.rating(ALL)["score"] == 100
assert S.rating({**ALL, "notify": "no"})["rating"] == "High" and S.rating({**ALL, "ssdf": "no", "audit": "no"})["rating"] == "Medium" and S.rating({}, {})["rating"] == "High"
assert S.rating(ALL, {"prohibited": True})["rating"] == "High" and S.rating(ALL, {"csl_hit": True})["rating"] == "Medium" and S.rating({**ALL, "sbom": "na"})["score"] == 100
import datetime as dt
base = {"charge_type": "Direct", "taa_required": True, "taa": {"germany"}, "export_flag": False, "prohibited": P, "waivers": [], "vendors": {}, "today": dt.date(2026, 12, 15)}
cam = [{"manufacturer": "Example Cameras Co", "vendor": "Example Cameras Co", "country": "Freedonia", "category": "Hardware", "networked": False}]
r = S.screen_lines(cam, base); assert r["status"] == "Flagged" and r["steps"] == ["Contracts"] and r["findings"][0]["rule"] == "TAA"
assert S.screen_lines(cam, {**base, "charge_type": "Indirect"})["status"] == "Pass" and S.screen_lines(cam, {**base, "taa_required": False})["status"] == "Pass"
assert S.screen_lines([{**cam[0], "country": "Germany"}], base)["status"] == "Pass" and S.screen_lines([{**cam[0], "country": "United States"}], base)["status"] == "Pass"
assert S.screen_lines(cam, {**base, "taa": None})["status"] == "Review" and S.screen_lines([{**cam[0], "country": ""}], base)["status"] == "Review"
hw = [{"manufacturer": "Huawei", "vendor": "Sample Networks Inc", "country": "Germany", "category": "Hardware", "networked": True}]
r = S.screen_lines(hw, base); assert r["status"] == "Flagged" and "Contracts" in r["steps"] and "ISSO" in r["steps"] and {f["rule"] for f in r["findings"]} == {"PROHIBITED", "REVIEW"}
r = S.screen_lines(hw, {**base, "waivers": [{"name_norm": "huawei", "rule": "PROHIBITED", "expires": "2026-12-31"}]}); assert r["status"] == "Review" and "Contracts" not in r["steps"]
assert S.screen_lines(hw, {**base, "waivers": [{"name_norm": "huawei", "rule": "PROHIBITED", "expires": "2026-12-01"}]})["status"] == "Flagged"   # expired waivers do not count
ok_v = {"sample networks": {"rating": "Low", "review_ts": "2026-06-01 10:00:00"}}
assert S.screen_lines([{**hw[0], "manufacturer": "Sample Networks Inc"}], {**base, "vendors": ok_v})["status"] == "Pass"
assert S.screen_lines([{**hw[0], "manufacturer": "Sample Networks Inc"}], {**base, "vendors": {"sample networks": {"rating": "Low", "review_ts": "2025-06-01 10:00:00"}}})["status"] == "Review"   # stale review
assert S.screen_lines([{**hw[0], "manufacturer": "Sample Networks Inc"}], {**base, "export_flag": True, "vendors": ok_v})["steps"] == ["FSO"]
sb = S.parse_sbom(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [{"name": "lib-a", "supplier": {"name": "Hangzhou Hikvision Digital Technology"}}, {"name": "lib-b"}]}))
assert sb["format"] == "CycloneDX 1.5" and len(sb["components"]) == 2 and S.parse_sbom("not json") is None and S.parse_sbom(json.dumps({"spdxVersion": "SPDX-2.3", "packages": [{"name": "p", "supplier": "Organization: Sample Networks Inc"}]}))["components"] == [("p", "Sample Networks Inc")]
ok("rules: prohibited matching, deterministic rating, TAA (Direct only, designated list, missing list or country = review), waivers (expiry), stale review, export step, SBOM parsing")

from fastapi.testclient import TestClient
from app.db import ex, q, now
with TestClient(app) as plat, TestClient(app) as isa, TestClient(app) as isb, TestClient(app) as pmu, TestClient(app) as con, TestClient(app) as aud, TestClient(app) as cust:
    O, _ = users([("padm", "Admin", 1, None, ""), ("isa", "ISSO", 0, "A", "tenant_admin"), ("isb", "ISSO", 0, "B", "tenant_admin"), ("pmu", "PM", 0, "A", "tenant_admin"),
                  ("con", "Contracts", 0, "A", "tenant_admin"), ("aud", "Auditor", 0, "A", "viewer"), ("cust", "Customer", 0, "A", "viewer")])
    C = {"padm": plat, "isa": isa, "isb": isb, "pmu": pmu, "con": con, "aud": aud, "cust": cust}
    for n, c in C.items(): login(c, n)
    T = {n: tok(c, "/supply-chain") if n != "cust" else "" for n, c in C.items()}
    t = lambda n: T[n]
    assert q("SELECT COUNT(*) n FROM sc_prohibited WHERE origin='seed'", one=True)["n"] == len(S.RULES["prohibited_seed"])
    from app.p4 import supplychain as M
    M.migrate(); assert q("SELECT COUNT(*) n FROM sc_prohibited WHERE origin='seed'", one=True)["n"] == len(S.RULES["prohibited_seed"])
    VA = ex("INSERT INTO vendors(name,org_id) VALUES(?,?)", ("Sample Networks Inc", O["A"])); VB = ex("INSERT INTO vendors(name,org_id) VALUES(?,?)", ("Zeta Supplies", O["B"])); VA2 = ex("INSERT INTO vendors(name,org_id) VALUES(?,?)", ("Alpha Cameras Co", O["A"]))
    # pages and RBAC
    assert isa.get("/supply-chain").status_code == 200 and aud.get("/supply-chain").status_code == 200 and cust.get("/supply-chain").status_code == 403
    h = isa.get("/supply-chain").text
    assert h.index("Alpha Cameras Co") < h.index("Sample Networks Inc") and "Zeta Supplies" not in h and "Huawei Technologies Company" in h
    ok("page: vendors alphabetical and tenant-scoped, seeded list visible, customers refused")
    # prohibited list
    f = {"name": "Acme Optics", "aliases": "Acme; ACME Imaging", "clause": "Customer entry", "org_id": O["A"]}
    assert isa.post("/supply-chain/prohibited", data=f).status_code == 403 and aud.post("/supply-chain/prohibited", data={**f, "csrf_token": t("aud")}).status_code == 403
    assert isa.post("/supply-chain/prohibited", data={**f, "name": "ssn 123-45-6789", "csrf_token": t("isa")}).status_code == 400
    assert isa.post("/supply-chain/prohibited", data={**f, "org_id": "", "csrf_token": t("isa")}).status_code == 403
    assert isa.post("/supply-chain/prohibited", data={**f, "org_id": O["B"], "csrf_token": t("isa")}).status_code in (403, 404)
    assert isa.post("/supply-chain/prohibited", data={**f, "csrf_token": t("isa")}, follow_redirects=False).status_code == 303
    assert "Acme Optics" in isa.get("/supply-chain").text and "Acme Optics" not in isb.get("/supply-chain").text
    pid = q("SELECT id FROM sc_prohibited WHERE name='Acme Optics'", one=True)["id"]; seed = q("SELECT id FROM sc_prohibited WHERE origin='seed' LIMIT 1", one=True)["id"]
    assert isb.post(f"/supply-chain/prohibited/{pid}/delete", data={"csrf_token": t("isb")}).status_code in (403, 404) and isa.post(f"/supply-chain/prohibited/{seed}/delete", data={"csrf_token": t("isa")}).status_code == 403
    assert isa.post(f"/supply-chain/prohibited/{pid}/delete", data={"csrf_token": t("isa")}, follow_redirects=False).status_code == 303
    imp = b"name,aliases,clause\nExample Scanners Ltd,ESL,52.204-30\n"
    assert isa.post("/supply-chain/prohibited/import", files={"file": ("o.csv", imp)}, data={"csrf_token": t("isa")}).status_code == 403
    assert plat.post("/supply-chain/prohibited/import", files={"file": ("o.csv", imp)}, data={"csrf_token": t("padm")}, follow_redirects=False).status_code == 303 and "Example Scanners Ltd" in isb.get("/supply-chain").text
    ok("prohibited list: tenant entries with CSRF and RBAC, seeded entries are protected, FASCSA-style import is global-admin only and shared")
    # TAA
    assert isa.post("/supply-chain/taa/import", files={"file": ("c.txt", b"Germany\nCanada\n")}, data={"csrf_token": t("isa")}).status_code == 403
    assert plat.post("/supply-chain/taa/import", files={"file": ("c.txt", b"Germany\nCanada\n")}, data={"csrf_token": t("padm")}, follow_redirects=False).status_code == 303 and q("SELECT COUNT(*) n FROM sc_taa", one=True)["n"] == 2
    ok("TAA list: global-admin import only")
    # vendor review
    assert isb.get(f"/supply-chain/vendors/{VA}").status_code in (403, 404) and aud.get(f"/supply-chain/vendors/{VA}").status_code == 200
    ans = {"a_" + k["id"]: "yes" for k in S.QUESTIONS}
    assert aud.post(f"/supply-chain/vendors/{VA}/review", data={**ans, "csrf_token": t("aud")}).status_code == 403 and isa.post(f"/supply-chain/vendors/{VA}/review", data=ans).status_code == 403
    assert isb.post(f"/supply-chain/vendors/{VA}/review", data={**ans, "csrf_token": t("isb")}).status_code in (403, 404)
    assert isa.post(f"/supply-chain/vendors/{VA}/review", data={**ans, "csrf_token": t("isa")}, follow_redirects=False).status_code == 303 and q("SELECT rating FROM sc_reviews WHERE vendor_id=?", (VA,), one=True)["rating"] == "Low"
    assert isa.post(f"/supply-chain/vendors/{VA}/review", data={**ans, "a_notify": "no", "csrf_token": t("isa")}, follow_redirects=False).status_code == 303 and M._latest(VA)["rating"] == "High" and "High" in isa.get(f"/supply-chain/vendors/{VA}").text
    ok("vendor review: ISSO/FSO only with CSRF, other tenants refused, critical gap rates High, history kept")
    # SBOM
    import hashlib
    sbom = json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [{"name": "cam-fw", "supplier": {"name": "Hangzhou Hikvision Digital Technology"}}, {"name": "libx", "supplier": {"name": "Sample Networks Inc"}}]}).encode()
    fa = {"kind": "SBOM", "product": "Sample appliance", "version": "1.2"}
    assert aud.post(f"/supply-chain/vendors/{VA}/artifact", files={"file": ("s.json", sbom)}, data={**fa, "csrf_token": t("aud")}).status_code == 403 and isb.post(f"/supply-chain/vendors/{VA}/artifact", files={"file": ("s.json", sbom)}, data={**fa, "csrf_token": t("isb")}).status_code in (403, 404)
    assert isa.post(f"/supply-chain/vendors/{VA}/artifact", files={"file": ("s.json", b"{}")}, data={**fa, "csrf_token": t("isa")}).status_code == 400
    assert isa.post(f"/supply-chain/vendors/{VA}/artifact", files={"file": ("s.json", sbom)}, data={**fa, "csrf_token": t("isa")}, follow_redirects=False).status_code == 303
    a = q("SELECT * FROM sc_artifacts WHERE vendor_id=?", (VA,), one=True); hits = json.loads(a["hits"])
    assert a["sha256"] == hashlib.sha256(sbom).hexdigest() and a["components"] == 2 and len(hits) == 1 and hits[0]["clause"] == "52.204-25" and "Hikvision" in isa.get(f"/supply-chain/vendors/{VA}").text
    ok("SBOM: SHA-256 recorded, components counted, a prohibited-source supplier is called out, non-SBOM files and read-only users refused")
    # waivers (acceptance test 5)
    w = {"subject": "Huawei", "rule": "PROHIBITED", "reason": "Sample reason for the exception", "authority_ref": "AGENCY-WAIVER-SAMPLE", "org_id": O["A"]}
    assert pmu.post("/supply-chain/waivers", data=w).status_code == 403 and aud.post("/supply-chain/waivers", data={**w, "csrf_token": t("aud")}).status_code == 403
    assert pmu.post("/supply-chain/waivers", data={**w, "reason": "", "csrf_token": t("pmu")}).status_code == 400 and pmu.post("/supply-chain/waivers", data={**w, "authority_ref": "", "csrf_token": t("pmu")}).status_code == 400
    assert pmu.post("/supply-chain/waivers", data={**w, "reason": "ssn 123-45-6789 here", "csrf_token": t("pmu")}).status_code == 400
    assert pmu.post("/supply-chain/waivers", data={**w, "csrf_token": t("pmu")}, follow_redirects=False).status_code == 303
    WID = q("SELECT id FROM sc_waivers", one=True)["id"]
    lines = [{"manufacturer": "Huawei", "vendor": "Sample Networks Inc", "country": "Germany", "category": "Services", "networked": False}]
    assert M.screen_request(O["A"], lines)["status"] == "Flagged"
    d = {"decision": "approve", "password": PW}
    assert pmu.post(f"/supply-chain/waivers/{WID}/decide", data={**d, "csrf_token": t("pmu")}).status_code == 403 and isb.post(f"/supply-chain/waivers/{WID}/decide", data={**d, "csrf_token": t("isb")}).status_code in (403, 404)
    assert con.post(f"/supply-chain/waivers/{WID}/decide", data=d).status_code == 403
    con.post(f"/supply-chain/waivers/{WID}/decide", data={**d, "password": "wrong-password", "csrf_token": t("con")}); assert q("SELECT status FROM sc_waivers WHERE id=?", (WID,), one=True)["status"] == "Pending"
    assert con.post(f"/supply-chain/waivers/{WID}/decide", data={**d, "csrf_token": t("con")}, follow_redirects=False).status_code == 303
    w1 = q("SELECT * FROM sc_waivers WHERE id=?", (WID,), one=True); e = q("SELECT * FROM esign WHERE kind='scwaiver'", one=True)
    assert w1["status"] == "Approved" and e["signer"] == "con" and e["org_id"] == O["A"] and w1["esign_id"] == e["id"]
    assert M.screen_request(O["A"], lines)["status"] == "Waived" and M.screen_request(O["B"], lines)["status"] == "Flagged"   # a waiver covers only its own organization
    assert con.post(f"/supply-chain/waivers/{WID}/decide", data={**d, "csrf_token": t("con")}).status_code == 409
    ex("INSERT INTO sc_waivers(org_id,subject,name_norm,rule,reason,requested_by,ts) VALUES(?,?,?,?,?,?,?)", (O["A"], "Zte", "zte", "TAA", "Sample reason text here", "con", now()))
    assert con.post(f"/supply-chain/waivers/{q('SELECT MAX(id) m FROM sc_waivers', one=True)['m']}/decide", data={**d, "csrf_token": t("con")}).status_code == 403   # no self-approval
    from app.p4 import approvals; assert approvals.verify()["ok"]
    ok("waivers: reason (and agency reference for a statutory rule) required, ISSO/FSO/PM request, Contracts signs with password re-auth, no self-approval, e-sign recorded per org, scoped to its organization")
    # simulator (acceptance test 6) and summary
    sim = {"lines": "Example Cameras Co | Example Cameras Co | Freedonia | Hardware | no", "org_id": O["A"], "charge_type": "Direct", "taa": "1"}
    assert "Result: Flagged" in isa.post("/supply-chain/simulate", data={**sim, "csrf_token": t("isa")}).text and "Result: Pass" in isa.post("/supply-chain/simulate", data={**sim, "charge_type": "Indirect", "csrf_token": t("isa")}).text
    assert aud.post("/supply-chain/simulate", data={**sim, "csrf_token": t("aud")}).status_code == 403 and isa.post("/supply-chain/simulate", data=sim).status_code == 403 and isb.post("/supply-chain/simulate", data={**sim, "csrf_token": t("isb")}).status_code in (403, 404)
    s = aud.get("/supply-chain/summary.json").json(); assert s["vendors"] == 2 and s["ratings"]["High"] == 1 and s["ratings"]["Not reviewed"] == 1 and s["waivers_pending"] == 1 and s["ruleset"] == S.RULES["version"]
    ok("simulator (read-only auditors cannot post): TAA clause + non-designated country flags a Direct line, the same line Indirect does not; summary counts are tenant-scoped")
print("ALL PASS")
