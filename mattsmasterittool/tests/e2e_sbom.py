"""SBOM + vendor risk e2e: CycloneDX + SPDX parse, offline OSV match, vendor scoring/flags, de-duplicated alerts, roles. Usage: BASE."""
import os, re, sys, json, sqlite3, datetime as dt, httpx
sys.path.insert(0, "."); from app.db import hashpw
B = sys.argv[1]; pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1); DB = os.environ.get("E2E_DB", "/tmp/p3/itops.db")
def ok(m): print("PASS", m)
db = sqlite3.connect(DB, timeout=10); db.row_factory = sqlite3.Row
if os.environ.get("MMIT_E2E"):
    for k in ("webhook_url","splunk_hec_url","smtp_host","alert_emails"):
        db.execute("INSERT INTO settings(k,v) VALUES(?, '') ON CONFLICT(k) DO UPDATE SET v=''", (k,))
    try: db.execute("UPDATE webhooks SET active=0")
    except Exception: pass
    db.commit()
sinks = [r[0] for r in db.execute("SELECT k FROM settings WHERE k IN ('webhook_url','splunk_hec_url','smtp_host','alert_emails') AND COALESCE(v,'')!=''")]
assert not sinks and not db.execute("SELECT COUNT(*) FROM webhooks WHERE active=1").fetchone()[0], "refusing: alert sinks configured (no external sends)"
for t in ("sbom_docs", "sbom_comps", "vrisk", "vrisk_alerted", "vrisk_org"): db.execute(f"DELETE FROM {t}")
db.execute("DELETE FROM alerts WHERE kind='VENDOR_RISK'"); db.execute("DELETE FROM users WHERE username='sb_net'"); db.execute("DELETE FROM vendors WHERE name LIKE 'SBV %'")
db.execute("DELETE FROM vs_feed WHERE vuln_id LIKE 'GHSA-sbt%'"); db.execute("DELETE FROM vs_vuln WHERE id LIKE 'GHSA-sbt%'")
db.execute("INSERT INTO vs_feed VALUES('GHSA-sbt1','PyPI','requests','0','2.31.0')"); db.execute("INSERT INTO vs_vuln VALUES('GHSA-sbt1','[\"CVE-2099-0001\"]','',9.8,'test crit','{}',1e12)")
db.execute("INSERT INTO vs_feed VALUES('GHSA-sbt2','npm','@acme/lib','1.0.0','1.2.0')"); db.execute("INSERT INTO vs_vuln VALUES('GHSA-sbt2','[]','',5.0,'test med','{}',1e12)")
db.execute("INSERT INTO vendors(name) VALUES('SBV Acme')"); db.execute("INSERT INTO vendors(name) VALUES('SBV Safe')")
db.execute("INSERT INTO users(username,pw_hash,groups,source) VALUES('sb_net',?,'Network','local')", (hashpw("Net-pass-1234!"),)); db.commit()
acme = db.execute("SELECT id FROM vendors WHERE name='SBV Acme'").fetchone()[0]; safe = db.execute("SELECT id FROM vendors WHERE name='SBV Safe'").fetchone()[0]
def C(u, p): c = httpx.Client(base_url=B, follow_redirects=False, timeout=60); c.post("/login", data={"username": u, "password": p}); return c
def msg(r): return httpx.URL(r.headers.get("location", "")).params.get("msg", "")
a = C("admin", pw); assert C("sb_net", "Net-pass-1234!").get("/sbom").status_code == 403; ok("Network role 403")
cdx = {"bomFormat": "CycloneDX", "specVersion": "1.5", "metadata": {"component": {"name": "AcmeApp", "version": "3.1"}}, "components": [
    {"name": "requests", "version": "2.25.0", "purl": "pkg:pypi/requests@2.25.0", "licenses": [{"license": {"id": "Apache-2.0"}}]},
    {"name": "lib", "version": "1.1.0", "purl": "pkg:npm/%40acme/lib@1.1.0", "components": [{"name": "left-pad", "version": "1.3.0", "purl": "pkg:npm/left-pad@1.3.0"}]},
    {"name": "requests-new", "version": "2.32.0", "purl": "pkg:pypi/requests@2.32.0"}]}
m = msg(a.post("/sbom/upload", data={"vendor_id": str(acme)}, files={"file": ("bom.json", json.dumps(cdx))})); assert "CycloneDX SBOM: 4 components, 2 vulnerabilities" in m, m; ok("CycloneDX nested + scoped npm purl + offline match")
spdx = {"spdxVersion": "SPDX-2.3", "name": "SafeTool", "packages": [{"name": "requests", "versionInfo": "2.31.0", "licenseConcluded": "Apache-2.0",
    "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:pypi/requests@2.31.0"}]}]}
m = msg(a.post("/sbom/upload", data={"vendor_id": str(safe)}, files={"file": ("s.spdx.json", json.dumps(spdx))})); assert "SPDX SBOM: 1 components, 0 vulnerabilities" in m, m; ok("SPDX parsed, fixed version not flagged")
assert "Bad SBOM" in msg(a.post("/sbom/upload", files={"file": ("x.json", "{}")})); ok("non-SBOM rejected")
d = lambda n: (dt.date.today() + dt.timedelta(days=n)).isoformat()
a.post(f"/sbom/vendor/{acme}", data={"criticality": "4", "data_access": "cui", "cert": "SOC 2 Type II", "cert_expiry": d(-5), "last_assessed": d(-400)})
a.post(f"/sbom/vendor/{safe}", data={"criticality": "1", "data_access": "none", "cert": "ISO 27001", "cert_expiry": d(200), "last_assessed": d(-10)})
assert db.execute("SELECT next_due FROM vrisk WHERE vendor_id=?", (acme,)).fetchone()[0] == d(-220); ok("next due auto = 180d for critical vendor")
r = {v["name"]: v for v in a.get("/api/sbom/summary").json()["vendors"]}
assert r["SBV Acme"]["tier"] == "High" and r["SBV Acme"]["score"] == 100, r["SBV Acme"]; assert any("overdue" in f for f in r["SBV Acme"]["flags"]) and any("2 SBOM vulns (1 critical)" in f for f in r["SBV Acme"]["flags"])
assert r["SBV Safe"]["tier"] == "Low" and r["SBV Safe"]["score"] == 10, r["SBV Safe"]; ok("vendor scores / tiers / flags")
assert "3 new alerts" in msg(a.post("/sbom/check")); assert "0 new alerts" in msg(a.post("/sbom/check")); ok("alerts fired once (overdue, cert, critical vuln)")
assert "CVE-2099-0001" in a.get("/sbom").text; ok("page renders")
# ---------------- tenancy: platform + A/B/C, readonly, multi-tenant ISSO ----------------
P2 = "Sbom-Tenant-Pass-9!"
db.execute("DELETE FROM org_members WHERE username LIKE 'st_%'"); db.execute("DELETE FROM users WHERE username LIKE 'st_%'"); db.execute("DELETE FROM orgs WHERE name LIKE 'SbT %'"); db.commit()
for n in ("A", "B", "C"): a.post("/orgs/new", data={"name": f"SbT {n}"})
O = {n: db.execute("SELECT id FROM orgs WHERE name=?", (f"SbT {n}",)).fetchone()[0] for n in ("A", "B", "C")}
for un, grp, mem in (("st_a", "Server", [("A", "tenant_admin")]), ("st_aro", "Auditor", [("A", "readonly")]), ("st_b", "Server", [("B", "operator")]),
                     ("st_c", "Server", [("C", "tenant_admin")]), ("st_isso", "ISSO", [("A", "isso"), ("B", "isso")]), ("st_none", "Server", [])):
    a.post("/users/save", data={"username": un, "password": P2, "name": un, "email": f"{un}@e2e.local", "groups": grp})
    for o, role in mem: a.post(f"/orgs/{O[o]}/member", data={"username": un, "role": role})
A, ARO, Bc, Cc, IS, NO = (C(x, P2) for x in ("st_a", "st_aro", "st_b", "st_c", "st_isso", "st_none"))
for c, o in ((A, "A"), (Bc, "B")): c.post("/vendors/save", data={"org_id": O[o], "name": "SBV Acme", "notes": f"{o}-vendor-contact"})
vA = db.execute("SELECT id FROM vendors WHERE name='SBV Acme' AND org_id=?", (O["A"],)).fetchone()[0]; vB = db.execute("SELECT id FROM vendors WHERE name='SBV Acme' AND org_id=?", (O["B"],)).fetchone()[0]
assert len({acme, vA, vB}) == 3; ok("same vendor name owned separately by legacy/A/B (per-org uniqueness)")
def summ(c, org=0):
    r = c.get("/api/sbom/summary", params={"org": org} if org else None); return r.status_code, (r.json() if r.status_code == 200 else {})
st, j = summ(NO); assert st == 200 and j["sboms"] == [] and j["vendors"] == []; ok("no-membership user: empty (fail closed)")
for c in (A, Bc, Cc, IS): assert not summ(c)[1]["sboms"] and not any(v["name"] == "SBV Acme" for v in summ(c)[1]["vendors"]); ok("legacy (NULL-owned) SBOMs + vendor assessments are global-admin only")
bomA = {"bomFormat": "CycloneDX", "specVersion": "1.5", "metadata": {"component": {"name": "AppA-secret", "version": "1"}}, "components": [{"name": "requests", "version": "2.25.0", "purl": "pkg:pypi/requests@2.25.0"}]}
bomB = {"bomFormat": "CycloneDX", "specVersion": "1.5", "metadata": {"component": {"name": "AppB-secret", "version": "1"}}, "components": [{"name": "left-pad", "version": "1.3.0", "purl": "pkg:npm/left-pad@1.3.0"}]}
assert A.post("/sbom/upload", files={"file": ("a.json", json.dumps(bomA))}).status_code == 400; ok("tenant upload without org_id rejected")
assert A.post("/sbom/upload", data={"org_id": O["B"]}, files={"file": ("a.json", json.dumps(bomA))}).status_code == 403; ok("A cannot upload into B")
assert ARO.post("/sbom/upload", data={"org_id": O["A"]}, files={"file": ("a.json", json.dumps(bomA))}).status_code == 403; ok("readonly cannot upload")
assert A.post("/sbom/upload", data={"org_id": O["A"], "vendor_id": "999999"}, files={"file": ("a.json", json.dumps(bomA))}).status_code == 404; ok("unknown vendor reference 404")
assert A.post("/sbom/upload", data={"org_id": O["A"], "vendor_id": str(acme)}, files={"file": ("a.json", json.dumps(bomA))}).status_code == 404 and A.post("/sbom/upload", data={"org_id": O["A"], "vendor_id": str(vB)}, files={"file": ("a.json", json.dumps(bomA))}).status_code == 404; ok("upload referencing legacy or B's vendor record 404")
assert "1 vulnerabilities" in msg(A.post("/sbom/upload", data={"org_id": O["A"], "vendor_id": str(vA)}, files={"file": ("a.json", json.dumps(bomA))})); ok("A upload stamped A, matched offline")
Bc.post("/sbom/upload", data={"org_id": O["B"], "vendor_id": str(vB)}, files={"file": ("b.json", json.dumps(bomB))})
dA = db.execute("SELECT id, org_id FROM sbom_docs WHERE product='AppA-secret'").fetchone(); dB = db.execute("SELECT id FROM sbom_docs WHERE product='AppB-secret'").fetchone()[0]
dL = db.execute("SELECT id FROM sbom_docs WHERE org_id IS NULL LIMIT 1").fetchone()[0]
assert dA["org_id"] == O["A"]; ok("doc owner stamped")
assert Bc.post(f"/sbom/{dA['id']}/delete").status_code == 404 and A.post(f"/sbom/{dL}/delete").status_code == 404 and ARO.post(f"/sbom/{dA['id']}/delete").status_code == 403; ok("cross-tenant / legacy delete 404, readonly 403")
A.post(f"/sbom/vendor/{vA}", data={"org_id": O["A"], "criticality": "1", "cert": "ISO", "cert_expiry": d(100), "last_assessed": d(-1), "notes": "A-private-note"})
assert A.post(f"/sbom/vendor/{vA}", data={"org_id": O["B"], "criticality": "4"}).status_code == 403 and A.post(f"/sbom/vendor/{vA}", data={"criticality": "4"}).status_code == 400; ok("A cannot write B's or global vendor assessment")
assert ARO.post(f"/sbom/vendor/{vA}", data={"org_id": O["A"], "criticality": "4"}).status_code == 403; ok("readonly cannot assess")
assert db.execute("SELECT criticality FROM vrisk WHERE vendor_id=?", (acme,)).fetchone()[0] == 4; ok("legacy global assessment untouched by tenant")
_, ja = summ(A); _, jb = summ(Bc); _, jc = summ(Cc)
assert [x["product"] for x in ja["sboms"]] == ["AppA-secret"] and [x["product"] for x in jb["sboms"]] == ["AppB-secret"] and jc["sboms"] == []; ok("SBOM docs isolated A/B/C")
va = [v for v in ja["vendors"] if v["name"] == "SBV Acme"]; vb = [v for v in jb["vendors"] if v["name"] == "SBV Acme"]
assert len(va) == 1 and va[0]["notes"] == "A-private-note" and va[0]["criticality"] == 1 and vb and vb[0]["notes"] is None and "A-private-note" not in json.dumps(jb); ok("vendor assessments per tenant; B never sees A's notes")
assert not any(v["name"] == "SBV Safe" for v in ja["vendors"]) and jc["vendors"] == []; ok("tenants cannot enumerate unrelated catalog vendors via risk list")
assert summ(A, O["B"])[0] == 403; ok("tenant filter outside scope 403")
_, ji = summ(IS); assert sorted(x["product"] for x in ji["sboms"]) == ["AppA-secret", "AppB-secret"] and summ(IS, O["C"])[0] == 403; ok("multi-tenant ISSO sees A∪B only; C denied")
_, jg = summ(a); _, jgA = summ(a, O["A"])
assert {"AcmeApp", "SafeTool", "AppA-secret", "AppB-secret"} <= {x["product"] for x in jg["sboms"]} and [x["product"] for x in jgA["sboms"]] == ["AppA-secret"]; ok("global admin all + tenant filter")
pa = A.get("/sbom").text; assert "AppB-secret" not in pa and "AcmeApp" not in pa and "AppA-secret" in pa; ok("page scoped")
assert ARO.post("/sbom/check").status_code == 403 and ARO.post("/sbom/rematch").status_code == 403; ok("readonly cannot check/rematch")
Bc.post(f"/sbom/vendor/{vB}", data={"org_id": O["B"], "criticality": "4", "last_assessed": d(-400)})
db.execute("DELETE FROM alerts WHERE message LIKE '[SbT %'"); db.commit()
m = msg(Bc.post("/sbom/check")); al = [r[0] for r in db.execute("SELECT message FROM alerts WHERE message LIKE '[SbT %'")]
assert al and all(x.startswith("[SbT B] ") for x in al); ok(f"B check only B-labelled alerts ({m})")
assert all(r[0] == O["B"] for r in db.execute("SELECT org_id FROM alerts WHERE message LIKE '[SbT B]%'")); ok("B alerts owned by B")
assert "Re-matched" in msg(Bc.post("/sbom/rematch")); ok("tenant rematch (own docs)")
for t in ("sbom_docs", "sbom_comps", "vrisk", "vrisk_alerted", "vrisk_org"): db.execute(f"DELETE FROM {t}")
db.execute("DELETE FROM alerts WHERE kind='VENDOR_RISK'"); db.execute("DELETE FROM org_members WHERE username LIKE 'st_%'"); db.execute("DELETE FROM users WHERE username LIKE 'st_%'"); db.execute("DELETE FROM orgs WHERE name LIKE 'SbT %'"); db.execute("DELETE FROM vendors WHERE name LIKE 'SBV %'"); db.commit()
print("ALL SBOM PASS")
