"""BOD 26-04 due dates end to end: exposure flag on the asset form, KEV + SSVC (stubbed CVE service), recompute + history,
past-due view, CSV / API export columns, ISSO-only manual inputs, tenant isolation and read-only tenant roles. Usage: BASE."""
import os, re, sys, json, sqlite3, datetime as dt, httpx
sys.path.insert(0, ".")
from tests.isolation import require_isolated; require_isolated()
B = sys.argv[1]; pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1)
db = sqlite3.connect(os.environ["E2E_DB"], timeout=10); db.row_factory = sqlite3.Row
STUB = os.environ.get("ITOPS_SSVC_STUB_DIR")
def ok(m): print("PASS", m)
def C(u, p):
    c = httpx.Client(base_url=B, follow_redirects=False, timeout=60, headers={"Origin": B})
    r = c.post("/login", data={"username": u, "password": p}); assert r.status_code in (302, 303), (u, r.status_code); return c
def clean():
    db.execute("DELETE FROM asset_cves WHERE cve_id LIKE 'CVE-2099-%'"); db.execute("DELETE FROM cves WHERE cve_id LIKE 'CVE-2099-%'")
    db.execute("DELETE FROM vuln_due_hist WHERE cve_id LIKE 'CVE-2099-%'")
    db.execute("DELETE FROM org_members WHERE username LIKE 'bod_%'"); db.execute("DELETE FROM users WHERE username LIKE 'bod_%'")
    db.execute("DELETE FROM assets WHERE name LIKE 'BOD-%'"); db.execute("DELETE FROM orgs WHERE name LIKE 'BOD %'"); db.commit()
clean()
today = dt.date.today(); D = lambda n: (today + dt.timedelta(days=n)).isoformat()
adm = C("admin", pw)
for n in ("A", "B"): adm.post("/orgs/new", data={"name": f"BOD {n}"})
O = {n: db.execute("SELECT id FROM orgs WHERE name=?", (f"BOD {n}",)).fetchone()[0] for n in ("A", "B")}
r = adm.post("/assets/save", data={"name": "BOD-EDGE", "type": "Firewall", "vendor": "Palo Alto", "org_id": str(O["A"]), "public_exposed": "1"})
assert r.status_code == 303, r.text[:200]
A1 = db.execute("SELECT id, public_exposed, exposure_by FROM assets WHERE name='BOD-EDGE'").fetchone()
assert A1["public_exposed"] == 1 and A1["exposure_by"] == "admin"; ok("asset form saves 'reachable from the internet' with who set it")
assert "Reachable from the internet" in adm.get(f"/assets/{A1['id']}").text; ok("asset page shows the exposure question")
A2 = db.execute("INSERT INTO assets(name,type,status,org_id) VALUES('BOD-CORE','Switch','unknown',?)", (O["B"],)).lastrowid
# KEV CVE added 2 days ago; non-KEV CVE; old KEV (40 days) for past-due
db.execute("INSERT INTO cves(cve_id,summary,cvss,severity,kev,kev_due,kev_added,source) VALUES('CVE-2099-0001','BOD test kev',9.8,'KEV',1,?,?,'cisa-kev')", (D(19), D(-2)))
db.execute("INSERT INTO cves(cve_id,summary,cvss,severity,kev,source) VALUES('CVE-2099-0002','BOD test non-kev',7.5,'HIGH',0,'nvd')")
db.execute("INSERT INTO cves(cve_id,summary,cvss,severity,kev,kev_added,source) VALUES('CVE-2099-0003','BOD test old kev',8.0,'KEV',1,?,'cisa-kev')", (D(-40),))
for c in ("CVE-2099-0001", "CVE-2099-0002"): db.execute("INSERT INTO asset_cves(asset_id,cve_id,status,confidence) VALUES(?,?,'Open','confirmed')", (A1["id"], c))
db.execute("INSERT INTO asset_cves(asset_id,cve_id,status,confidence) VALUES(?,?,'Open','confirmed')", (A2, "CVE-2099-0003"))
db.commit()
assert db.execute("SELECT first_seen FROM asset_cves WHERE cve_id='CVE-2099-0002'").fetchone()[0]; ok("first found date is stamped on new CVE links")
assert adm.post("/vuln-due/recalc").status_code == 303
due = lambda c: db.execute("SELECT bod_due, bod_rule FROM asset_cves WHERE cve_id=?", (c,)).fetchone()
d1 = due("CVE-2099-0001"); assert d1[0] == D(1) and "row 1" in d1[1] and "forensic" in d1[1] and "assumed" in d1[1], tuple(d1)
ok("KEV on an internet-facing device, unknown SSVC -> 3 days + forensic triage from the KEV date (assumed worst case)")
d2 = due("CVE-2099-0002"); assert d2[0] == D(3) and "row 5" in d2[1], tuple(d2); ok("non-KEV, internet-facing, unknown SSVC -> 3 days (assumed)")
d3 = due("CVE-2099-0003"); assert d3[0] == D(-37) and "row 1" in d3[1], tuple(d3); ok("old KEV on device with exposure not set -> past due")
# SSVC from the (stubbed) CVE service
if STUB:
    os.makedirs(STUB, exist_ok=True)
    rec = lambda a, t: {"containers": {"adp": [{"metrics": [{"other": {"type": "ssvc", "content": {"options": [{"Automatable": a}, {"Technical Impact": t}]}}}]}]}}
    json.dump(rec("no", "partial"), open(f"{STUB}/CVE-2099-0001.json", "w")); json.dump(rec("no", "partial"), open(f"{STUB}/CVE-2099-0002.json", "w"))
    r = adm.post("/vuln-due/ssvc-sync"); assert r.status_code == 303 and "CISA" in r.headers["location"], r.headers.get("location")
    assert db.execute("SELECT automatable, tech_impact, ssvc_src FROM cves WHERE cve_id='CVE-2099-0001'").fetchone()[:] == ("no", "partial", "cisa-vulnrichment")
    d1 = due("CVE-2099-0001"); assert d1[0] == D(12) and "row 4" in d1[1] and "assumed" not in d1[1], tuple(d1); ok("CISA SSVC fills automatable/impact -> KEV internet partial = 14 days")
    d2 = due("CVE-2099-0002"); assert d2[0] == D(60) and "row 8" in d2[1]; ok("non-KEV internet partial not automatable = 60 days")
else:
    print("NOTE ITOPS_SSVC_STUB_DIR not set; setting SSVC by hand instead")
    for c in ("CVE-2099-0001", "CVE-2099-0002"): adm.post(f"/vuln-due/cve/{c}", data={"automatable": "no", "tech_impact": "partial"})
# Taking the device off the internet moves dates back (non-KEV -> fix on upgrade)
r = adm.post(f"/assets/{A1['id']}/exposure", data={"public_exposed": "0", "note": "moved behind VPN"}); assert r.status_code == 303
d2 = due("CVE-2099-0002"); assert d2[0] is None and "row 16" in d2[1], tuple(d2); ok("internal only, non-KEV, not automatable -> fix at next upgrade")
d1 = due("CVE-2099-0001"); assert d1[0] == D(12) and "row 12" in d1[1]; ok("internal only KEV partial -> 14 days")
h = db.execute("SELECT COUNT(*) FROM vuln_due_hist WHERE cve_id='CVE-2099-0002'").fetchone()[0]; assert h >= 3, h; ok(f"history keeps every change ({h} rows for one item)")
j = adm.get("/vuln-due/history?fmt=json&cve=CVE-2099-0002").json(); assert j and j[0]["new_rule"].startswith("BOD 26-04 row 16") and j[-1]["old_rule"] is None; ok("history JSON: newest first, first calculation kept")
assert "audit" not in j[0]
# Page, past-due filter, CSV, API
t = adm.get("/vuln-due").text; assert "BOD 26-04" in t and "BOD 22-01" in t and "revoked" in t and "CVE-2099-0001" in t; ok("due date page explains the rule change")
t = adm.get("/vuln-due?overdue_only=1").text; assert "CVE-2099-0003" in t and "CVE-2099-0001" not in t; ok("past-due filter")
csvt = adm.get("/vuln-due.csv").text; assert csvt.startswith("asset,cve,status,publicly_exposed") and "CVE-2099-0003" in csvt and "next upgrade" in csvt; ok("CSV export with inputs and rule")
api = [x for x in adm.get("/api/vulnerabilities").json() if x["cve_id"].startswith("CVE-2099")]
assert api and {"bod_due", "bod_rule", "public_exposed", "automatable", "tech_impact", "first_seen"} <= set(api[0]); ok("vulnerabilities API/export has BOD 26-04 columns")
r = adm.get("/vulns"); assert r.status_code == 303 and r.headers["location"] == "/vulnerabilities", (r.status_code, r.headers.get("location"))
assert "BOD 26-04" in adm.get("/vulnerabilities").text; ok("CVE list (Vulnerabilities > By vulnerability, /vulns redirects there) shows BOD 26-04 due")
# Roles + tenancy
P = "Bod-Tenant-Pass-31!"
for un, org, role, groups in (("bod_aisso", "A", "isso", "ISSO"), ("bod_anet", "A", "operator", "Network"), ("bod_aro", "A", "readonly", "Network"), ("bod_bnet", "B", "operator", "Network")):
    adm.post("/users/save", data={"username": un, "password": P, "name": un, "email": f"{un}@e2e.local", "groups": groups})
    adm.post(f"/orgs/{O[org]}/member", data={"username": un, "role": role})
AI, AN, ARO, BN = (C(x, P) for x in ("bod_aisso", "bod_anet", "bod_aro", "bod_bnet"))
t = AN.get("/vuln-due").text; assert "BOD-EDGE" in t and "BOD-CORE" not in t; ok("tenant A sees only its devices")
t = BN.get("/vuln-due").text; assert "BOD-CORE" in t and "BOD-EDGE" not in t; ok("tenant B sees only its devices")
assert "CVE-2099-0001" not in BN.get("/vuln-due.csv").text; ok("CSV is tenant scoped")
assert not [x for x in BN.get("/vuln-due/history?fmt=json").json() if x["asset_id"] == A1["id"]]; ok("history is tenant scoped")
assert BN.post(f"/assets/{A1['id']}/exposure", data={"public_exposed": "1"}).status_code in (403, 404); ok("other tenant cannot change exposure")
assert ARO.post(f"/assets/{A1['id']}/exposure", data={"public_exposed": "1"}).status_code == 403; ok("read-only tenant role cannot change exposure")
assert AN.post("/vuln-due/cve/CVE-2099-0001", data={"automatable": "yes", "tech_impact": "total"}).status_code == 403; ok("only ISSO sets automatable/impact by hand")
assert AI.post("/vuln-due/cve/CVE-2099-0001", data={"automatable": "yes", "tech_impact": "total"}).status_code == 303
d1 = due("CVE-2099-0001"); assert d1[0] == D(1) and "row 9" in d1[1]; ok("ISSO override -> internal KEV automatable total = 3 days + triage")
assert db.execute("SELECT ssvc_src FROM cves WHERE cve_id='CVE-2099-0001'").fetchone()[0] == "manual"
if STUB:
    adm.post("/vuln-due/ssvc-sync"); assert db.execute("SELECT automatable FROM cves WHERE cve_id='CVE-2099-0001'").fetchone()[0] == "yes"; ok("sync never overwrites values set by hand")
assert db.execute("SELECT COUNT(*) FROM audit WHERE action LIKE 'BOD 26-04:%'").fetchone()[0] >= 4; ok("changes are audited")
clean(); print("BOD 26-04 ALL OK")
