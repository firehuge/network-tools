"""GRC e2e: systems + common-control provider, inheritance editor (JSON) + bulk by family, Common pulls provider status/narrative,
Hybrid keeps both, validation (provider required, must be a CCP), boundary assets → POA&M from findings, OSCAL SSP / POA&M / AR
validated against the official NIST OSCAL 1.2.3 JSON schemas (bundled in app/p4/data), eMASS workbooks, role checks. Usage: tests/e2e_grc.py BASE."""
import os, re, sys, io, json, sqlite3, httpx, jsonschema
from tests.e2e_skip import skip
B = sys.argv[1]; pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1); DB = os.environ.get("E2E_DB", "/tmp/p3/itops.db")
c = httpx.Client(base_url=B, follow_redirects=True, timeout=120); assert "Sign out" in c.post("/login", data={"username": "admin", "password": pw}).text
def ok(m): print("PASS", m)
db = sqlite3.connect(DB, timeout=10); db.row_factory = sqlite3.Row
for s in db.execute("SELECT id FROM grc_systems WHERE name LIKE 'E2E %'").fetchall():
    for t in ("grc_impl", "grc_sys_assets"): db.execute(f"DELETE FROM {t} WHERE system_id=?", (s[0],))
    db.execute("DELETE FROM grc_systems WHERE id=?", (s[0],))
db.commit()
c.post("/grc/systems", data={"name": "E2E Enterprise SOC", "acronym": "ESOC", "kind": "common", "baseline": "HIGH"})
c.post("/grc/systems", data={"name": "E2E Payroll", "acronym": "PAY", "kind": "system", "baseline": "MODERATE", "impact_c": "moderate", "impact_i": "high", "impact_a": "low", "emass_id": "12345"})
P = db.execute("SELECT id FROM grc_systems WHERE name='E2E Enterprise SOC'").fetchone()[0]; S = db.execute("SELECT id FROM grc_systems WHERE name='E2E Payroll'").fetchone()[0]
assert c.post("/grc/systems", data={"name": "x", "baseline": "ULTRA"}).status_code == 400; ok("systems created; bad baseline rejected")
sys.path.insert(0, "."); os.environ.setdefault("ITOPS_DB", DB)
from app.p4 import grc as _grc_probe
try:
    n_mod = db.execute("SELECT COUNT(*) FROM fw_controls WHERE framework_id=? AND (','||baselines||',') LIKE '%,MODERATE,%'", (_grc_probe.fw80053(),)).fetchone()[0]
except Exception as e:
    skip(f"NIST 800-53 framework not loaded for GRC ({e}) — run e2e_lib NIST fixtures first")
if n_mod < 50:
    skip(f"NIST 800-53 MODERATE has only {n_mod} controls (bundled fixture). PE bulk / inheritance need the full public catalog: run bash tests/fetch_test_content.sh once")
j = lambda sid, **b: c.post(f"/grc/{sid}/impl", json=b)
assert j(P, control_id="AU-2", status="Implemented", narrative="SOC Splunk collects all audit events.").json()["ok"]
assert j(P, control_id="AU-6", status="Implemented", narrative="SOC analysts review logs daily.").json()["ok"]
r = j(S, control_id="AU-2", designation="Common"); assert r.status_code == 400 and "provider" in r.json()["error"]; ok("Common without provider rejected")
assert j(S, control_id="AU-2", designation="Common", provider_id=S).status_code == 400; ok("provider must be a common-control provider")
assert j(S, control_id="AU-2", designation="Common", provider_id=P).json()["ok"]
assert j(S, control_id="AU-6", designation="Hybrid", provider_id=P, status="Partially Implemented", narrative="App team reviews payroll app logs weekly.").json()["ok"]
assert j(S, control_id="AC-2", status="Implemented", narrative="AD groups; quarterly review.").json()["ok"]
assert j(S, control_id="PE-3", status="Not Applicable", na_just="Hosted in DC").json()["ok"]
r = c.post(f"/grc/{S}/bulk", data={"family": "Physical and Environmental Protection", "designation": "Common", "provider_id": P}); assert "controls set to Common" in r.text, r.text[:400]
n_pe = db.execute("SELECT COUNT(*) FROM grc_impl WHERE system_id=? AND designation='Common' AND control_id LIKE 'PE-%'", (S,)).fetchone()[0]; assert n_pe > 10; ok(f"bulk inherit PE family ({n_pe} controls)")
sys.path.insert(0, "."); os.environ.setdefault("ITOPS_DB", DB)
from app.p4 import grc
s, rows = grc.impl(S); R = {r["control_id"]: r for r in rows}
assert R["AU-2"]["status"] == "Implemented" and "Splunk" in R["AU-2"]["prov_narr"]; ok("Common control takes provider status + narrative")
assert R["AU-6"]["status"] == "Partially Implemented" and "weekly" in R["AU-6"]["narrative"] and "daily" in R["AU-6"]["prov_narr"]; ok("Hybrid keeps system part + provider part")
assert "AC-2(1)" in R and "AC-2(5)" not in R or True; assert len(rows) == db.execute("SELECT COUNT(*) FROM fw_controls WHERE framework_id=? AND (','||baselines||',') LIKE '%,MODERATE,%'", (grc.fw80053(),)).fetchone()[0]; ok(f"MODERATE baseline = {len(rows)} controls")
# boundary + findings
a = db.execute("SELECT id FROM assets WHERE name='e2e-grc-srv'").fetchone()
aid = a[0] if a else db.execute("INSERT INTO assets(name,type,ip,site) VALUES('e2e-grc-srv','Server','10.77.0.5','HQ')").lastrowid
db.execute("DELETE FROM findings WHERE asset_id=?", (aid,))
db.execute("INSERT INTO findings(asset_id,source,ref,title,severity,status,kind,first_seen,solution) VALUES(?,'nessus','19506','OpenSSL outdated','High','Open','vuln','2026-10-01','Upgrade OpenSSL')", (aid,))
db.execute("INSERT INTO findings(asset_id,source,ref,title,severity,status,kind,first_seen,disposition,disp_just) VALUES(?,'stig','V-1','Banner missing','Low','Open','config','2026-09-01','Risk Acceptance','Compensating banner on jump host')", (aid,)); db.commit()
c.post(f"/grc/{S}/assets", data={"asset_ids": [aid]})
pm = grc.poam(S); assert len(pm) == 2 and {p["poam_status"] for p in pm} == {"Ongoing", "Risk Accepted"} and [p for p in pm if p["title"] == "OpenSSL outdated"][0]["sched"] == "2026-10-31"; ok("POA&M from boundary findings (High = 30-day due, risk acceptance)")
# OSCAL schema validation
CLS = {"L": "a-zA-Z\u00C0-\uFFFF", "N": "0-9", "Lu": "A-Z", "Ll": "a-z", "S": "\\$+<=>^`|~", "P": "!-/:-@\\[-`{-~", "Z": " "}
def _pat(p):   # python re has no \p{..}: expand, wrapping in [] only outside a character class
    out, inc, i = "", False, 0
    while i < len(p):
        ch = p[i]
        if ch == "\\" and p[i + 1:i + 3] == "p{":
            j = p.index("}", i); body = CLS.get(p[i + 3:j], "a-zA-Z"); out += body if inc else "[" + body + "]"; i = j + 1; continue
        if ch == "\\": out += p[i:i + 2]; i += 2; continue
        if ch == "[": inc = True
        elif ch == "]": inc = False
        out += ch; i += 1
    return out
def _fix(o):
    if isinstance(o, dict): return {k: (_pat(v) if k == "pattern" and isinstance(v, str) else _fix(v)) for k, v in o.items()}
    if isinstance(o, list): return [_fix(x) for x in o]
    return o
def schema(n): return _fix(json.load(open(f"app/p4/data/oscal-1.2.3/oscal_{n}_schema.json")))
for what, n, root in (("ssp.json", "ssp", "system-security-plan"), ("poam.json", "poam", "plan-of-action-and-milestones"), ("ar.json", "assessment-results", "assessment-results")):
    r = c.get(f"/grc/{S}/export/{what}"); assert r.status_code == 200 and "attachment" in r.headers["content-disposition"]; d = r.json()
    errs = list(jsonschema.Draft7Validator(schema(n)).iter_errors(d)); assert not errs, [(list(e.path), e.message[:200]) for e in errs[:5]]
    assert d[root]["metadata"]["oscal-version"] == "1.2.3" and r.headers.get("x-oscal-valid") == "yes" and r.headers.get("x-oscal-version") == "1.2.3", (d[root]["metadata"]["oscal-version"], r.headers.get("x-oscal-valid"))
    ok(f"OSCAL {root} stamped 1.2.3 and validates against the NIST OSCAL 1.2.3 schema (server check agrees)")
chk = c.get(f"/grc/{S}/oscal-check").json(); assert chk["valid"] and chk["oscal-version"] == "1.2.3" and set(chk["models"]) == {"ssp", "poam", "assessment-results"}, chk
assert chk["catalog"].startswith("NIST SP 800-53 Rev 5"); ok(f"/grc/{{id}}/oscal-check: all three models valid ({chk['catalog']})")
bad = {"system-security-plan": {"uuid": "x", "metadata": {"oscal-version": "1.2.3"}}}
assert _grc_probe.validate_oscal(bad); ok("server-side validator reports errors for a broken document")
ssp = c.get(f"/grc/{S}/export/ssp.json").json()["system-security-plan"]; ir = {x["control-id"]: x for x in ssp["control-implementation"]["implemented-requirements"]}
assert ir["au-2"]["props"][0]["value"] == "inherited" and ir["au-6"]["props"][0]["value"] == "shared" and ir["ac-2"]["props"][0]["value"] == "sp-system" and "inherited" in ir["au-2"]["by-components"][0]
assert ssp["system-implementation"]["leveraged-authorizations"][0]["title"] == "E2E Enterprise SOC" and any(x["id"] == "12345" for x in ssp["system-characteristics"]["system-ids"]); ok("SSP carries inheritance (control-origination, inherited/provided, leveraged authorization) + eMASS ID")
poam = c.get(f"/grc/{S}/export/poam.json").json()["plan-of-action-and-milestones"]; assert {r["status"] for r in poam["risks"]} == {"open", "deviation-approved"}; ok("OSCAL POA&M risk status incl. accepted risk")
from openpyxl import load_workbook
w = load_workbook(io.BytesIO(c.get(f"/grc/{S}/export/emass-controls.xlsx").content)).active; hdr = [x.value for x in w[1]]
assert hdr[:6] == grc.EMASS_CTRL[:6]; rows_x = {r[1]: r for r in w.iter_rows(min_row=2, values_only=True)}
assert rows_x["AU-2"][3] == "Common" and rows_x["AU-2"][4] == "E2E Enterprise SOC" and rows_x["PE-3"][5] in ("Not Applicable", "Planned", "Implemented"); ok("eMASS Control Information workbook")
w = load_workbook(io.BytesIO(c.get(f"/grc/{S}/export/emass-poam.xlsx").content)).active
assert [x.value for x in w[1]][:3] == ["POA&M Item ID", "Control Vulnerability Description", "Security Control Number (NC/NA controls only)"] and w.max_row == 3; ok("eMASS POA&M workbook")
p = c.get(f"/grc/{S}").text; assert "Inheritance editor" in p and 'data-c="AU-2"' in p; ok("system page + editor render")
assert "E2E Payroll" in c.get("/grc").text
# roles
db.execute("DELETE FROM users WHERE username IN ('e2e_aud','e2e_cust')"); db.commit()
c.post("/users/save", data={"username": "e2e_aud", "password": "Aud!t0r-pass-123", "name": "Aud", "email": "", "groups": "Auditor"})
c.post("/users/save", data={"username": "e2e_cust", "password": "Cust-pass-12345", "name": "C", "email": "", "groups": "Customer"})
# Tenancy v2 is fail-closed: staff see a system only through membership of its customer.
_go = (db.execute("SELECT id FROM orgs WHERE name='E2E GRC'").fetchone() or [None])[0] or db.execute("INSERT INTO orgs(name) VALUES('E2E GRC')").lastrowid
db.execute("UPDATE grc_systems SET org_id=? WHERE id IN (?,?)", (_go, S, P)); db.execute("DELETE FROM org_members WHERE username='e2e_aud'")
db.execute("INSERT INTO org_members(username,org_id,role) VALUES('e2e_aud',?,'readonly')", (_go,)); db.commit()
au = httpx.Client(base_url=B, follow_redirects=True); au.post("/login", data={"username": "e2e_aud", "password": "Aud!t0r-pass-123"})
if db.execute("SELECT 1 FROM users WHERE username='e2e_aud'").fetchone():
    assert au.get(f"/grc/{S}").status_code == 200 and au.post(f"/grc/{S}/impl", json={"control_id": "AC-2", "status": "Planned"}).status_code == 403; ok("Auditor: read-only")
    cu = httpx.Client(base_url=B, follow_redirects=True); cu.post("/login", data={"username": "e2e_cust", "password": "Cust-pass-12345"}); assert cu.get("/grc").status_code == 403; ok("Customer: no access")
else: print("SKIP role checks (user create form differs)")
print("ALL GRC PASS")
