"""Structured CIS benchmark imports (cis-bench JSON / YAML / CSV, XCCDF) with hand-written SYNTHETIC fixtures only (no CIS content).
Covers: parsing + field mapping (number, title, level, assessment, NIST 800-53, ATT&CK, CIS Controls), staging + commit into fw_controls
(nist column), re-import idempotence, CSRF on /cis/upload, RBAC (library roles only), and that the importer never makes a network call."""
import os, sys, tempfile, re, json, pathlib
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = pathlib.Path(__file__).resolve().parent.parent; sys.path.insert(0, str(ROOT))
from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, hashpw, q
from app import cisimport as ci
def ok(m): print("PASS", m)

BENCH = {"title": "CIS Synthetic Widget Benchmark v2.1.0", "benchmark_id": "999001", "version": "v2.1.0", "url": "https://example.invalid/b", "recommendations": [
    {"ref": "1.1", "title": "Ensure widget banner is set (Automated)", "url": "https://example.invalid/1", "assessment": "Automated", "profiles": ["Level 1 - Widget"], "description": "synthetic d1",
     "rationale": "synthetic r1", "audit": "synthetic audit 1", "remediation": "synthetic fix 1", "default_value": "off", "mitre_mapping": "T1078, T1059.001", "nist": "AC-8, SI-4(1)",
     "cis_controls": "v8 4.1, 4.2", "references": "https://example.invalid/ref"},
    {"ref": "1.2", "title": "Ensure widget logging is reviewed (Manual)", "url": "https://example.invalid/2", "assessment": "Manual", "profiles": ["Level 2 - Widget"], "description": "synthetic d2",
     "mitre_mapping": "<p>T1562</p>", "nist": ["AU-2", "AU-12"]},
    {"ref": "2.3.4", "title": "Ensure widget idle timeout is set", "url": "https://example.invalid/3", "description": "<b>synthetic</b> d3"}]}
CSV = ("ref,title,assessment,profile,description,audit,remediation,default_value,mitre_mapping,nist,cis_controls\n"
       "1.1,Ensure widget banner is set,Automated,Level 1,d1,a1,f1,off,T1078,\"AC-8, SI-4(1)\",v8 4.1\n"
       "1.2,Ensure widget logging is reviewed,Manual,Level 2,d2,a2,f2,on,T1562,AU-2,v8 8.2\n").encode()
XCCDF = b"""<?xml version="1.0"?><Benchmark xmlns="http://checklists.nist.gov/xccdf/1.2" id="xccdf_org.cisecurity.benchmarks_benchmark_SYN"><title>CIS Synthetic Gadget Benchmark</title><version>1.0.0</version>
<Group id="g1"><title>g</title><Rule id="xccdf_org.cisecurity.benchmarks_rule_1.1_Ensure_a" severity="medium"><title>Ensure gadget a is set (Automated)</title><description>synthetic</description>
<ident system="http://nist.gov/800-53">AC-8</ident><ident system="https://attack.mitre.org/">T1078</ident><check system="sce"><check-content-ref href="a.sh"/></check></Rule>
<Rule id="xccdf_org.cisecurity.benchmarks_rule_1.2_Ensure_b" severity="medium"><title>Ensure gadget b is reviewed (Manual)</title><ident system="http://cce.mitre.org">SI-4(1)</ident></Rule></Group></Benchmark>"""

# ---- parsing
p = ci.parse_upload(json.dumps(BENCH).encode(), "wb.json")
assert len(p) == 1 and p[0]["kind"] == "bench" and p[0]["name"].endswith("v2.1.0") and p[0]["version"] == "2.1.0", p[0].get("kind")
r1, r2, r3 = p[0]["recs"]
assert (r1["number"], r1["level"], r1["assessment"]) == ("1.1", "Level 1", "Automated") and r1["nist"] == ["AC-8", "SI-4(1)"] and r1["attack"] == ["T1059.001", "T1078"], r1
assert r2["level"] == "Level 2" and r2["assessment"] == "Manual" and r2["nist"] == ["AU-12", "AU-2"] and r2["attack"] == ["T1562"], r2
assert [c["id"] for c in r1["cis_controls"]] == ["4.1", "4.2"] and r3["description"] == "synthetic d3" and r3["number"] == "2.3.4"
ok("cis-bench JSON: number/title/level/assessment, NIST 800-53, ATT&CK and CIS Controls mapped; HTML stripped; list-valued fields accepted")
import yaml
py = ci.parse_upload(yaml.safe_dump(BENCH).encode(), "wb.yaml")
assert py[0]["kind"] == "bench" and [r["number"] for r in py[0]["recs"]] == ["1.1", "1.2", "2.3.4"] and py[0]["recs"][0]["nist"] == ["AC-8", "SI-4(1)"]
ok("cis-bench YAML (safe_load) maps the same way")
try: ci.parse_upload(b"{not json", "bad.json"); raise SystemExit("bad json accepted")
except ValueError: ok("malformed JSON is rejected with a clean error")
pc = ci.parse_upload(CSV, "wb.csv"); m = pc[0]["mapping"]
assert pc[0]["kind"] == "table" and {"number", "title", "profile", "assessment", "default", "mitre", "nist", "cis_controls"} <= set(m), m
rec = ci.table_recs(pc[0]["rows"], m)[0]
assert rec["number"] == "1.1" and rec["level"] == "Level 1" and rec["nist"] == ["AC-8", "SI-4(1)"] and rec["attack"] == ["T1078"] and rec["cis_controls"][0]["id"] == "4.1", rec
ok("cis-bench CSV: header auto-mapping (ref, title, assessment, profile, default_value, mitre_mapping, nist, cis_controls)")

# ---- stage + commit + idempotence
with TestClient(app) as c:
    from app import content
    tok = ci.stage(json.dumps(BENCH).encode(), "wb.json"); st = ci.load(tok)
    assert st["parts"][0]["stats"]["total"] == 3 and st["parts"][0]["stats"]["automated"] == 1 and st["parts"][0]["stats"]["l1"] == 1
    res = ci.commit(tok, {0: {"product": "Widget", "version": "2.1.0", "device_type": ""}}); fid, key, new, chg, same = res[0]
    assert new == 3 and key == "cis:widget:2-1-0", res
    rows = {r["ctrl_id"]: r for r in q("SELECT * FROM fw_controls WHERE framework_id=?", (fid,))}
    assert rows["1.1"]["nist"] == "AC-8,SI-4(1)" and rows["1.1"]["baselines"] == "Level 1" and rows["1.1"]["automated"] == "Automated" and "T1078" in rows["1.1"]["discussion"], dict(rows["1.1"])
    assert q("SELECT kind FROM frameworks WHERE id=?", (fid,), one=True)["kind"] == "cis"
    ok("JSON commit -> fw_controls: ctrl_id, title, Level in baselines, automated, NIST column, ATT&CK in discussion; framework kind cis")
    tok = ci.stage(json.dumps(BENCH).encode(), "wb.json"); res = ci.commit(tok, {0: {"product": "Widget", "version": "2.1.0", "device_type": ""}})
    assert res[0][2:] == (0, 0, 3), res; ok("re-import is idempotent (0 new, 0 changed, 3 unchanged)")
    tok = ci.stage(XCCDF, "g.xml"); st = ci.load(tok); assert st["parts"][0]["kind"] == "xccdf"
    fid2 = ci.commit(tok, {0: {}})[0][0]
    xr = {r["ctrl_id"]: r for r in q("SELECT * FROM fw_controls WHERE framework_id=?", (fid2,))}
    assert xr["1.1"]["nist"] == "AC-8" and xr["1.1"]["automated"] == "Automated" and "T1078" in (xr["1.1"]["discussion"] or ""), dict(xr["1.1"])
    assert xr["1.2"]["nist"] == "SI-4(1)" and xr["1.2"]["automated"] == "Manual"
    ok("existing XCCDF parser reused: NIST 800-53 idents land in the NIST column (XCCDF 1.1.x / 1.2, CIS rule ids -> recommendation numbers)")

    # ---- CSRF + RBAC on /cis/upload
    ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES('padm',?,'A','a@x.invalid','Admin',1)", (hashpw("Pw-12345678!x"),))
    ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES('net1',?,'N','n@x.invalid','Network',0)", (hashpw("Pw-12345678!x"),))
    def login(cl, un):
        t = cl.get("/login").text; m_ = re.search(r'name="csrf_token" value="([^"]+)"', t)
        cl.post("/login", data={"username": un, "password": "Pw-12345678!x", "csrf_token": m_.group(1)})
        return (re.search(r'name="csrf-token" content="([^"]+)"', cl.get("/about").text) or [None, ""])[1]
    files = {"file": ("wb.json", json.dumps(BENCH).encode(), "application/json")}
    with TestClient(app) as a:
        tok_a = login(a, "padm")
        assert a.post("/cis/upload", files=files, follow_redirects=False).status_code == 403
        r = a.post("/cis/upload", files=files, headers={"X-CSRF-Token": tok_a}, follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"].startswith("/cis/stage/"), (r.status_code, r.text[:200])
        pg = a.get(r.headers["location"]).text
        assert "structured export" in pg and "Ensure widget banner is set" in pg, pg[:300]
        lib = a.get("/library").text
        assert "How to get your CIS Benchmark files" in lib and "workbench.cisecurity.org" in lib and "mitre/cis-bench" in lib and ".json,.yaml,.yml" in lib
        ok("/cis/upload: no token -> 403; with token -> staged preview shows the structured export; Library page has the 'How to get your CIS Benchmark files' guide")
    with TestClient(app) as n:
        tok_n = login(n, "net1")
        r = n.post("/cis/upload", files=files, headers={"X-CSRF-Token": tok_n}, follow_redirects=False)
        assert r.status_code in (302, 303, 403) and not str(r.headers.get("location", "")).startswith("/cis/stage/"), (r.status_code, r.headers.get("location"))
        ok("a user without ISSO / Admin cannot stage a CIS upload")
import app.cisimport as _m
src = open(_m.__file__).read()
assert not re.search(r"\b(httpx|requests|urllib\.request|urlopen)\b", src), "cisimport must never make network calls"
ok("cisimport.py contains no network client (nothing is fetched from CIS or anywhere else)")
print("ALL PASS")
