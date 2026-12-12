"""Phase 3 control libraries + checklists (NIST via bundled fixtures; STIG/CCI/SSG optional).
Usage: E2E_CONTENT=/dir (default tests/fixtures/nist) python tests/e2e_lib.py URL
NIST fixtures are official-derived OSCAL shapes — see tests/fixtures/nist/PROVENANCE.md."""
import sys, re, os, time, httpx
from pathlib import Path
from tests.isolation import require_isolated; require_isolated()
from tests.e2e_skip import skip

B = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8080"
D = os.environ.get("E2E_CONTENT") or str(Path(__file__).resolve().parent / "fixtures" / "nist")
pw = re.search(r"password: (\S+)", open(os.environ.get("MMIT_PWFILE") or "data/initial_admin_password.txt").read()).group(1)
c = httpx.Client(base_url=B, follow_redirects=True, timeout=600); assert "Sign out" in c.post("/login", data={"username": "admin", "password": pw}).text
ok = lambda m: print("PASS", m)

def up(what, fn, **extra):
    path = os.path.join(D, fn)
    if not os.path.isfile(path):
        skip(f"missing fixture {path} (set E2E_CONTENT or use tests/fixtures/nist)")
    with open(path, "rb") as fh:
        r = c.post("/library/upload", data={"what": what, **extra}, files={"file": (fn, fh)})
    assert r.status_code == 200, r.text[:300]; return r

def wait():
    for _ in range(300):
        t = c.get("/library/tasks").json()
        if all(x["status"] != "Running" for x in t): return t
        time.sleep(2)
    raise SystemExit("tasks timeout")

assert "CIS licensing" in c.get("/library").text; ok("library page + CIS licensing note")
for w, fn in [("800-53", "NIST_SP-800-53_rev5_catalog.json"), ("LOW", "NIST_SP-800-53_rev5_LOW-baseline_profile.json"),
              ("MODERATE", "NIST_SP-800-53_rev5_MODERATE-baseline_profile.json"),
              ("HIGH", "NIST_SP-800-53_rev5_HIGH-baseline_profile.json"), ("800-171r3", "171r3.json")]:
    up(w, fn)
ok("uploaded NIST OSCAL fixture files")
c.post("/library/fetch", data={"what": "nist"}); t = wait()
assert any(x["status"] == "Done" for x in t) or "NIST" in c.get("/library").text, [(x["name"], x["status"]) for x in t]
L = c.get("/library").text
assert "NIST SP 800-53 Rev 5" in L and ("800-171" in L or "171" in L); ok("library lists NIST 800-53/171 from fixtures")

# Optional STIG/CCI/SSG — skip cleanly when zips not bundled (full DISA content is large / licensed separately)
need = [("cci", "cci.zip"), ("stig", "stig.zip"), ("ssg", "ssg.zip")]
missing = [fn for _, fn in need if not os.path.isfile(os.path.join(D, fn))]
if missing:
    print(f"NOTE STIG/CCI/SSG sections — missing {missing} under {D} (NIST fixture path already passed)")
    print("PHASE3 LIBRARY NIST OK")
    sys.exit(0)

up("cci", "cci.zip"); c.post("/library/fetch", data={"what": "nist"})
up("stig", "stig.zip", only=r"Palo_Alto|RHEL_9|Windows_Server_2022|Cisco_IOS_XE_Router|Fortinet|Arista|Ubuntu_22")
up("ssg", "ssg.zip"); t = wait()
assert all(x["status"] == "Done" for x in t), [(x["name"], x["status"], x["log"][-1:]) for x in t]
[ok(f"task {x['name']}: {x['log'][-1][:150]}") for x in t]
L = c.get("/library").text; assert "Palo Alto" in L; ok("library lists STIGs")
fid = int(re.search(r'href="/library/(\d+)">[^<]*Red Hat Enterprise Linux 9', L).group(1))
F = c.get(f"/library/{fid}?qs=SV-").text; assert "CAT" in F and "CCI-" in F; ok("STIG framework page: rules with CAT/CCI/NIST")
aid = int(re.search(r'<option value="(\d+)">', F).group(1)); c.post(f"/library/{fid}/assign", data={"assets": [str(aid)]})
CL = c.get(f"/checklist/{aid}/{fid}").text; assert "Not Reviewed" in CL; pk = re.search(r'name="st_(\d+)"', CL).group(1)
stamp = str(int(time.time())); r = c.post(f"/checklist/{aid}/{fid}", data={f"st_{pk}": "Open", f"c_{pk}": "e2e comment " + stamp, f"e_{pk}": "ticket evidence"}); assert "1 rows saved" in r.text
pks = re.findall(r'name="st_(\d+)"', CL)[1:4]; [c.post(f"/checklist/{aid}/{fid}", data={f"st_{p}": "Not_Reviewed"}) for p in pks]
r = c.post(f"/checklist/{aid}/{fid}", data={"bulk_status": "NotAFinding", "sel": pks, **{f"st_{p}": "Not_Reviewed" for p in pks}}); assert "3 rows saved" in r.text
CL = c.get(f"/checklist/{aid}/{fid}").text; assert "e2e comment " + stamp in CL and "ticket evidence" in CL and "Recent history" in CL; ok("checklist status/comments/evidence/bulk + history")
for fmt, sig in [("ckl", b"<CHECKLIST"), ("cklb", b'"stigs"'), ("xlsx", b"PK")]:
    x = c.get(f"/checklist/{aid}/{fid}/export?fmt={fmt}"); assert x.status_code == 200 and sig in x.content[:3000], fmt; ok(f"export .{fmt} ({len(x.content)//1024} KB)")
R = c.get("/frameworks?baseline=MODERATE").text; assert "By framework" in R and "Red Hat" in R; ok("framework rollups + NIST baseline rollup")
assert "Satisfied" in c.get("/frameworks?baseline=").text or "Open" in R; ok("NIST rollup statuses")
print("PHASE3 LIBRARY OK")
