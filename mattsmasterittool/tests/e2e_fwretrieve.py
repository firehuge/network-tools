"""Firewall config retrieval e2e (PR #8): device picker + Retrieve config, async job status, validation (HTML/JSON/partial), previous analysis
kept on failure, redaction, tenant A/B/C/multi-ISSO/global/readonly, guessed ids, host-override SSRF + cross-org credential refused.
Device payloads come from ITOPS_FWR_FIXTURE_DIR ($MMIT_TEST_DIR/fwrfx) — no device is contacted. Usage: BASE."""
import os, re, sys, time, shutil, sqlite3, httpx
B = sys.argv[1]; pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1); DB = os.environ.get("E2E_DB", "/tmp/p3/itops.db")
FXD = os.path.join(os.environ.get("MMIT_TEST_DIR", "/tmp/p3"), "fwrfx"); os.makedirs(FXD, exist_ok=True)
SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "fwretrieve"); PAN = open(f"{SRC}/pan_running.xml").read(); FGT = open(f"{SRC}/forti_full.conf").read()
def ok(m): print("PASS", m)
db = sqlite3.connect(DB, timeout=10); db.row_factory = sqlite3.Row
P2 = "Fwr-Tenant-Pass-9!"
def clean():
    db.execute("DELETE FROM fw_retrievals WHERE asset_id IN (SELECT id FROM assets WHERE name LIKE 'fwr-%')"); db.execute("DELETE FROM fw_analyses WHERE asset_id IN (SELECT id FROM assets WHERE name LIKE 'fwr-%')")
    db.execute("DELETE FROM cfg_targets WHERE asset_id IN (SELECT id FROM assets WHERE name LIKE 'fwr-%')"); db.execute("DELETE FROM changes WHERE title LIKE 'Firewall rule cleanup on fwr-%'")
    db.execute("DELETE FROM vault_creds WHERE name LIKE 'fwr-%'"); db.execute("DELETE FROM device_creds WHERE asset_id IN (SELECT id FROM assets WHERE name LIKE 'fwr-%')"); db.execute("DELETE FROM assets WHERE name LIKE 'fwr-%'")
    db.execute("DELETE FROM org_members WHERE username LIKE 'fwr_%'"); db.execute("DELETE FROM users WHERE username LIKE 'fwr_%'"); db.execute("DELETE FROM orgs WHERE name LIKE 'FWR %'"); db.commit()
clean()
def C(u, p): c = httpx.Client(base_url=B, follow_redirects=False, timeout=60); c.post("/login", data={"username": u, "password": p}); return c
a = C("admin", pw)
for n in ("A", "B", "C"): a.post("/orgs/new", data={"name": f"FWR {n}"})
O = {n: db.execute("SELECT id FROM orgs WHERE name=?", (f"FWR {n}",)).fetchone()[0] for n in ("A", "B", "C")}
for un, grp, mem in (("fwr_a", "Network", [("A", "tenant_admin")]), ("fwr_aro", "Network", [("A", "readonly")]), ("fwr_b", "Network", [("B", "operator")]),
                     ("fwr_c", "Network", [("C", "tenant_admin")]), ("fwr_isso", "ISSO", [("A", "isso"), ("B", "isso")])):
    a.post("/users/save", data={"username": un, "password": P2, "name": un, "email": f"{un}@e2e.local", "groups": grp})
    for o, role in mem: a.post(f"/orgs/{O[o]}/member", data={"username": un, "role": role})
A, ARO, Bc, Cc, IS = (C(x, P2) for x in ("fwr_a", "fwr_aro", "fwr_b", "fwr_c", "fwr_isso"))
from app.scanner import _enc  # noqa: E402  (test-side encryption of a dummy key, same as the vault)
AS = {}
for nm, ip, o in (("fwr-pa-a", "192.0.2.10", "A"), ("fwr-fgt-b", "192.0.2.20", "B"), ("fwr-legacy", "192.0.2.30", None), ("fwr-junos-a", "192.0.2.40", "A"),
                  ("fwr-ovr-a", "192.0.2.50", "A"), ("fwr-xcred-a", "192.0.2.60", "A"), ("fwr-none-a", "192.0.2.70", "A"), ("fwr-dc-a", "192.0.2.80", "A"), ("fwr-fb-a", "192.0.2.90", "A"), ("fwr-fb2-a", "192.0.2.91", "A")):
    AS[nm] = db.execute("INSERT INTO assets(name,type,ip,org_id,vendor) VALUES(?,?,?,?,?)", (nm, "Firewall", ip, O[o] if o else None, "Fortinet" if nm in ("fwr-dc-a", "fwr-fb-a", "fwr-fb2-a") else "")).lastrowid
db.execute("DELETE FROM device_creds WHERE asset_id=?", (AS["fwr-dc-a"],)); db.execute("INSERT INTO device_creds(asset_id,method,creds_enc,enabled) VALUES(?,?,?,1)", (AS["fwr-dc-a"], "api", _enc({"api_key": "K"})))
cA = db.execute("INSERT INTO vault_creds(name,kind,username,secret_enc,org_id) VALUES('fwr-ka','api','api',?,?)", (_enc({"secret": "K"}), O["A"])).lastrowid
cB = db.execute("INSERT INTO vault_creds(name,kind,username,secret_enc,org_id) VALUES('fwr-kb','api','api',?,?)", (_enc({"secret": "K"}), O["B"])).lastrowid
for nm, v, host, cid in (("fwr-pa-a", "paloalto", None, cA), ("fwr-fgt-b", "fortinet", None, cB), ("fwr-legacy", "paloalto", None, None), ("fwr-junos-a", "juniper", None, cA),
                         ("fwr-ovr-a", "paloalto", "169.254.169.254", cA), ("fwr-xcred-a", "paloalto", None, cB)):
    db.execute("INSERT INTO cfg_targets(asset_id,vendor,method,cred_id,host,enabled,next_pull) VALUES(?,?,?,?,?,0,'9999')", (AS[nm], v, "ssh" if v == "juniper" else "api", cid, host))
db.execute("INSERT INTO device_creds(asset_id,method,creds_enc,enabled) VALUES(?,?,?,1)", (AS["fwr-legacy"], "api", _enc({"api_key": "K"})))
for nm in ("fwr-fb-a", "fwr-fb2-a"):
    for m, cr in (("api", {"api_key": "K"}), ("ssh", {"username": "ro", "password": "P"})): db.execute("INSERT INTO device_creds(asset_id,method,vendor,creds_enc,enabled) VALUES(?,?,?,?,1)", (AS[nm], m, "Fortinet", _enc(cr)))
db.commit()
def fx(nm, body): open(os.path.join(FXD, f"{AS[nm]}.cfg"), "w").write(body)
fx("fwr-pa-a", PAN); fx("fwr-fgt-b", FGT); fx("fwr-legacy", PAN); fx("fwr-dc-a", FGT)
def go(c, nm, **h):
    r = c.post("/fwrules/retrieve", data={"asset_id": AS[nm] if nm in AS else nm}, headers=h); return r
def wait(c, rid):
    for _ in range(60):
        j = c.get(f"/api/fwrules/retrievals/{rid}").json()
        if j["status"] not in ("Queued", "Running"): return j
        time.sleep(0.5)
    raise AssertionError("retrieval did not finish")
rid_of = lambda r: int(re.search(r"/fwrules/retrievals/(\d+)", r.headers["location"]).group(1))
# --- picker ---
pg = A.get("/fwrules").text
miss = [x for x in ("Retrieve config", "fwr-pa-a", "differs from the device", "not supported", "no saved connection", "another organization") if x not in pg] + [x for x in ("fwr-fgt-b", "fwr-legacy") if x in pg]; assert not miss, (miss, re.findall(r"<option[^>]*>[^<]*fwr-(?:ovr|xcred)[^<]*</option>", pg)); ok("A picker: own firewalls with clear unsupported/denied reasons; no B/legacy devices")
# --- success PAN ---
r = go(A, "fwr-pa-a"); assert r.status_code == 303; j = wait(A, rid_of(r)); rid_pa = j["id"]
assert j["status"] == "Success" and j["fmt"] == "pan-xml" and j["stats"]["rules"] == 3 and j["stats"]["nat"] == 1 and j["analysis_id"], j; ok("A retrieves PAN config -> Success, 3 rules, 1 NAT, analysis created")
f = db.execute("SELECT * FROM fw_analyses WHERE id=?", (j["analysis_id"],)).fetchone(); assert f["asset_id"] == AS["fwr-pa-a"] and f["nrules"] == 3 and "retrieved paloalto/api" in f["source"] and '"any-any"' in f["findings"]; ok("analysis via same path as upload; any-any finding present")
v = A.get(f"/fwrules/retrievals/{rid_pa}").text; assert "Success" in v and "Open analysis" in v and "192.0.2.10" in v; ok("status page shows device/source/time/result")
raw = A.get(f"/fwrules/retrievals/{rid_pa}/config"); assert raw.status_code == 200 and "allow-web" in raw.text and "SECRETHASHVALUE" not in raw.text and "SUPERSECRETPSK" not in raw.text and "**REDACTED**" in raw.text; ok("retrieved config viewable by writer, secrets redacted")
assert "SECRETHASH" not in (db.execute("SELECT body FROM fw_retrievals WHERE id=?", (rid_pa,)).fetchone()[0] or "") and "SECRETHASH" not in f["rules"]; ok("no secrets persisted")
# --- failure keeps previous analysis ---
n0 = db.execute("SELECT COUNT(*) FROM fw_analyses WHERE asset_id=?", (AS["fwr-pa-a"],)).fetchone()[0]
for body, frag in (("<html><head><title>Login</title></head><body>Please log in to the PAN-OS web interface</body></html>", "HTML page"),
                   ('{"status":"error","http_status":403,"error":-37,"message":"insufficient permission"}', "JSON API response"),
                   ('<response status="error" code="403"><result><msg>Invalid credentials.</msg></result></response>', "PAN-OS API refused"),
                   ("#RAISE timed out after 60s", "timed out"), ("", "empty or truncated")):
    fx("fwr-pa-a", body); j = wait(A, rid_of(go(A, "fwr-pa-a"))); assert j["status"] == "Failed" and frag in (j["error"] or ""), (frag, j)
assert db.execute("SELECT COUNT(*) FROM fw_analyses WHERE asset_id=?", (AS["fwr-pa-a"],)).fetchone()[0] == n0; ok("HTML / JSON error / PAN error XML / timeout / empty -> Failed with reason, previous analysis kept")
assert f"#{f['id']}" in A.get(f"/fwrules/retrievals/{j['id']}").text; ok("failure page points to the still-current previous analysis")
fx("fwr-pa-a", PAN.replace('<entry name="web-srv"><ip-netmask>10.10.1.10/32</ip-netmask></entry>', ""))
j = wait(A, rid_of(go(A, "fwr-pa-a"))); assert j["status"] == "Partial" and "unresolved" in j["error"] and j["analysis_id"], j
assert "[PARTIAL]" in db.execute("SELECT source FROM fw_analyses WHERE id=?", (j["analysis_id"],)).fetchone()[0]; ok("missing referenced object -> Partial, analysis labelled [PARTIAL]")
fx("fwr-pa-a", PAN)
jd = wait(A, rid_of(go(A, "fwr-dc-a"))); assert jd["status"] == "Success" and jd["vendor"] == "fortinet" and jd["method"] == "api", jd
assert not db.execute("SELECT 1 FROM cfg_targets WHERE asset_id=?", (AS["fwr-dc-a"],)).fetchone(); ok("device API credential works as saved connection; no scheduled backup target created")
# --- configuration refusals / SSRF ---
assert go(A, "fwr-junos-a").status_code == 400 and go(A, "fwr-none-a").status_code == 400; ok("unsupported vendor / no saved connection -> 400 with reason")
assert go(A, "fwr-ovr-a").status_code == 400; ok("connection host override (169.254.169.254) refused — only the asset's own IP")
assert go(A, "fwr-xcred-a").status_code == 403; ok("credential from another org refused")
assert A.post("/netcfg/targets", data={"asset_id": AS["fwr-none-a"], "vendor": "paloalto", "method": "api", "host": "169.254.169.254", "cred_id": str(cA)}).status_code == 403; ok("tenant cannot save a connection to an arbitrary host")
assert A.post("/netcfg/targets", data={"asset_id": AS["fwr-none-a"], "vendor": "paloalto", "method": "api", "cred_id": str(cB)}).status_code == 404; ok("tenant cannot attach another org's credential")
assert A.post("/netcfg/targets", data={"asset_id": AS["fwr-fgt-b"], "vendor": "fortinet", "method": "api"}).status_code == 404; ok("tenant cannot configure another org's device")
assert go(A, "fwr-pa-a", origin="https://evil.example").status_code == 403; ok("cross-origin retrieve refused")
# --- tenancy ---
assert go(Bc, "fwr-pa-a").status_code == 404 and go(Cc, "fwr-pa-a").status_code == 404 and go(A, "fwr-legacy").status_code == 404 and go(A, "999999").status_code == 404; ok("foreign / legacy / nonexistent device -> 404")
assert go(ARO, "fwr-pa-a").status_code == 403; ok("readonly cannot retrieve")
assert ARO.get(f"/fwrules/retrievals/{rid_pa}").status_code == 200 and ARO.get(f"/fwrules/retrievals/{rid_pa}/config").status_code == 403 and "View retrieved config" not in ARO.get(f"/fwrules/retrievals/{rid_pa}").text; ok("readonly sees status/analysis, not the config")
for c in (Bc, Cc): assert c.get(f"/fwrules/retrievals/{rid_pa}").status_code == 404 and c.get(f"/fwrules/retrievals/{rid_pa}/config").status_code == 404 and c.get(f"/api/fwrules/retrievals/{rid_pa}").status_code == 404
ok("guessed retrieval id from B/C -> 404 (page, config, API)")
assert Bc.get(f"/fwrules/{f['id']}").status_code == 404; ok("B cannot open A's analysis")
jb = wait(Bc, rid_of(go(Bc, "fwr-fgt-b"))); assert jb["status"] == "Success" and jb["fmt"] == "fortigate" and jb["device_info"].startswith("FGT60F-7.2.5") and jb["stats"]["rules"] == 3; ok("B retrieves FortiGate -> Success, model/version, 3 policies")
assert "fwr-fgt-b" not in A.get("/fwrules").text and "fwr-pa-a" not in Bc.get("/fwrules").text and "fwr-" not in Cc.get("/fwrules").text; ok("analyzer lists + recent retrievals isolated A/B/C")
pi = IS.get("/fwrules").text; assert "fwr-pa-a" in pi and "fwr-fgt-b" in pi and "fwr-legacy" not in pi; ok("multi-tenant ISSO sees A∪B, not legacy")
assert wait(IS, rid_of(go(IS, "fwr-fgt-b")))["status"] == "Success"; ok("multi-tenant ISSO can retrieve in B")
assert wait(a, rid_of(go(a, "fwr-legacy")))["status"] == "Success" and "fwr-legacy" in a.get("/fwrules").text; ok("global admin retrieves unowned device and sees all")
# --- related routes ---
assert A.post("/fwrules/run", data={"asset_id": AS["fwr-fgt-b"], "text": FGT}).status_code == 404; ok("upload analysis against B's device -> 404")
r = A.post(f"/fwrules/{f['id']}/change", data={"sel": ["0"]}); assert r.status_code == 303
assert db.execute("SELECT org_id FROM changes WHERE title LIKE 'Firewall rule cleanup on fwr-pa-a%' ORDER BY id DESC").fetchone()[0] == O["A"]; ok("cleanup change drafted from A's analysis is owned by A")
assert ARO.post(f"/fwrules/{f['id']}/change", data={"sel": ["0"]}).status_code == 403 and Bc.post(f"/fwrules/{f['id']}/hits", data={"text": "name,hits"}).status_code == 404; ok("readonly change 403; B hits on A analysis 404")
# --- multi-method fallback (per-method fixtures; nothing contacted) ---
open(os.path.join(FXD, f"{AS['fwr-fb-a']}.api.cfg"), "w").write("#OUTCOME denied denied by device (HTTP 403)")
open(os.path.join(FXD, f"{AS['fwr-fb-a']}.ssh.cfg"), "w").write(FGT)
pg = A.get("/fwrules").text; assert "fwr-fb-a" in pg and "api/ssh" in pg and "Saved connections per device" in pg; ok("picker shows both saved methods as configured (no reachability claim)")
j = wait(A, rid_of(go(A, "fwr-fb-a"))); assert j["status"] == "Success" and j["method"] == "ssh" and [(x["method"], x["outcome"]) for x in j["attempts"]] == [("api", "denied"), ("ssh", "success")], j
v = A.get(f"/fwrules/retrievals/{j['id']}").text; assert "Connection attempts" in v and "Denied by device" in v and "Success" in v; ok("API 403 -> saved SSH fallback succeeds; per-method outcomes shown")
open(os.path.join(FXD, f"{AS['fwr-fb2-a']}.api.cfg"), "w").write("#OUTCOME unreachable ConnectError")
open(os.path.join(FXD, f"{AS['fwr-fb2-a']}.ssh.cfg"), "w").write("#OUTCOME timeout SSH timed out")
j = wait(A, rid_of(go(A, "fwr-fb2-a"))); assert j["status"] == "Failed" and [x["outcome"] for x in j["attempts"]] == ["unreachable", "timeout"] and "all saved connections failed" in j["error"]; ok("all methods failed -> Failed with unreachable/timeout per method")
open(os.path.join(FXD, f"{AS['fwr-fb2-a']}.api.cfg"), "w").write(FGT); n1 = db.execute("SELECT COUNT(*) FROM fw_analyses WHERE asset_id=?", (AS["fwr-fb2-a"],)).fetchone()[0]
assert wait(A, rid_of(go(A, "fwr-fb2-a")))["status"] == "Success"
open(os.path.join(FXD, f"{AS['fwr-fb2-a']}.api.cfg"), "w").write("#OUTCOME denied denied by device (HTTP 403)")
j = wait(A, rid_of(go(A, "fwr-fb2-a"))); assert j["status"] == "Failed" and db.execute("SELECT COUNT(*) FROM fw_analyses WHERE asset_id=?", (AS["fwr-fb2-a"],)).fetchone()[0] == n1 + 1; ok("later all-failed retrieval keeps the previous good analysis")
assert Bc.post("/fwrules/retrieve", data={"asset_id": AS["fwr-fb-a"]}).status_code == 404 and ARO.post("/fwrules/retrieve", data={"asset_id": AS["fwr-fb-a"]}).status_code == 403; ok("fallback device: other tenant 404, readonly 403")
ra = ARO.get(f"/api/fwrules/retrievals/{j['id']}").text; assert '"P"' not in ra and "api_key" not in ra; ok("readonly status view carries no credentials")
shutil.rmtree(FXD, ignore_errors=True); clean(); print("ALL FWRETRIEVE PASS")
