"""Config-backup connection Edit / switch method / Delete (PR #8): keep/replace/clear credential, auth checked before save and pull,
delete removes schedule only (history kept), tenant A/B, readonly 403, guessed 404, cross-org credential 404, same-origin, no secrets. Usage: BASE."""
import os, re, sys, sqlite3, httpx
sys.path.insert(0, ".")
B = sys.argv[1]; pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1); DB = os.environ.get("E2E_DB", "/tmp/p3/itops.db")
def ok(m): print("PASS", m)
db = sqlite3.connect(DB, timeout=10); db.row_factory = sqlite3.Row; P2 = "Nce-Tenant-Pass-9!"
def clean():
    for t in ("cfg_versions", "cfg_targets", "device_creds"): db.execute(f"DELETE FROM {t} WHERE asset_id IN (SELECT id FROM assets WHERE name LIKE 'nce-%')")
    db.execute("DELETE FROM vault_creds WHERE name LIKE 'nce-%'"); db.execute("DELETE FROM assets WHERE name LIKE 'nce-%'")
    db.execute("DELETE FROM org_members WHERE username LIKE 'nce_%'"); db.execute("DELETE FROM users WHERE username LIKE 'nce_%'"); db.execute("DELETE FROM orgs WHERE name LIKE 'NCE %'"); db.commit()
clean()
def C(u, p): c = httpx.Client(base_url=B, follow_redirects=False, timeout=60); c.post("/login", data={"username": u, "password": p}); return c
a = C("admin", pw)
for n in ("A", "B"): a.post("/orgs/new", data={"name": f"NCE {n}"})
O = {n: db.execute("SELECT id FROM orgs WHERE name=?", (f"NCE {n}",)).fetchone()[0] for n in ("A", "B")}
for un, mem in (("nce_a", ("A", "tenant_admin")), ("nce_aro", ("A", "readonly")), ("nce_b", ("B", "tenant_admin"))):
    a.post("/users/save", data={"username": un, "password": P2, "name": un, "email": f"{un}@e2e.local", "groups": "Network"}); a.post(f"/orgs/{O[mem[0]]}/member", data={"username": un, "role": mem[1]})
A, ARO, Bc = C("nce_a", P2), C("nce_aro", P2), C("nce_b", P2)
from app.scanner import _enc
aid = db.execute("INSERT INTO assets(name,type,ip,org_id,vendor) VALUES('nce-fgt','Firewall','192.0.2.150',?,'Fortinet')", (O["A"],)).lastrowid
db.execute("INSERT INTO device_creds(asset_id,method,vendor,creds_enc,enabled) VALUES(?,?,?,?,1)", (aid, "api", "Fortinet", _enc({"api_key": "NCETOKEN"})))
sA = db.execute("INSERT INTO vault_creds(name,kind,username,secret_enc,org_id) VALUES('nce-ssh-a','ssh_password','roadmin',?,?)", (_enc({"secret": "NCESSHPW"}), O["A"])).lastrowid
sB = db.execute("INSERT INTO vault_creds(name,kind,username,secret_enc,org_id) VALUES('nce-ssh-b','ssh_password','bad',?,?)", (_enc({"secret": "NCEBPW"}), O["B"])).lastrowid
db.execute("INSERT INTO cfg_targets(asset_id,vendor,method,cred_id,interval_hours,enabled,next_pull,last_status,who) VALUES(?,?,?,?,24,1,'9999','FAILED: SSHException: No authentication methods available','admin')", (aid, "fortinet", "ssh", None))
db.execute("INSERT INTO cfg_versions(asset_id,ts,sha,size,body,source,who) VALUES(?,datetime('now'),'x',3,'cfg','upload','t')", (aid,)); db.commit()
bvid = db.execute("INSERT INTO cfg_versions(asset_id,ts,sha,size,body,source,who) VALUES(?,datetime('now'),'y',60,?,'ssh pull','t')", (aid, "POST WARNING:\nprivate system\n(Press 'a' to accept):")).lastrowid; db.commit()
T = lambda: dict(db.execute("SELECT * FROM cfg_targets WHERE asset_id=?", (aid,)).fetchone() or {})
pg = A.get(f"/netcfg/{aid}").text
assert "Edit connection" in pg and "Delete connection" in pg and "Not configured" in pg and "no SSH login" in pg and "nce-ssh-a" in pg and "nce-ssh-b" not in pg
assert not any(s in pg for s in ("NCETOKEN", "NCESSHPW", "NCEBPW")); ok("detail shows method, actionable 'no SSH login' status, own-org credentials only, no secrets")
assert "Edit" in A.get("/netcfg").text; ok("list has Edit link")
pg0 = A.get(f"/netcfg/{aid}").text; assert "incomplete — login banner prompt only" in pg0 and f'/netcfg/version/{bvid}/baseline' not in pg0
r0 = A.post(f"/netcfg/version/{bvid}/baseline"); assert db.execute("SELECT baseline FROM cfg_versions WHERE id=?", (bvid,)).fetchone()[0] == 0; ok("legacy banner-only version visibly flagged incomplete, kept, cannot be baseline")
r = A.post(f"/netcfg/{aid}/pull"); assert "NOT CONFIGURED" in (T()["last_status"] or "") and "no SSH login" in T()["last_status"]; ok("Pull now with missing SSH login -> NOT CONFIGURED (no connection, no 'invalid credentials' implication)")
r = A.post(f"/netcfg/{aid}/target", data={"method": "ssh", "cred_id": ""}); assert "Not saved" in r.headers["location"] or "Not%20saved" in r.headers["location"]; assert T()["method"] == "ssh" and T()["cred_id"] is None; ok("save refused while required SSH login missing")
r = A.post(f"/netcfg/{aid}/target", data={"method": "api", "cred_id": ""}); assert r.status_code == 303 and T()["method"] == "api" and T()["interval_hours"] == 24 and T()["enabled"] == 1; ok("switch SSH -> API (device API credential) without delete/recreate; schedule preserved")
r = A.post(f"/netcfg/{aid}/target", data={"method": "ssh", "cred_id": str(sA)}); assert T()["method"] == "ssh" and T()["cred_id"] == sA; ok("switch to SSH selecting own-org saved SSH credential")
pg = A.get(f"/netcfg/{aid}").text; assert "vault: nce-ssh-a (ssh_password, user roadmin)" in pg and "NCESSHPW" not in pg and "Configured" in pg; ok("shows credential reference + SSH username, never the password")
r = A.post(f"/netcfg/{aid}/target", data={"method": "ssh", "cred_id": "", "port": "2222"}); assert T()["cred_id"] == sA and T()["port"] == 2222; ok("blank credential keeps current; port edited")
assert "Accept FortiGate login banner" in A.get(f"/netcfg/{aid}").text and T()["accept_banner"] == 0; ok("banner opt-in offered for FortiGate, off by default")
A.post(f"/netcfg/{aid}/target", data={"method": "ssh", "cred_id": "", "port": "2222", "accept_banner": "1"}); assert T()["accept_banner"] == 1 and "opt-in on" in A.get(f"/netcfg/{aid}").text; ok("writer enables banner opt-in; persisted and shown")
assert ARO.post(f"/netcfg/{aid}/target", data={"method": "ssh", "accept_banner": "0"}).status_code == 403 and Bc.post(f"/netcfg/{aid}/target", data={"method": "ssh"}).status_code == 404 and T()["accept_banner"] == 1; ok("readonly 403 / other tenant 404 cannot change banner opt-in")
A.post(f"/netcfg/{aid}/target", data={"method": "api", "cred_id": ""}); assert T()["accept_banner"] == 0; A.post(f"/netcfg/{aid}/target", data={"method": "ssh", "cred_id": str(sA), "port": "2222"}); ok("opt-in only applies to SSH; switching to API clears it")
r = A.post(f"/netcfg/{aid}/target", data={"method": "ssh", "cred_id": "", "clear_cred": "yes"}); assert T()["cred_id"] == sA; ok("explicit clear refused when it would leave SSH without a login (kept)")
assert A.post(f"/netcfg/{aid}/target", data={"method": "ssh", "cred_id": str(sB)}).status_code == 404 and T()["cred_id"] == sA; ok("other tenant's credential -> 404")
rc = ARO.post(f"/netcfg/{aid}/target", data={"method": "api"}).status_code; rp = ARO.get(f"/netcfg/{aid}"); assert rc == 403 and "Save connection" not in rp.text and "Delete connection</summary>" not in rp.text and "nce-ssh-a" not in rp.text, (rc, rp.status_code, "Edit connection" in rp.text, re.findall(r".{80}nce-ssh-a.{40}", rp.text)[:2]); ok("readonly: 403 on edit, no edit form/credential names")
assert Bc.post(f"/netcfg/{aid}/target", data={"method": "api"}).status_code == 404 and Bc.post(f"/netcfg/{aid}/target/delete", data={"confirm": "yes"}).status_code == 404; ok("tenant B: guessed id 404 for edit/delete")
assert A.post(f"/netcfg/{aid}/target", data={"method": "api"}, headers={"origin": "https://evil.example"}).status_code == 403; ok("cross-origin edit refused")
assert A.post("/netcfg/999999/target/delete", data={"confirm": "yes"}).status_code == 404; ok("nonexistent target 404")
A.post(f"/netcfg/{aid}/target/delete", data={}); assert T(); ok("delete without confirmation refused")
assert ARO.post(f"/netcfg/{aid}/target/delete", data={"confirm": "yes"}).status_code == 403 and T(); ok("readonly cannot delete")
r = A.post(f"/netcfg/{aid}/target/delete", data={"confirm": "yes"}); assert r.status_code == 303 and not T()
assert db.execute("SELECT COUNT(*) FROM cfg_versions WHERE asset_id=?", (aid,)).fetchone()[0] == 2 and db.execute("SELECT 1 FROM assets WHERE id=?", (aid,)).fetchone() and db.execute("SELECT 1 FROM vault_creds WHERE id=?", (sA,)).fetchone() and db.execute("SELECT 1 FROM device_creds WHERE asset_id=?", (aid,)).fetchone()
ok("delete removes scheduled connection only; versions, asset, vault + device credentials kept")
import app.main  # ensure app registered before netcfg (avoids cfgcopy↔netcfg cycle)
from app.p4 import netcfg as N; os.environ.setdefault("ITOPS_DB", DB)
assert "Not scheduled" in A.get(f"/netcfg/{aid}").text; ok("detail shows not scheduled after delete (scheduler selects from cfg_targets only)")
clean(); print("ALL NETCFG EDIT PASS")
