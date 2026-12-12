"""Config-upload / sibling netcfg auth gap (PR #10): tenant A/B, readonly, wrong IDs, logged out, global admin.
No device contact. Usage: BASE."""
import os, re, sys, sqlite3, httpx
B = sys.argv[1]; pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1); DB = os.environ.get("E2E_DB", "/tmp/p3/itops.db")
def ok(m): print("PASS", m)
db = sqlite3.connect(DB, timeout=10); db.row_factory = sqlite3.Row; P2 = "Nca-Tenant-Pass-9!"
CFG = "config system global\n set hostname nca\nend\nconfig firewall policy\n edit 1\n next\nend\n"
def clean():
    for t in ("cfg_drift", "cfg_versions", "cfg_targets"): db.execute(f"DELETE FROM {t} WHERE asset_id IN (SELECT id FROM assets WHERE name LIKE 'nca-%')")
    db.execute("DELETE FROM assets WHERE name LIKE 'nca-%'"); db.execute("DELETE FROM org_members WHERE username LIKE 'nca_%'"); db.execute("DELETE FROM users WHERE username LIKE 'nca_%'"); db.execute("DELETE FROM orgs WHERE name LIKE 'NCA %'"); db.commit()
clean()
def C(u, p): c = httpx.Client(base_url=B, follow_redirects=False, timeout=60, headers={"Origin": B}); c.post("/login", data={"username": u, "password": p}); return c
plat = C("admin", pw)
for n in ("A", "B"): plat.post("/orgs/new", data={"name": f"NCA {n}"})
O = {n: db.execute("SELECT id FROM orgs WHERE name=?", (f"NCA {n}",)).fetchone()[0] for n in ("A", "B")}
for un, mem in (("nca_a", ("A", "tenant_admin")), ("nca_aro", ("A", "readonly")), ("nca_b", ("B", "tenant_admin"))):
    plat.post("/users/save", data={"username": un, "password": P2, "name": un, "email": f"{un}@e2e.local", "groups": "Network"}); plat.post(f"/orgs/{O[mem[0]]}/member", data={"username": un, "role": mem[1]})
A, ARO, Bc = C("nca_a", P2), C("nca_aro", P2), C("nca_b", P2)
aidA = db.execute("INSERT INTO assets(name,type,ip,org_id,vendor) VALUES('nca-fgt-a','Firewall','192.0.2.170',?,'Fortinet')", (O["A"],)).lastrowid
aidB = db.execute("INSERT INTO assets(name,type,ip,org_id,vendor) VALUES('nca-fgt-b','Firewall','192.0.2.171',?,'Fortinet')", (O["B"],)).lastrowid
db.commit()
n0 = db.execute("SELECT COUNT(*) FROM cfg_versions WHERE asset_id=?", (aidA,)).fetchone()[0]
assert ARO.post(f"/netcfg/{aidA}/upload", data={"text": CFG, "note": "ro"}).status_code == 403; ok("upload: readonly 403")
assert db.execute("SELECT COUNT(*) FROM cfg_versions WHERE asset_id=?", (aidA,)).fetchone()[0] == n0; ok("readonly upload created no version")
assert Bc.post(f"/netcfg/{aidA}/upload", data={"text": CFG, "note": "x"}).status_code == 404; ok("upload: other tenant 404")
assert db.execute("SELECT COUNT(*) FROM cfg_versions WHERE asset_id=?", (aidA,)).fetchone()[0] == n0; ok("cross-tenant upload created no version")
assert A.post(f"/netcfg/{999999}/upload", data={"text": CFG}).status_code == 404; ok("upload: missing asset 404")
assert httpx.post(B + f"/netcfg/{aidA}/upload", data={"text": CFG}, follow_redirects=False).status_code in (302, 303, 401, 403); ok("upload: logged out denied")
r = A.post(f"/netcfg/{aidA}/upload", data={"text": CFG, "note": "ok"}); assert r.status_code == 303
assert db.execute("SELECT COUNT(*) FROM cfg_versions WHERE asset_id=?", (aidA,)).fetchone()[0] == 1
assert db.execute("SELECT keep_last FROM cfg_targets WHERE asset_id=?", (aidA,)).fetchone()[0] == 14; ok("tenant admin upload stores version + default keep 14")
vid = db.execute("SELECT id FROM cfg_versions WHERE asset_id=?", (aidA,)).fetchone()[0]
assert plat.post(f"/netcfg/{aidA}/upload", data={"text": CFG.replace("nca", "nca2"), "note": "ga"}).status_code == 303
assert db.execute("SELECT COUNT(*) FROM cfg_versions WHERE asset_id=?", (aidA,)).fetchone()[0] == 2; ok("global admin can upload")
# siblings sharing the same missing-guard class
assert ARO.post(f"/netcfg/{aidA}/pull").status_code == 403 and Bc.post(f"/netcfg/{aidA}/pull").status_code == 404; ok("pull: readonly 403, other tenant 404")
assert ARO.post(f"/netcfg/version/{vid}/baseline").status_code == 403 and Bc.post(f"/netcfg/version/{vid}/baseline").status_code == 404; ok("baseline: readonly 403, other tenant 404")
assert Bc.get(f"/netcfg/version/{vid}").status_code == 404 and ARO.get(f"/netcfg/version/{vid}").status_code == 200; ok("raw view: other tenant 404, readonly ok")
assert Bc.get(f"/netcfg/{aidA}/diff").status_code == 404; ok("diff: other tenant 404")
# drift ack/change against a foreign drift id (seed one on B, try as A)
db.execute("INSERT INTO cfg_targets(asset_id,vendor,method,interval_hours,who,next_pull) VALUES(?,?,?,?,?,?)", (aidB, "fortinet", "manual", 24, "admin", "9999"))
vidB = db.execute("INSERT INTO cfg_versions(asset_id,ts,sha,size,body,source,who,baseline) VALUES(?,?,?,?,?,?,?,1)", (aidB, "2026-01-01 00:00:00", "b"*64, 10, CFG, "upload", "t",)).lastrowid
did = db.execute("INSERT INTO cfg_drift(asset_id,version_id,baseline_id,ts,added,removed,status) VALUES(?,?,?,?,?,?,?)", (aidB, vidB, vidB, "2026-01-01 00:00:00", 1, 0, "Open")).lastrowid
db.commit()
assert A.post(f"/netcfg/drift/{did}/ack", data={"note": "x"}).status_code == 404
assert A.post(f"/netcfg/drift/{did}/change").status_code == 404
assert db.execute("SELECT status FROM cfg_drift WHERE id=?", (did,)).fetchone()[0] == "Open"; ok("drift ack/change: other tenant 404, no mutation")
clean(); print("ALL NETCFG AUTH PASS")
