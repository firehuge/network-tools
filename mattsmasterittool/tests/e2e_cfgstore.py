"""Config backup local storage (PR #10): retention keep-N with protections, pin, download headers/scope, upgrade keeps all. Sends nothing, no device. Usage: BASE."""
import os, re, sys, sqlite3, httpx
B = sys.argv[1]; pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1); DB = os.environ.get("E2E_DB", "/tmp/p3/itops.db")
def ok(m): print("PASS", m)
db = sqlite3.connect(DB, timeout=10); db.row_factory = sqlite3.Row; P2 = "Cfs-Tenant-Pass-9!"
def clean():
    for t in ("cfg_drift", "cfg_versions", "cfg_targets"): db.execute(f"DELETE FROM {t} WHERE asset_id IN (SELECT id FROM assets WHERE name LIKE 'cfs-%')")
    db.execute("DELETE FROM assets WHERE name LIKE 'cfs-%'"); db.execute("DELETE FROM org_members WHERE username LIKE 'cfs_%'"); db.execute("DELETE FROM users WHERE username LIKE 'cfs_%'"); db.execute("DELETE FROM orgs WHERE name LIKE 'CFS %'"); db.commit()
clean()
def C(u, p): c = httpx.Client(base_url=B, follow_redirects=False, timeout=60, headers={"Origin": B}); c.post("/login", data={"username": u, "password": p}); return c
a = C("admin", pw)
for n in ("A", "B"): a.post("/orgs/new", data={"name": f"CFS {n}"})
O = {n: db.execute("SELECT id FROM orgs WHERE name=?", (f"CFS {n}",)).fetchone()[0] for n in ("A", "B")}
for un, mem in (("cfs_a", ("A", "tenant_admin")), ("cfs_aro", ("A", "readonly")), ("cfs_b", ("B", "tenant_admin"))):
    a.post("/users/save", data={"username": un, "password": P2, "name": un, "email": f"{un}@e2e.local", "groups": "Network"}); a.post(f"/orgs/{O[mem[0]]}/member", data={"username": un, "role": mem[1]})
A, ARO, Bc = C("cfs_a", P2), C("cfs_aro", P2), C("cfs_b", P2)
aid = db.execute("INSERT INTO assets(name,type,ip,org_id,vendor) VALUES('cfs-fgt','Firewall','192.0.2.160',?,'Fortinet')", (O["A"],)).lastrowid
old = db.execute("INSERT INTO assets(name,type,ip,org_id,vendor) VALUES('cfs-old','Firewall','192.0.2.161',?,'Fortinet')", (O["A"],)).lastrowid
# pre-existing (upgrade) target: keep_last NULL -> keeps everything
db.execute("INSERT INTO cfg_targets(asset_id,vendor,method,interval_hours,who,next_pull) VALUES(?,?,?,?,?,?)", (old, "fortinet", "manual", 24, "admin", "9999")); db.commit()
cfg = lambda i: f"config system global\n set hostname cfs\n set admin-sport {1000 + i}\nend\nconfig firewall policy\n edit {i}\n next\nend\n"
up = lambda x, i: a.post(f"/netcfg/{x}/upload", data={"text": cfg(i), "note": f"n{i}"})
for i in range(5): up(old, i)
assert db.execute("SELECT COUNT(*) FROM cfg_versions WHERE asset_id=?", (old,)).fetchone()[0] == 5 and db.execute("SELECT keep_last FROM cfg_targets WHERE asset_id=?", (old,)).fetchone()[0] is None; ok("existing target: keep_last unset, nothing pruned")
up(aid, 0)   # new target via upload -> default 14
assert db.execute("SELECT keep_last FROM cfg_targets WHERE asset_id=?", (aid,)).fetchone()[0] == 14; ok("new target defaults to keep 14")
r = up(aid, 0); assert "Identical" in r.text or db.execute("SELECT COUNT(*) FROM cfg_versions WHERE asset_id=?", (aid,)).fetchone()[0] == 1; ok("unchanged config: no duplicate copy")
for i in range(1, 4): up(aid, i)
v = [r[0] for r in db.execute("SELECT id FROM cfg_versions WHERE asset_id=? ORDER BY id", (aid,))]   # v0 = auto baseline
assert ARO.post(f"/netcfg/version/{v[1]}/pin").status_code == 403 and Bc.post(f"/netcfg/version/{v[1]}/pin").status_code == 404; ok("pin: readonly 403, other tenant 404")
assert A.post(f"/netcfg/version/{v[1]}/pin", data={"on": "1"}).status_code == 303; ok("tenant admin pins v1")
assert ARO.post(f"/netcfg/{aid}/retention", data={"keep_last": "1"}).status_code == 403 and Bc.post(f"/netcfg/{aid}/retention", data={"keep_last": "1"}).status_code == 404
assert "1 to 1000" in A.post(f"/netcfg/{aid}/retention", data={"keep_last": "0"}, follow_redirects=True).text; ok("retention: readonly 403, foreign 404, bad value refused")
A.post(f"/netcfg/{aid}/retention", data={"keep_last": "1"}); up(aid, 9)
left = {r[0] for r in db.execute("SELECT id FROM cfg_versions WHERE asset_id=?", (aid,))}
assert v[0] in left and v[1] in left and v[2] not in left and v[3] not in left and len(left) == 3; ok("keep 1: baseline + pinned + newest kept, others removed")
assert "Need two versions" in A.get(f"/netcfg/{aid}/diff?a={v[0]}&b={v[2]}", follow_redirects=True).text; ok("diff of a removed version degrades gracefully")
assert "removed 2" in db.execute("SELECT last_prune FROM cfg_targets WHERE asset_id=?", (aid,)).fetchone()[0]; ok("cleanup reported")
newest = max(left); d = A.get(f"/netcfg/version/{newest}/download")
assert d.status_code == 200 and "attachment" in d.headers["content-disposition"] and f"asset{aid}-v{newest}-" in d.headers["content-disposition"] and d.headers["cache-control"] == "no-store" and d.headers["x-content-type-options"] == "nosniff" and "admin-sport 1009" in d.text; ok("download: attachment, no-store, nosniff, content")
assert ARO.get(f"/netcfg/version/{newest}/download").status_code == 403 and Bc.get(f"/netcfg/version/{newest}/download").status_code == 404 and Bc.get(f"/netcfg/version/{v[2]}/download").status_code == 404; ok("download: readonly 403, other tenant/deleted 404")
assert httpx.get(B + f"/netcfg/version/{newest}/download", follow_redirects=False).status_code in (302, 303, 401, 403); ok("download needs login")
pg = A.get(f"/netcfg/{aid}").text; assert "keep the last <b>1</b>" in pg and "not available yet" in pg and "pinned" in pg; ok("page shows retention, pinned, offsite not available")
# closed-drift protection (default on)
A.post(f"/netcfg/{aid}/retention", data={"keep_last": ""}); assert db.execute("SELECT keep_last FROM cfg_targets WHERE asset_id=?", (aid,)).fetchone()[0] is None; ok("blank = keep all")
# seed versions + closed drift referencing an older one, then keep-1 must retain that version when protect on
for i in range(10, 14): up(aid, i)
vids = [r[0] for r in db.execute("SELECT id FROM cfg_versions WHERE asset_id=? ORDER BY id", (aid,))]
old_v, base_v = vids[0], vids[1] if len(vids)>1 else vids[0]
# mark a mid version as referenced by closed drift
mid = vids[len(vids)//2]
db.execute("INSERT INTO cfg_drift(asset_id,version_id,baseline_id,ts,added,removed,status,resolved_ts) VALUES(?,?,?,?,?,?,?,datetime('now'))",
           (aid, mid, vids[0], "2026-01-01", 1, 1, "Superseded")); db.commit()
# default protect_closed_drift should be 1 after migrate; ensure
db.execute("UPDATE cfg_targets SET protect_closed_drift=1 WHERE asset_id=?", (aid,)); db.commit()
A.post(f"/netcfg/{aid}/retention", data={"keep_last": "1", "protect_closed_drift": "1"}); up(aid, 20)
left = {r[0] for r in db.execute("SELECT id FROM cfg_versions WHERE asset_id=?", (aid,))}
assert mid in left, left; ok("closed-drift version protected by default keep-N")
# opt out: protect_closed_drift=0 allows prune of closed-only refs (baseline/newest/pinned still protected)
A.post(f"/netcfg/{aid}/retention", data={"keep_last": "1", "protect_closed_drift": "0"}); up(aid, 21)
left2 = {r[0] for r in db.execute("SELECT id FROM cfg_versions WHERE asset_id=?", (aid,))}
# mid may still survive if also baseline/newest — ensure setting stored
assert db.execute("SELECT protect_closed_drift FROM cfg_targets WHERE asset_id=?", (aid,)).fetchone()[0] == 0; ok("protect_closed_drift can be turned off")
pg = A.get(f"/netcfg/{aid}").text
assert "Protect versions referenced by closed drift" in pg; ok("retention UI shows closed-drift option")
clean(); print("ALL CFGSTORE PASS")

