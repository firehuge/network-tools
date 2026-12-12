"""Config backup + drift e2e. Server must run with ITOPS_CFG_FIXTURE_DIR (= E2E_CFG_DIR) so pulls read {dir}/{asset_id}.cfg.
Usage: tests/e2e_netcfg.py BASE  (MMIT_PWFILE, E2E_DB, E2E_CFG_DIR)"""
import os, re, sys, time, sqlite3, httpx
B = sys.argv[1]; pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1)
DB = os.environ.get("E2E_DB", "/tmp/p3/itops.db"); FX = os.environ.get("E2E_CFG_DIR", "/tmp/p3/cfgfx")
c = httpx.Client(base_url=B, follow_redirects=True, timeout=60); assert "Sign out" in c.post("/login", data={"username": "admin", "password": pw}).text
def ok(m): print("PASS", m)
db = sqlite3.connect(DB); db.row_factory = sqlite3.Row; st = str(int(time.time()))
aid = db.execute("INSERT INTO assets(name,type,ip,status) VALUES(?,?,?,'Active')", (f"e2e-sw-{st}", "Switch", "10.250.0.9")).lastrowid; db.commit()
base = "hostname core1\n! Last configuration change at 10:00:00 UTC Mon\nntp clock-period 1234\ninterface Gi0/1\n description uplink\n switchport mode trunk\n"
def put(t): open(f"{FX}/{aid}.cfg", "w").write(t)
put(base)
r = c.post("/netcfg/targets", data={"asset_id": aid, "vendor": "cisco", "method": "ssh", "interval_hours": "24"}); assert f"e2e-sw-{st}" in r.text; ok("target added")
r = c.post(f"/netcfg/{aid}/pull"); assert "baseline" in r.text; vs = db.execute("SELECT id, baseline FROM cfg_versions WHERE asset_id=?", (aid,)).fetchall(); assert len(vs) == 1 and vs[0][1] == 1; ok("first pull -> version 1 = baseline")
put(base.replace("10:00:00", "11:11:11").replace("1234", "9999")); c.post(f"/netcfg/{aid}/pull")
assert db.execute("SELECT count(*) FROM cfg_versions WHERE asset_id=?", (aid,)).fetchone()[0] == 1; ok("volatile-only change (timestamp, ntp clock-period) -> no new version")
put(base + "username backdoor privilege 15 secret x\n"); r = c.post(f"/netcfg/{aid}/pull")
d = db.execute("SELECT * FROM cfg_drift WHERE asset_id=? ORDER BY id DESC", (aid,)).fetchone(); assert d and d["status"] == "Open" and not d["expected"] and d["added"] == 1; ok("unapproved drift detected (+1)")
assert db.execute("SELECT count(*) FROM alerts WHERE message LIKE ?", (f"%e2e-sw-{st}%",)).fetchone()[0] >= 1; ok("drift alert fired")
assert f"/netcfg/{aid}" in c.get("/netcfg").text and "unapproved" in c.get("/netcfg").text; ok("overview lists open drift")
r = c.get(f"/netcfg/{aid}/diff", params={"a": d["baseline_id"], "b": d["version_id"]}); assert "backdoor" in r.text and "diff_add" in r.text; ok("side-by-side diff")
r = c.get(f"/netcfg/{aid}/diff", params={"a": d["baseline_id"], "b": d["version_id"], "mode": "unified"}); assert "+username backdoor" in r.text; ok("unified diff")
assert "backdoor" in c.get(f"/netcfg/version/{d['version_id']}").text; ok("raw version view")
r = c.post(f"/netcfg/drift/{d['id']}/change"); cid = int(re.search(r"/changes/(\d+)", str(r.url)).group(1)); assert f"e2e-sw-{st}" in r.text; ok(f"drift -> change #{cid} with asset item")
assert db.execute("SELECT change_id FROM cfg_drift WHERE id=?", (d["id"],)).fetchone()[0] == cid; ok("drift linked to change")
r = c.post(f"/netcfg/{aid}/pull"); assert db.execute("SELECT expected FROM cfg_drift WHERE asset_id=? ORDER BY id DESC", (aid,)).fetchone()[0] == 0  # pending change != approved
for _ in range(3): c.post(f"/changes/{cid}/decide", data={"decision": "Approved", "comment": "e2e"})
assert db.execute("SELECT status FROM changes WHERE id=?", (cid,)).fetchone()[0] == "Approved"; ok("change approved")
put(base + "username backdoor privilege 15 secret x\nntp server 10.0.0.1\n"); c.post(f"/netcfg/{aid}/pull")
d2 = db.execute("SELECT * FROM cfg_drift WHERE asset_id=? ORDER BY id DESC", (aid,)).fetchone(); assert d2["id"] != d["id"] and d2["expected"] == 1 and d2["change_id"] == cid; ok("drift during change -> expected + linked")
assert "Config versions captured" in c.get(f"/changes/{cid}").text; ok("change page shows captured config versions")
r = c.post(f"/netcfg/version/{d2['version_id']}/baseline", data={"change_id": cid, "note": "approved"}); assert "baseline" in r.text.lower()
b = db.execute("SELECT id FROM cfg_versions WHERE asset_id=? AND baseline=1", (aid,)).fetchall(); assert [x[0] for x in b] == [d2["version_id"]]; ok("new baseline approved (one baseline)")
assert db.execute("SELECT count(*) FROM cfg_drift WHERE asset_id=? AND status='Open'", (aid,)).fetchone()[0] == 0; ok("open drifts closed by baseline approval")
r = c.post(f"/netcfg/{aid}/upload", data={"text": base, "note": "manual"}); dd = db.execute("SELECT * FROM cfg_drift WHERE asset_id=? ORDER BY id DESC", (aid,)).fetchone()
assert dd["status"] == "Open" and dd["removed"] == 2; ok("manual upload -> version + drift (-2 vs baseline)")
r = c.post(f"/netcfg/drift/{dd['id']}/ack", data={"note": "lab"}); assert db.execute("SELECT status FROM cfg_drift WHERE id=?", (dd["id"],)).fetchone()[0] == "Acknowledged"; ok("drift acknowledged")
# scheduler tick picks a due target
db.execute("UPDATE cfg_targets SET next_pull='2000-01-01 00:00:00' WHERE asset_id=?", (aid,)); db.commit(); put(base + "!x\nlogging host 1.2.3.4\n")
for _ in range(20):
    time.sleep(1)
    if db.execute("SELECT count(*) FROM cfg_versions WHERE asset_id=? AND who='scheduler'", (aid,)).fetchone()[0]: break
else: raise AssertionError("scheduler did not pull")
ok("scheduled pull ran from background tick")
print("ALL NETCFG PASS")
