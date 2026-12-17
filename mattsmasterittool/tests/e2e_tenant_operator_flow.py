"""A customer's own operator (tenant member, not a global admin) can do the everyday loop over HTTP, the way the
fresh-install walkthrough found it broken on an earlier build:
- ticket -> "New change from this ticket" keeps the ticket's customer (it was a NULL-org change -> 500 in set_steps);
- "Scan this asset now" (no org_id in the form) runs for the device's own customer (it was 400 'org_id is required');
- a scan mixing two customers' devices is refused with a plain message; another customer's device is never scanned;
- SoD still blocks the requester approving their own change. Sends nothing (P3, no sinks). Usage: BASE."""
import os, re, sys, sqlite3, httpx
B = sys.argv[1]; pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1)
db = sqlite3.connect(os.environ["E2E_DB"], timeout=30); db.row_factory = sqlite3.Row
def ok(m): print("PASS", m)
sinks = [r[0] for r in db.execute("SELECT k FROM settings WHERE k IN ('webhook_url','splunk_hec_url','smtp_host','alert_emails') AND COALESCE(v,'')!=''")]
assert not sinks, "refusing: alert sinks configured"
def S(n, p):
    c = httpx.Client(base_url=B, follow_redirects=False, timeout=60, headers={"Accept": "text/html"}); r = c.post("/login", data={"username": n, "password": p}); assert r.status_code in (302, 303), (n, r.status_code); return c
plat = S("admin", pw); P = "Tenant-Op-Flow-Pass-7!"
prev_enf = (db.execute("SELECT v FROM settings WHERE k='approvals_enforce'").fetchone() or [None])[0]
db.execute("INSERT INTO settings(k,v) VALUES('approvals_enforce','on') ON CONFLICT(k) DO UPDATE SET v='on'"); db.commit()  # SoD + e-sign is the default; another suite may have turned it off
for t in ("org_members",): db.execute(f"DELETE FROM {t} WHERE username LIKE 'tof_%'")
db.execute("DELETE FROM users WHERE username LIKE 'tof_%'"); db.commit()
for n in ("A", "B"): plat.post("/orgs/new", data={"name": f"TOF {n}"})
O = {n: db.execute("SELECT id FROM orgs WHERE name=?", (f"TOF {n}",)).fetchone()[0] for n in ("A", "B")}
for un, g, role in (("tof_op", "Network", "operator"), ("tof_isso", "ISSO", "isso")):
    plat.post(f"/orgs/{O['A']}/user", data={"username": un, "password": P, "name": un, "email": f"{un}@e2e.local", "groups": g, "role": role})
A = {}
for n in ("A", "B"):
    r = plat.post("/assets/save", data={"name": f"TOF-{n}-FW", "type": "Firewall", "vendor": "Palo Alto Networks", "ip": f"10.66.{ord(n)-64}.1", "org_id": str(O[n])})
    A[n] = int(re.search(r"/assets/(\d+)", r.headers["location"]).group(1))
op = S("tof_op", P)
r = op.post("/tickets/new", data={"title": "TOF admin timeout", "priority": "P3", "asset_id": str(A["A"]), "description": "x"}); assert r.status_code == 303, r.status_code
tid = int(re.search(r"/tickets/(\d+)", r.headers["location"]).group(1))
assert db.execute("SELECT org_id FROM tickets WHERE id=?", (tid,)).fetchone()[0] == O["A"]; ok("operator ticket is filed under the device's customer")
r = op.post(f"/tickets/{tid}/new-change", data={"change_type": "Normal"}); assert r.status_code == 303 and "/changes/" in r.headers["location"], (r.status_code, r.text[:200])
cid = int(re.search(r"/changes/(\d+)", r.headers["location"]).group(1))
assert db.execute("SELECT org_id FROM changes WHERE id=?", (cid,)).fetchone()[0] == O["A"]; ok("change from ticket keeps the ticket's customer (no 500)")
assert op.get(f"/changes/{cid}").status_code == 200 and db.execute("SELECT COUNT(*) FROM change_approvals WHERE change_id=?", (cid,)).fetchone()[0] >= 1; ok("operator can open the change; approval steps exist")
op.post(f"/changes/{cid}/save", data={"title": "TOF admin timeout", "start": "2026-12-02T22:00", "end": "2026-12-02T23:00", "impl_plan": "i", "backout": "b", "test_plan": "t", "change_type": "Normal", "risk": "Medium", "status": "Draft"})
r = op.post(f"/changes/{cid}/request"); assert r.status_code == 303
r = op.post(f"/changes/{cid}/decide", data={"decision": "Approved", "password": P, "comment": "self"}); assert "Separation" in (r.headers.get("location") or "").replace("%20", " "), r.headers.get("location"); ok("requester cannot approve own change (SoD)")
r = op.post("/scans/run", data={"assets": str(A["A"]), "types": "compliance", "name": "TOF scan"})
assert r.status_code == 303 and "/scans/jobs/" in r.headers["location"], (r.status_code, r.text[:200])
jid = int(re.search(r"/scans/jobs/(\d+)", r.headers["location"]).group(1))
assert db.execute("SELECT org_id FROM scan_jobs WHERE id=?", (jid,)).fetchone()[0] == O["A"]; ok("'Scan this asset now' works for the operator, job owned by the device's customer")
pg = op.get(f"/assets/{A['A']}").text; assert re.search(r'action="/scans/run".{0,200}name="org_id" value="%d"' % O["A"], pg, re.S); ok("asset page scan form carries the device's customer")
n0 = db.execute("SELECT COUNT(*) FROM scan_jobs").fetchone()[0]
r = op.post("/scans/run", data={"assets": [str(A["A"]), str(A["B"])], "types": "compliance"})
jobs = db.execute("SELECT targets FROM scan_jobs WHERE id>?", (jid,)).fetchall()
assert r.status_code in (303, 403, 404) and not any(str(A["B"]) in re.findall(r"\d+", j[0] or "") for j in jobs); ok("another customer's device is never scanned by the operator")
r = op.post("/scans/run", data={"assets": str(A["B"]), "types": "compliance"})
assert "/scans/jobs/" not in (r.headers.get("location") or "") and not any(str(A["B"]) in re.findall(r"\d+", j[0] or "") for j in db.execute("SELECT targets FROM scan_jobs WHERE id>?", (jid,)).fetchall()); ok("scan of only another customer's device does not run")
for j in db.execute("SELECT id FROM scan_jobs WHERE name LIKE 'TOF%' OR id>=?", (jid,)).fetchall(): plat.post(f"/scans/jobs/{j[0]}/cancel")
if prev_enf is None: db.execute("DELETE FROM settings WHERE k='approvals_enforce'")
else: db.execute("UPDATE settings SET v=? WHERE k='approvals_enforce'", (prev_enf,))
db.commit()
print("ALL TENANT OPERATOR FLOW PASS")
