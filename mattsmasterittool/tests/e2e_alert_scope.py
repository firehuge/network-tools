"""Alert ownership over HTTP: list/export/dashboard scoping, routing config authority. Sends nothing:
refuses to run if any alert sink or active webhook exists, never creates/tests webhooks. Usage: BASE."""
import os, re, sys, sqlite3, httpx, datetime as dt
B = sys.argv[1]; pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1); DB = os.environ.get("E2E_DB", "/tmp/p3/itops.db")
def ok(m): print("PASS", m)
db = sqlite3.connect(DB, timeout=30); db.row_factory = sqlite3.Row
sinks = [r[0] for r in db.execute("SELECT k FROM settings WHERE k IN ('webhook_url','splunk_hec_url','smtp_host','alert_emails') AND COALESCE(v,'')!=''")]
assert not sinks and not db.execute("SELECT COUNT(*) FROM webhooks WHERE active=1").fetchone()[0], "refusing: alert sinks/webhooks configured"
def S(n, p):
    s = httpx.Client(base_url=B, follow_redirects=False, timeout=60); s.post("/login", data={"username": n, "password": p}); return s
plat = S("admin", pw); P = "Alert-Scope-Pass-7!"
db.execute("DELETE FROM alerts WHERE message LIKE 'ASCOPE-%'"); db.execute("DELETE FROM org_members WHERE username LIKE 'as_%'"); db.execute("DELETE FROM users WHERE username LIKE 'as_%'"); db.execute("DELETE FROM orgs WHERE name LIKE 'AScope %'"); db.commit()
for n in ("A", "B"): plat.post("/orgs/new", data={"name": f"AScope {n}"})
O = {n: db.execute("SELECT id FROM orgs WHERE name=?", (f"AScope {n}",)).fetchone()[0] for n in ("A", "B")}
for un, org, role in (("as_adm", "A", "tenant_admin"), ("as_ro", "A", "readonly"), ("as_b", "B", "tenant_admin")):
    plat.post("/users/save", data={"username": un, "password": P, "name": un, "email": f"{un}@e2e.local", "groups": "Network"}); plat.post(f"/orgs/{O[org]}/member", data={"username": un, "role": role})
now = dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
for m, o in (("ASCOPE-A-secret", O["A"]), ("ASCOPE-B-secret", O["B"]), ("ASCOPE-platform", None)):
    db.execute("INSERT INTO alerts(ts,kind,severity,message,delivered,org_id) VALUES(?,?,?,?,?,?)", (now, "TEST", "info", m, "logged-only", o))
db.commit()
adm, ro, bb = S("as_adm", P), S("as_ro", P), S("as_b", P)
ea = adm.get("/export/alerts").text; eb = bb.get("/export/alerts").text
assert "ASCOPE-A-secret" in ea and "ASCOPE-B-secret" not in ea and "ASCOPE-platform" not in ea and "ASCOPE-B-secret" in eb and "ASCOPE-A-secret" not in eb; ok("alert export scoped per tenant; platform-owned hidden")
da = adm.get("/").text; assert "ASCOPE-B-secret" not in da and "ASCOPE-platform" not in da; ok("dashboard alert tile has no other-tenant/platform alerts")
assert adm.get("/export/audit").status_code == 403 and ro.get("/export/audit").status_code == 403; ok("audit export global-admin only")
for c, who in ((adm, "tenant_admin"), (ro, "readonly")):
    assert c.post("/settings", data={"webhook_url": "https://evil.invalid"}).status_code == 403 and c.post("/settings/test-alert").status_code == 403; ok(f"{who} cannot change MSP sinks or fire test alert")
n0 = db.execute("SELECT COUNT(*) FROM webhooks").fetchone()[0]
assert ro.post("/orgs/webhooks/new", data={"org_id": O["A"], "url": "https://x.invalid"}).status_code == 403
assert adm.post("/orgs/webhooks/new", data={"org_id": O["B"], "url": "https://x.invalid"}).status_code == 403
assert adm.post("/orgs/webhooks/new", data={"org_id": "", "url": "https://x.invalid"}).status_code in (400, 403, 422)
assert db.execute("SELECT COUNT(*) FROM webhooks").fetchone()[0] == n0; ok("readonly / cross-tenant / global webhook creation denied (no rows)")
assert db.execute("SELECT COALESCE(v,'') FROM settings WHERE k='webhook_url'").fetchone() in (None,) or not db.execute("SELECT COALESCE(v,'') FROM settings WHERE k='webhook_url'").fetchone()[0]; ok("MSP sink unchanged")
ga = plat.get("/export/alerts").text; assert all(m in ga for m in ("ASCOPE-A-secret", "ASCOPE-B-secret", "ASCOPE-platform")); ok("global admin sees all alerts")
assert plat.get("/export/audit").status_code == 200 and plat.get("/settings").status_code == 200; ok("global admin keeps audit export + settings")
db.execute("DELETE FROM alerts WHERE message LIKE 'ASCOPE-%'"); db.execute("DELETE FROM org_members WHERE username LIKE 'as_%'"); db.execute("DELETE FROM users WHERE username LIKE 'as_%'"); db.execute("DELETE FROM orgs WHERE name LIKE 'AScope %'"); db.commit()
print("ALL ALERT SCOPE PASS")
