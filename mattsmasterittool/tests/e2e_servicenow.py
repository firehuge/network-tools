"""ServiceNow integration (beta) over HTTP against the local Table API mock: RBAC (tenant admin only, per customer), tenant
isolation, CSRF on every mutation, secrets never echoed or logged, Test connection, incidents from urgent alerts shown in the
Alerts view and resolved on clear, change request from the change page, CMDB push only after a dry run. Usage: BASE.
Needs the server started with MMIT_SN_ALLOW_LOOPBACK=1 (tests/run_all.sh) so the http://127.0.0.1 mock is accepted."""
import os, re, sys, time, sqlite3, datetime as dt, httpx
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from tests.isolation import require_isolated; require_isolated()
from sn_mock import SNMock
B = sys.argv[1]; pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1); DB = os.environ.get("E2E_DB", "/tmp/p3/itops.db")
def ok(m): print("PASS", m)
db = sqlite3.connect(DB, timeout=30); db.row_factory = sqlite3.Row
def S(n, p):
    s = httpx.Client(base_url=B, follow_redirects=False, timeout=60); s.post("/login", data={"username": n, "password": p}); return s
def msg(r): return httpx.URL(r.headers.get("location", "")).params.get("msg", "") if r.status_code in (302, 303) else ""
def cleanup():
    db.execute("DELETE FROM sn_links WHERE conn_id IN (SELECT id FROM sn_connections WHERE org_id IN (SELECT id FROM orgs WHERE name LIKE 'SNE %'))")
    db.execute("DELETE FROM sn_log WHERE conn_id IN (SELECT id FROM sn_connections WHERE org_id IN (SELECT id FROM orgs WHERE name LIKE 'SNE %'))")
    db.execute("DELETE FROM sn_connections WHERE org_id IN (SELECT id FROM orgs WHERE name LIKE 'SNE %')")
    db.execute("DELETE FROM alerts WHERE message LIKE 'SNE-%'"); db.execute("DELETE FROM changes WHERE title LIKE 'SNE-%'"); db.execute("DELETE FROM assets WHERE name LIKE 'sne-%'")
    db.execute("DELETE FROM org_members WHERE username LIKE 'sne_%'"); db.execute("DELETE FROM users WHERE username LIKE 'sne_%'"); db.execute("DELETE FROM orgs WHERE name LIKE 'SNE %'"); db.commit()
cleanup()
SNPW = "E2E-Mock-Pass-" + str(int(time.time()) % 100000)
mock = SNMock(users={"mmit": SNPW}); MURL = mock.start()
plat = S("admin", pw); P = "Sn-E2E-Pass-7!x"
for n in ("A", "B"): plat.post("/orgs/new", data={"name": f"SNE {n}"})
O = {n: db.execute("SELECT id FROM orgs WHERE name=?", (f"SNE {n}",)).fetchone()[0] for n in ("A", "B")}
for un, org, role in (("sne_adm", "A", "tenant_admin"), ("sne_op", "A", "operator"), ("sne_b", "B", "tenant_admin")):
    plat.post("/users/save", data={"username": un, "password": P, "name": un, "email": f"{un}@e2e.local", "groups": "Network"}); plat.post(f"/orgs/{O[org]}/member", data={"username": un, "role": role})
adm, op, bb = S("sne_adm", P), S("sne_op", P), S("sne_b", P)
PG = "/integrations/servicenow"

# ---------------- RBAC + tenancy
assert op.get(PG).status_code == 403 and op.post(PG + "/save", data={"org_id": O["A"], "instance_url": MURL}).status_code == 403
assert bb.post(PG + "/save", data={"org_id": O["A"], "instance_url": MURL, "username": "x", "password": "y"}).status_code == 403
assert adm.get(PG + f"?org={O['B']}").status_code == 403 and adm.get(PG + "?org=0").status_code == 403
assert adm.post(PG + "/save", data={"org_id": "0", "instance_url": MURL}).status_code == 403
assert not db.execute("SELECT 1 FROM sn_connections WHERE org_id IN (?,?)", (O["A"], O["B"])).fetchone()
r = adm.get(PG); assert r.status_code == 200 and "ServiceNow" in r.text and "Test connection" not in r.text
assert PG in adm.get("/").text and PG not in op.get("/").text
assert plat.get(PG + "?org=0").status_code == 200
ok("RBAC: operator 403, other customer's tenant admin 403, platform scope global-admin only, menu link only for tenant admins (no rows written)")

# ---------------- CSRF (send() bypasses the harness's automatic token)
raw = S("sne_adm", P)
r = raw.send(raw.build_request("POST", PG + "/save", data={"org_id": str(O["A"]), "instance_url": MURL, "username": "mmit", "password": SNPW}))
assert r.status_code == 403 and not db.execute("SELECT 1 FROM sn_connections WHERE org_id=?", (O["A"],)).fetchone()
for path in ("/test", "/sync", "/cmdb/preview", "/cmdb/push", "/delete"):
    assert raw.send(raw.build_request("POST", PG + path, data={"org_id": str(O["A"])})).status_code == 403, path
ok("CSRF: every ServiceNow mutation without a token is refused (403) and writes nothing")

# ---------------- save + secrets
r = adm.post(PG + "/save", data={"org_id": O["A"], "instance_url": "https://intranet.example.com", "username": "mmit", "password": SNPW})
assert "ServiceNow-hosted" in msg(r) and not db.execute("SELECT 1 FROM sn_connections WHERE org_id=?", (O["A"],)).fetchone()
r = adm.post(PG + "/save", data={"org_id": O["A"], "enabled": "1", "instance_url": MURL, "auth_type": "basic", "username": "mmit", "password": SNPW,
                                 "incidents_on": "1", "urgent_sevs": ["critical", "high"], "changes_on": "", "cmdb_class": "cmdb_ci", "poll_minutes": "15"})
assert r.status_code == 303 and "saved" in msg(r), (r.status_code, msg(r))
row = db.execute("SELECT * FROM sn_connections WHERE org_id=?", (O["A"],)).fetchone()
assert row and row["enabled"] == 1 and SNPW not in (row["secret_enc"] or "") and row["secret_enc"]
page = adm.get(PG).text
assert SNPW not in page and "saved (leave blank to keep)" in page
r = adm.post(PG + "/save", data={"org_id": O["A"], "enabled": "1", "instance_url": MURL, "username": "mmit", "password": "", "incidents_on": "1", "urgent_sevs": ["critical", "high"]})
assert "saved" in msg(r) and db.execute("SELECT secret_enc FROM sn_connections WHERE org_id=?", (O["A"],)).fetchone()[0] == row["secret_enc"]
au = "\n".join(x[0] for x in db.execute("SELECT action FROM audit WHERE action LIKE 'servicenow:%'"))
assert "connection created for org" in au and "password (new value, not logged)" in au and SNPW not in au
ok("tenant admin saves the connection: custom hosts refused for tenants, password encrypted at rest, never echoed, blank keeps it, audit has no secret")

r = adm.post(PG + "/test", data={"org_id": O["A"]}); assert "Test passed" in msg(r), msg(r)
assert any(m[0] == "GET" and m[1] == "/api/now/table/incident" and m[2] == 200 for m in mock.log)
ok("Test connection reads the incident table on the mock")

# ---------------- incidents
now = dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S"); tag = str(int(time.time()))
db.execute("INSERT INTO alerts(ts,kind,severity,message,delivered,org_id) VALUES(?,?,?,?,?,?)", (now, "DEVICE_DOWN", "critical", f"SNE-A-{tag} edge down", "logged-only", O["A"]))
db.execute("INSERT INTO alerts(ts,kind,severity,message,delivered,org_id) VALUES(?,?,?,?,?,?)", (now, "DEVICE_DOWN", "critical", f"SNE-B-{tag} edge down", "logged-only", O["B"]))
db.commit()
aid = db.execute("SELECT id FROM alerts WHERE message=?", (f"SNE-A-{tag} edge down",)).fetchone()[0]
r = adm.post(PG + "/sync", data={"org_id": O["A"]}); assert r.status_code == 303 and "Synced" in msg(r), msg(r)
incs = [x for x in mock.records("incident") if tag in x["short_description"]]
assert len(incs) == 1 and f"SNE-A-{tag}" in incs[0]["short_description"], incs
num = incs[0]["number"]
al = adm.get("/alerts").text; assert num in al
assert num not in bb.get("/alerts").text
ok(f"urgent alert -> one incident ({num}) shown in the Alerts view; the other customer's alert never sent and its users do not see the link")

assert adm.post(f"/alerts/{aid}/action", data={"action": "resolve", "back": "/alerts"}).status_code == 303
adm.post(PG + "/sync", data={"org_id": O["A"]})
for _ in range(20):
    if mock.db["incident"][incs[0]["sys_id"]]["state"] == "6": break
    time.sleep(0.5)
assert mock.db["incident"][incs[0]["sys_id"]]["state"] == "6" and mock.db["incident"][incs[0]["sys_id"]]["close_notes"]
ok("resolving the MMIT alert resolves the ServiceNow incident (state 6, resolution notes)")

# ---------------- change request from the change page
db.execute("INSERT INTO changes(title,description,change_type,risk,requester,status,org_id) VALUES(?,?,?,?,?,?,?)", (f"SNE-{tag} firmware upgrade", "e2e", "Normal", "Medium", "sne_adm", "Pending Approval", O["A"]))
db.commit(); cid = db.execute("SELECT id FROM changes WHERE title=?", (f"SNE-{tag} firmware upgrade",)).fetchone()[0]
assert "Send to ServiceNow" in adm.get(f"/changes/{cid}").text
assert bb.post(f"/changes/{cid}/servicenow").status_code in (403, 404)
r = adm.post(f"/changes/{cid}/servicenow"); assert r.status_code == 303 and "CHG" in msg(r), (r.status_code, r.headers.get("location"), r.text[:300])
chg = [x for x in mock.records("change_request") if tag in x["short_description"]]; assert len(chg) == 1
mock.approve(chg[0]["sys_id"]); adm.post(f"/changes/{cid}/servicenow")
cp = adm.get(f"/changes/{cid}").text; assert chg[0]["number"] in cp and "approved" in cp
ok("change page: Send to ServiceNow files one change_request (other customer refused); approval read back and shown")

# ---------------- CMDB: dry run first
db.execute("INSERT INTO assets(name,type,vendor,serial,ip,org_id) VALUES(?,?,?,?,?,?)", (f"sne-fw-{tag}", "Firewall", "ExampleCo", "TEST-E2E-1", "10.20.0.1", O["A"]))
db.execute("INSERT INTO assets(name,type,vendor,org_id) VALUES(?,?,?,?)", (f"sne-b-{tag}", "Server", "ExampleCo", O["B"])); db.commit()
r = adm.post(PG + "/cmdb/push", data={"org_id": O["A"]}); assert "preview first" in msg(r) and not mock.records("cmdb_ci")
r = adm.post(PG + "/cmdb/preview", data={"org_id": O["A"]}); assert r.status_code == 200 and "Dry run only" in r.text and f"sne-fw-{tag}" in r.text and f"sne-b-{tag}" not in r.text, (r.status_code, msg(r), r.text[:200])
assert not mock.records("cmdb_ci")
r = adm.post(PG + "/cmdb/push", data={"org_id": O["A"]}); assert "created 1" in msg(r), msg(r)
assert [c["name"] for c in mock.records("cmdb_ci")] == [f"sne-fw-{tag}"]
adm.post(PG + "/cmdb/preview", data={"org_id": O["A"]}); r = adm.post(PG + "/cmdb/push", data={"org_id": O["A"]}); assert "unchanged 1" in msg(r) and len(mock.records("cmdb_ci")) == 1
ok("CMDB: push refused without a dry run; preview sends nothing; push creates the customer's asset only; second push unchanged (idempotent)")

# ---------------- disconnect erases secrets
r = adm.post(PG + "/delete", data={"org_id": O["A"]}); assert "Disconnected" in msg(r)
row = db.execute("SELECT enabled, secret_enc FROM sn_connections WHERE org_id=?", (O["A"],)).fetchone(); assert row["enabled"] == 0 and row["secret_enc"] is None
logs = "\n".join(str(tuple(x)) for x in db.execute("SELECT * FROM sn_log")); assert SNPW not in logs
ok("Disconnect turns the integration off and erases the saved secret; sn_log never holds it")

mock.stop(); cleanup()
print("ALL SERVICENOW E2E PASS")
