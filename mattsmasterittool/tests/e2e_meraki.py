"""Cisco Meraki integration (beta) over HTTP against the local Dashboard API mock: RBAC (tenant admin only, per customer), tenant
isolation, CSRF on every mutation, API key / webhook secret never echoed or logged, Test connection fills the org picker, Sync now
fills the customer's assets (only GET sent to the mock), webhook receiver end to end (no session, shared secret), disconnect erases
secrets. Usage: BASE. Needs the server started with MMIT_MERAKI_ALLOW_LOOPBACK=1 (tests/run_all.sh) so the http://127.0.0.1 mock is accepted."""
import os, re, sys, time, sqlite3, json, httpx
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from tests.isolation import require_isolated; require_isolated()
from meraki_mock import MerakiMock
B = sys.argv[1]; pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1); DB = os.environ.get("E2E_DB", "/tmp/p3/itops.db")
def ok(m): print("PASS", m)
db = sqlite3.connect(DB, timeout=30); db.row_factory = sqlite3.Row
def S(n, p):
    s = httpx.Client(base_url=B, follow_redirects=False, timeout=60); s.post("/login", data={"username": n, "password": p}); return s
def msg(r): return httpx.URL(r.headers.get("location", "")).params.get("msg", "") if r.status_code in (302, 303) else ""
def cleanup():
    sub = "(SELECT id FROM mk_connections WHERE org_id IN (SELECT id FROM orgs WHERE name LIKE 'MKE %'))"
    for t in ("mk_orgs", "mk_networks", "mk_devices", "mk_hooks", "mk_log"): db.execute(f"DELETE FROM {t} WHERE conn_id IN {sub}")
    db.execute("DELETE FROM mk_connections WHERE org_id IN (SELECT id FROM orgs WHERE name LIKE 'MKE %')")
    db.execute("DELETE FROM alerts WHERE org_id IN (SELECT id FROM orgs WHERE name LIKE 'MKE %')")
    db.execute("DELETE FROM assets WHERE org_id IN (SELECT id FROM orgs WHERE name LIKE 'MKE %')")
    db.execute("DELETE FROM org_members WHERE username LIKE 'mke_%'"); db.execute("DELETE FROM users WHERE username LIKE 'mke_%'"); db.execute("DELETE FROM orgs WHERE name LIKE 'MKE %'"); db.commit()
cleanup()
mock = MerakiMock(page_size=3); MURL = mock.start(); KEY = mock.key
plat = S("admin", pw); P = "Mk-E2E-Pass-7!x"
for n in ("A", "B"): plat.post("/orgs/new", data={"name": f"MKE {n}"})
O = {n: db.execute("SELECT id FROM orgs WHERE name=?", (f"MKE {n}",)).fetchone()[0] for n in ("A", "B")}
for un, org, role in (("mke_adm", "A", "tenant_admin"), ("mke_op", "A", "operator"), ("mke_b", "B", "tenant_admin")):
    plat.post("/users/save", data={"username": un, "password": P, "name": un, "email": f"{un}@e2e.local", "groups": "Network"}); plat.post(f"/orgs/{O[org]}/member", data={"username": un, "role": role})
adm, op, bb = S("mke_adm", P), S("mke_op", P), S("mke_b", P)
PG = "/integrations/meraki"          # old standalone page: now a 303 to the Meraki card on Device sources
DS = "/integrations/device-sources"

# ---------------- RBAC + tenancy
assert op.get(PG).status_code == 403 and op.post(PG + "/save", data={"org_id": O["A"], "api_key": KEY}).status_code == 403
assert bb.post(PG + "/save", data={"org_id": O["A"], "base_url": MURL, "api_key": KEY}).status_code == 403
assert adm.get(PG + f"?org={O['B']}").status_code == 403 and adm.get(PG + "?org=0").status_code == 403
assert adm.post(PG + "/save", data={"org_id": "0", "base_url": MURL, "api_key": KEY}).status_code == 403
for path in ("/test", "/sync", "/delete", "/webhook/rotate"):
    assert op.post(PG + path, data={"org_id": O["A"]}).status_code == 403 and bb.post(PG + path, data={"org_id": O["A"]}).status_code == 403, path
assert not db.execute("SELECT 1 FROM mk_connections WHERE org_id IN (?,?)", (O["A"], O["B"])).fetchone()
r = adm.get(PG); assert r.status_code == 303 and r.headers["location"].startswith(DS), (r.status_code, r.headers.get("location"))
r = adm.get(DS); assert r.status_code == 200 and 'id="source-meraki"' in r.text and "Cisco Meraki" in r.text and 'action="/integrations/meraki/test"' not in r.text
assert DS in adm.get("/").text and DS not in op.get("/").text and PG not in adm.get("/").text
r = plat.get(PG + "?org=0"); assert r.status_code == 303 and plat.get(DS + "?org=0").status_code == 200
ok("RBAC: operator 403, other customer's tenant admin 403, platform scope global-admin only, Device sources menu link only for tenant admins, no separate Meraki menu link (no rows written)")

# ---------------- CSRF (send() bypasses the harness's automatic token)
raw = S("mke_adm", P)
r = raw.send(raw.build_request("POST", PG + "/save", data={"org_id": str(O["A"]), "base_url": MURL, "api_key": KEY}))
assert r.status_code == 403 and not db.execute("SELECT 1 FROM mk_connections WHERE org_id=?", (O["A"],)).fetchone()
for path in ("/test", "/sync", "/delete", "/webhook/rotate"):
    assert raw.send(raw.build_request("POST", PG + path, data={"org_id": str(O["A"])})).status_code == 403, path
ok("CSRF: every Meraki settings mutation without a token is refused (403) and writes nothing")

# ---------------- save, test, org picker, sync
r = adm.post(PG + "/save", data={"org_id": O["A"], "base_url": "https://evil.example.com/api/v1", "api_key": KEY})
assert "regional" in msg(r) and not db.execute("SELECT 1 FROM mk_connections WHERE org_id=?", (O["A"],)).fetchone()
r = adm.post(PG + "/save", data={"org_id": O["A"], "enabled": "1", "base_url": MURL, "api_key": KEY, "status_minutes": "5", "inventory_minutes": "60", "webhook_on": "1"})
assert r.status_code == 303 and "saved" in msg(r), msg(r)
gen = re.search(r"\(shown once[^:]*\): (\S+)", msg(r)); assert gen, msg(r); SEC = gen.group(1)
row = db.execute("SELECT * FROM mk_connections WHERE org_id=?", (O["A"],)).fetchone()
assert row and row["enabled"] == 1 and KEY not in (row["secret_enc"] or "") and SEC not in (row["secret_enc"] or "")
page = adm.get(DS + f"?org={O['A']}").text; assert KEY not in page and SEC not in page and "leave blank to keep" in page and "/api/meraki/webhook/" in page
r = adm.post(PG + "/test", data={"org_id": O["A"]}); assert "Test passed" in msg(r) and "2 organization" in msg(r), msg(r)
page = adm.get(DS + f"?org={O['A']}").text; assert "Example Clinic" in page and page.index("Example Clinic") < page.index("Example Retail")
r = adm.post(PG + "/save", data={"org_id": O["A"], "enabled": "1", "base_url": MURL, "api_key": "", "org_ids": ["100001", "999"], "webhook_on": "1"})
row2 = db.execute("SELECT * FROM mk_connections WHERE org_id=?", (O["A"],)).fetchone()
assert row2["org_ids"] == "100001" and row2["secret_enc"] == row["secret_enc"]
au = "\n".join(x[0] for x in db.execute("SELECT action FROM audit WHERE action LIKE 'meraki:%'"))
assert "connection created for org" in au and "API key (new value, not logged)" in au and KEY not in au and SEC not in au
ok("tenant admin saves: non-Meraki host refused, key + webhook secret encrypted and never echoed, Test fills the org picker (alphabetical), unknown org ignored, blank key keeps it, audit has no secret")
mock.log.clear()
r = adm.post(PG + "/sync", data={"org_id": O["A"]}); assert "Synced 1 org" in msg(r) and "5 device(s)" in msg(r), msg(r)
assert mock.methods() == {"GET"}
n = db.execute("SELECT COUNT(*) FROM assets WHERE org_id=? AND tags LIKE '%meraki%'", (O["A"],)).fetchone()[0]; assert n == 5
page = adm.get(DS + f"?org={O['A']}").text
for s in ("alpha-ap-1", "Branch Alpha", "MS 17.1", "Near end of support", "Guest", "94.0% connected", "Licenses"): assert s in page, s
assert "MOCK-PSK" not in page
assert "alpha-ap-1" in adm.get("/assets").text and "alpha-ap-1" not in bb.get("/assets").text
ok("Sync now: 5 devices into customer A's assets (B cannot see them), page shows networks, wireless, firmware, EOL, licenses; only GET sent to the mock")

# ---------------- webhook end to end (no session)
URL = re.search(r"/api/meraki/webhook/[A-Za-z0-9_-]+", page).group(0)
anon = httpx.Client(base_url=B, timeout=30)
base = {"version": "0.1", "organizationId": "100001", "networkName": "Branch Alpha", "deviceSerial": "Q2AA-AAAA-0002", "deviceName": "alpha-sw-1",
        "alertId": f"e2e{int(time.time())}", "alertType": "APs went down", "alertTypeId": "stopped_reporting", "alertLevel": "critical", "occurredAt": "2026-12-15T07:00:00Z", "alertData": {}}
assert anon.post(URL, json=dict(base, sharedSecret="nope")).status_code == 401
assert anon.post(URL, json=dict(base, sharedSecret=SEC, organizationId="100002")).status_code == 403
r = anon.post(URL, json=dict(base, sharedSecret=SEC)); assert r.status_code == 200 and r.json()["handling"] == "down", (r.status_code, r.text)
assert db.execute("SELECT COUNT(*) FROM alerts WHERE kind='DEVICE_DOWN' AND org_id=?", (O["A"],)).fetchone()[0] == 1
assert anon.post(URL, json=dict(base, sharedSecret=SEC)).json()["handling"] == "duplicate"
assert "alpha-sw-1" in adm.get("/alerts").text and "alpha-sw-1" not in bb.get("/alerts").text
ok("webhook over HTTP without a session: wrong secret 401, unlinked org 403, 'went down' -> one DEVICE_DOWN for customer A (retry de-duplicated, B never sees it)")
old_url = URL
r = adm.post(PG + "/webhook/rotate", data={"org_id": O["A"]}); assert "New webhook URL" in msg(r)
assert anon.post(old_url, json=dict(base, sharedSecret=SEC, alertId="x2")).status_code == 404
ok("rotate: old receiver URL stops working at once")

# ---------------- disconnect
r = adm.post(PG + "/delete", data={"org_id": O["A"]}); assert "Disconnected" in msg(r)
row = db.execute("SELECT enabled, webhook_on, secret_enc FROM mk_connections WHERE org_id=?", (O["A"],)).fetchone()
assert row["enabled"] == 0 and row["webhook_on"] == 0 and row["secret_enc"] is None
logs = "\n".join(str(tuple(x)) for x in db.execute("SELECT * FROM mk_log")); assert KEY not in logs and SEC not in logs
ok("Disconnect turns the connection off and erases the API key and webhook secret; mk_log never holds them")
mock.stop(); cleanup()
print("ALL MERAKI E2E PASS")
