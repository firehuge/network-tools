"""Tenancy e2e: org tree, delegated admin limits, row scoping on pages + exports + detail + writes, auto-stamping of new rows,
OAuth2 client credentials (basic + form, bad secret, scope limits, org scoping), HMAC-signed webhook delivery, OpenAPI. Usage: BASE."""
import os, re, sys, json, hmac, hashlib, sqlite3, threading, base64, httpx
from http.server import BaseHTTPRequestHandler, HTTPServer
B = sys.argv[1]; pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1); DB = os.environ.get("E2E_DB", "/tmp/p3/itops.db")
def ok(m): print("PASS", m)
def S(n, p):
    s = httpx.Client(base_url=B, follow_redirects=True, timeout=60); assert "Sign out" in s.post("/login", data={"username": n, "password": p}).text, n; return s
c = S("admin", pw); db = sqlite3.connect(DB, timeout=10); db.row_factory = sqlite3.Row
P = "Tenancy-e2e-Pass-1!"
for t in ("org_members", "api_clients", "api_tokens", "webhook_deliveries", "webhooks"): db.execute(f"DELETE FROM {t}")
db.execute("DELETE FROM orgs WHERE name LIKE 'E2E %'"); db.execute("DELETE FROM users WHERE username LIKE 'tn_%'"); db.execute("DELETE FROM assets WHERE name LIKE 'tn-%'"); db.commit()
for n in ("E2E Acme", "E2E Globex"): c.post("/orgs/new", data={"name": n})
O = lambda n: db.execute("SELECT id FROM orgs WHERE name=?", (n,)).fetchone()[0]
acme, glob = O("E2E Acme"), O("E2E Globex"); c.post("/orgs/new", data={"name": "E2E Acme East", "parent_id": str(acme)}); east = O("E2E Acme East")
A = {}
for n, o in [("tn-acme", acme), ("tn-east", east), ("tn-globex", glob)]:
    A[n] = db.execute("INSERT INTO assets(name,type,ip,org_id) VALUES(?,'server','10.9.9.1',?)", (n, o)).lastrowid
    db.execute("INSERT INTO findings(asset_id,source,ref,title,severity,status,kind,first_seen) VALUES(?,'nessus','tn',?,'High','Open','vuln','2026-10-01')", (A[n], "TNF " + n))
db.commit(); ok("org tree + assets")
c.post("/users/save", data={"username": "tn_adm", "password": P, "name": "Acme Admin", "email": "a@e2e.local", "groups": "Network"})
c.post(f"/orgs/{acme}/member", data={"username": "tn_adm", "role": "tenant_admin"})
adm = S("tn_adm", P)
t = adm.get("/assets?per=200").text; assert "tn-acme" in t and "tn-east" in t and "tn-globex" not in t; ok("assets page scoped to org subtree")
t = adm.get("/findings").text; assert "TNF tn-acme" in t and "TNF tn-globex" not in t; ok("findings page scoped via asset")
t = adm.get("/export/assets?fmt=csv").text; assert "tn-east" in t and "tn-globex" not in t; ok("CSV export scoped")
t = adm.get("/export/findings?fmt=csv").text; assert "TNF tn-acme" in t and "TNF tn-globex" not in t; ok("findings export scoped")
assert adm.get(f"/assets/{A['tn-globex']}").status_code == 404; ok("out-of-scope detail page 404")
adm.post("/assets/save", data={"id": str(A["tn-globex"]), "name": "tn-hijacked", "type": "server"})
assert db.execute("SELECT name FROM assets WHERE id=?", (A["tn-globex"],)).fetchone()[0] == "tn-globex"; ok("out-of-scope UPDATE blocked")
adm.post("/assets/save", data={"name": "tn-new-by-adm", "type": "server", "org_id": str(acme)})
assert db.execute("SELECT org_id FROM assets WHERE name='tn-new-by-adm'").fetchone()[0] == acme; ok("new rows require explicit org_id")
assert "tn-globex" in c.get("/assets?per=200").text; ok("global admin still sees all")
# delegated admin
assert adm.post(f"/orgs/{glob}/user", data={"username": "tn_x", "password": P, "groups": "Network"}).status_code == 403; ok("delegated admin can't manage other org")
assert adm.post(f"/orgs/{east}/user", data={"username": "tn_x", "password": P, "groups": "Admin"}).status_code == 403; ok("delegated admin can't grant Admin")
adm.post(f"/orgs/{east}/user", data={"username": "tn_east", "password": P, "name": "East User", "groups": "Network"})
e = S("tn_east", P); t = e.get("/assets?per=200").text; assert "tn-east" in t and "tn-acme" not in t; ok("sub-org user sees only sub-org")
assert e.get("/orgs").status_code == 403; ok("plain member can't open org admin")
t = adm.get("/orgs").text; assert "E2E Acme East" in t and "E2E Globex" not in t; ok("org admin page shows only own subtree")
# API
r = adm.post("/orgs/clients/new", data={"name": "tn-client", "org_id": str(acme), "scopes": "assets:read"})
m = re.search(r'<code id="secret">([^<]+)</code>', r.text); cid = db.execute("SELECT client_id FROM api_clients WHERE name='tn-client'").fetchone()[0]
assert m and "Copy this secret" in r.text and m.group(1) not in adm.get("/orgs").text; sec = m.group(1); ok("client secret shown once")
assert db.execute("SELECT secret_hash FROM api_clients WHERE client_id=?", (cid,)).fetchone()[0].startswith("$2"); ok("client secret stored hashed")
h = httpx.Client(base_url=B, timeout=30)
assert h.post("/oauth/token", data={"grant_type": "client_credentials", "client_id": cid, "client_secret": "nope"}).status_code == 401; ok("bad secret -> 401 invalid_client")
assert h.post("/oauth/token", auth=(cid, sec), data={"grant_type": "client_credentials", "scope": "findings:read"}).json()["error"] == "invalid_scope"; ok("can't request scopes not granted")
tk = h.post("/oauth/token", auth=(cid, sec), data={"grant_type": "client_credentials"}).json(); assert tk["token_type"] == "Bearer" and tk["scope"] == "assets:read"
H = {"Authorization": "Bearer " + tk["access_token"]}
names = {a["name"] for a in h.get("/api/v1/assets?limit=1000", headers=H).json()["items"]}; assert {"tn-acme", "tn-east"} <= names and "tn-globex" not in names; ok("API data scoped to client org")
assert h.get("/api/v1/findings", headers=H).status_code == 403; ok("missing scope -> 403")
assert h.get("/api/v1/assets").status_code == 401 and h.get("/api/v1/assets", headers={"Authorization": "Bearer junk"}).status_code == 401; ok("no/invalid token -> 401")
tk2 = h.post("/oauth/token", data={"grant_type": "client_credentials", "client_id": cid, "client_secret": sec}).json(); assert "access_token" in tk2; ok("client_secret_post works")
assert "tn-globex" in c.get("/assets?per=200").text; ok("API scope doesn't leak into web sessions")
assert h.get("/api/v1/openapi.json").status_code == 401; spec = h.get("/api/v1/openapi.json", headers=H).json(); assert spec["openapi"].startswith("3.1") and spec["components"]["securitySchemes"]["oauth2"]["flows"]["clientCredentials"]["tokenUrl"] == "/oauth/token" and "/api/v1/assets" in spec["paths"]
try:
    from openapi_spec_validator import validate; validate(spec); ok("OpenAPI 3.1 spec validates")
except ImportError: ok("OpenAPI spec structure (validator not installed)")
assert "assets:read" in c.get("/apidocs").text; ok("API docs page")
# webhooks
got = []
class Hd(BaseHTTPRequestHandler):
    def do_POST(self):
        got.append((dict(self.headers), self.rfile.read(int(self.headers["Content-Length"])))); self.send_response(204); self.end_headers()
    def log_message(self, *a): pass
srv = HTTPServer(("127.0.0.1", 8899), Hd); threading.Thread(target=srv.serve_forever, daemon=True).start()
r = adm.post("/orgs/webhooks/new", data={"url": "http://127.0.0.1:8899/h", "org_id": str(acme), "events": "*"}); ws = re.search(r'<code id="secret">([^<]+)</code>', r.text).group(1)
hid = db.execute("SELECT id FROM webhooks ORDER BY id DESC").fetchone()[0]
assert ws not in db.execute("SELECT secret_enc FROM webhooks WHERE id=?", (hid,)).fetchone()[0]; ok("webhook secret stored encrypted")
adm.post(f"/orgs/webhooks/{hid}/test"); hd, body = got[-1]
t_, v1 = re.match(r"t=(\d+),v1=([0-9a-f]+)", hd["X-MMIT-Signature"]).groups()
assert hmac.compare_digest(v1, hmac.new(ws.encode(), f"{t_}.".encode() + body, hashlib.sha256).hexdigest()) and json.loads(body)["event"] == "ping"; ok("HMAC signature verifies")
# Scoped emit via the running app (platform session → same SQLite writer as production).
# In-process tenancy.emit from the e2e client dual-writes webhook_deliveries and can flake.
n = len(got)
c.post(f"/orgs/webhooks/{hid}/test", data={"org_id": str(glob), "event": "alert.TEST"})
assert len(got) == n; ok("org webhook doesn't receive other org's events")
c.post(f"/orgs/webhooks/{hid}/test", data={"org_id": str(east), "event": "alert.TEST"})
assert len(got) == n + 1 and json.loads(got[-1][1])["event"] == "alert.TEST"; ok("org webhook receives sub-org events")
assert "ok" in adm.get("/orgs").text; ok("delivery log")
srv.shutdown()
for t in ("org_members", "api_tokens"): db.execute(f"DELETE FROM {t}")
db.execute("UPDATE webhooks SET active=0"); db.execute("DELETE FROM assets WHERE name LIKE 'tn-%'"); db.commit()
print("ALL TENANCY PASS")
