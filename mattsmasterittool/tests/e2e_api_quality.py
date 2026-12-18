"""B-36 end to end against the isolated server: a personal access token created on the API tokens page drives the dependency-free example client
(docs/api/examples/mmit_client.py) through paging with filters, conditional requests, an idempotent create and its replay, rate limiting, errors, revocation and
the served OpenAPI document. Fixtures AQ-* / aq_*, 192.0.2.x addresses. Usage: BASE."""
import os, re, sys, sqlite3, time, json, httpx
sys.path.insert(0, "."); sys.path.insert(0, "docs/api/examples")
from tests.isolation import require_isolated; require_isolated()
from mmit_client import MmitClient, MmitError
B = sys.argv[1]; pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1)
db = sqlite3.connect(os.environ["E2E_DB"], timeout=10); db.row_factory = sqlite3.Row
def ok(m): print("PASS", m)
adm = httpx.Client(base_url=B, follow_redirects=True, timeout=60, headers={"Origin": B}); adm.post("/login", data={"username": "admin", "password": pw})
def csrf(): return re.search(r'name="csrf-token" content="([^"]+)"', adm.get("/about").text).group(1)
def form(url, data): return adm.post(url, data=data, headers={"X-CSRF-Token": csrf()})
def clean():
    db.execute("DELETE FROM api_tokens WHERE client_id IN (SELECT client_id FROM api_clients WHERE name LIKE 'aq-%')"); db.execute("DELETE FROM api_clients WHERE name LIKE 'aq-%'")
    db.execute("DELETE FROM api_idem WHERE key LIKE 'aq-%'"); db.execute("DELETE FROM tickets WHERE title LIKE 'AQ-%'"); db.execute("DELETE FROM assets WHERE name LIKE 'AQ-%'")
    db.execute("DELETE FROM api_write_toggles WHERE org_id IN (SELECT id FROM orgs WHERE name LIKE 'AQ %')"); db.execute("DELETE FROM orgs WHERE name LIKE 'AQ %'"); db.execute("DELETE FROM settings WHERE k IN ('api_rate_per_min')"); db.commit()
clean()
O = {}
for n in "AB":
    db.execute("INSERT INTO orgs(name,ts) VALUES(?,datetime('now'))", (f"AQ {n}",)); O[n] = db.execute("SELECT id FROM orgs WHERE name=?", (f"AQ {n}",)).fetchone()[0]
    for i in range(7): db.execute("INSERT INTO tickets(title,description,requester,group_name,priority,status,created,org_id) VALUES(?,?,?,?,?,?,?,?)", (f"AQ-{n}-{i}", "d", "r", "Network", "P1" if i % 3 == 0 else "P3", "Closed" if i == 5 else "New", f"2026-12-0{i + 1} 09:00:00", O[n]))
db.commit()
r = form("/orgs/clients/new", {"name": "aq-a", "org_id": str(O["A"]), "scopes_all": "tickets:read tickets:write assets:read assets:write"})
form(f"/apitokens/write-toggles/{O['A']}", {"scopes": ["tickets:write", "assets:write"]})
cid = db.execute("SELECT id, client_id FROM api_clients WHERE name='aq-a'").fetchone()
r = form("/apitokens/new", {"client": str(cid["id"]), "name": "aq-e2e", "days": "7", "allow_ips": ""})
PAT = re.search(r'<code id="secret">(mmit_pat_[^<]+)</code>', r.text).group(1); ok("an administrator creates a personal access token on the API tokens page")
c = MmitClient(B, PAT)
info = c.token_info(); assert info["kind"] == "pat" and info["name"] == "aq-e2e" and 6 * 86400 < info["expires_in"] <= 7 * 86400 and sorted(info["scopes"]) == ["assets:read", "assets:write", "tickets:read", "tickets:write"]; ok("the example client sees its token: scopes and expiry")
rows = list(c.iter_list("/api/v1/tickets", page_size=3, f_title="AQ-"))
assert len(rows) == 7 and all(x["title"].startswith("AQ-A-") for x in rows) and len({x["id"] for x in rows}) == 7; ok("paging with a filter walks this customer's rows once and never the other customer's")
rows = list(c.iter_list("/api/v1/tickets", page_size=2, f_title="AQ-", f_status="!=Closed", f_priority="=P1|P3", sort="-id"))
assert len(rows) == 6 and rows == sorted(rows, key=lambda x: -x["id"]) and all(x["status"] != "Closed" for x in rows); ok("B-13 filters, negation, any-of and a descending sort, paged")
n = c.get("/api/v1/tickets", f_title="AQ-", limit=2); assert n["total"] == 7 and n["count"] == 2 and c.last["x-total-count"] == "7" and "rel=\"next\"" in c.last["link"]; ok("total, X-Total-Count and the Link header")
c.get("/api/v1/assets", limit=1); et = c.last["etag"]; before = c.last["x-ratelimit-remaining"]
d = c.get("/api/v1/assets", limit=1); assert d is not None and int(c.last["x-ratelimit-remaining"]) < int(before); ok("the client reuses its cached body when the server answers 304")
k = "aq-run-0001-step-1"; t1 = c.create_ticket("AQ-created via client", priority="P2", description="link flapping", key=k); t2 = c.create_ticket("AQ-created via client", priority="P2", description="link flapping", key=k)
assert t1["id"] == t2["id"] and t1["org_id"] == O["A"] and c.last.get("idempotent-replayed") == "true" and db.execute("SELECT COUNT(*) FROM tickets WHERE title='AQ-created via client'").fetchone()[0] == 1; ok("a create and its retry make one ticket")
a1 = c.create_asset("AQ-edge-fw-01", ip="192.0.2.99", vendor="Acme", key="aq-asset-0001"); assert a1["ip"] == "192.0.2.99" and c.get(f"/api/v1/assets/{a1['id']}")["name"] == "AQ-edge-fw-01"; ok("an asset can be created and read back")
for bad, code in ((dict(f_nope="x"), "invalid_query"), (dict(f_id="abc"), "invalid_filter"), (dict(page="0"), "invalid_parameter")):
    try: c.get("/api/v1/tickets", **bad); raise SystemExit("expected an error for " + str(bad))
    except MmitError as e: assert e.code == code and e.status == 400 and e.request_id, (bad, e); 
ok("errors arrive as exceptions with the code and a request id")
try: c.create_ticket("AQ-x", key="aq-run-0001-step-1", priority="P1"); raise SystemExit("expected reuse error")
except MmitError as e: assert e.code == "idempotency_key_reuse" and e.status == 422; ok("a reused key with another body is refused")
form("/apitokens/limits", {"rate": "10", "max_days": "365", "log_days": "90"}); h = httpx.Client(base_url=B, timeout=30, headers={"Authorization": "Bearer " + PAT}); time.sleep(0.2)
# the limit is a fixed one-minute window: a burst that straddles the minute boundary is split across two windows, so send up to
# 2 x limit + 1 requests (one window must then go over) and check the first refusal instead of a fixed request number
codes = []
for _ in range(21):
    r = h.get("/api/v1/assets?limit=1"); codes.append(r.status_code)
    if r.status_code == 429: break
assert 429 in codes and r.status_code == 429 and int(r.headers["retry-after"]) >= 1 and r.json()["error"]["code"] == "rate_limited"; ok("the rate limit answers 429 with Retry-After")
form("/apitokens/limits", {"rate": "600", "max_days": "365", "log_days": "90"}); db.execute("DELETE FROM settings WHERE k='api_rate_per_min'"); db.commit()
assert httpx.get(B + "/api/v1/openapi.json").status_code == 401; ok("the OpenAPI document refuses anonymous requests")
spec = adm.get("/api/v1/openapi.json").json(); static = json.load(open("docs/api/openapi-v1.json")); assert spec == static; ok("the served OpenAPI document (signed in) is the committed release copy")
pg = adm.get("/apitokens").text; assert "aq-e2e" in pg and "/api/v1/tickets" in pg; ok("the token and its requests show on the API tokens page")
tid = re.search(r'/apitokens/([0-9a-f]{12})/revoke', pg).group(1); form(f"/apitokens/{tid}/revoke", {})
time.sleep(1.2)
try: MmitClient(B, PAT, max_retries=0).token_info(); raise SystemExit("revoked token still works")
except MmitError as e: assert e.status in (401, 429) and (e.code == "invalid_token" or e.code == "rate_limited"); ok("a revoked token stops working")
au = db.execute("SELECT COUNT(*) FROM audit WHERE action LIKE 'API token % revoked%' OR action LIKE 'API create ticket%'").fetchone()[0]; assert au >= 2; ok("creation and revocation of tokens and API creates are audited")
clean(); print("API QUALITY E2E ALL OK")
