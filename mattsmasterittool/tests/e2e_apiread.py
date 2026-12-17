"""Read API scopes (changes, tickets, finance, software, audit, vulns, edge-eos): scope required, tenant subtree only, paging,
each read audited, OpenAPI lists them, no credentials in output. Fixtures AR-* / ar_*. Usage: BASE."""
import os, re, sys, sqlite3, httpx
sys.path.insert(0, ".")
from tests.isolation import require_isolated; require_isolated()
B = sys.argv[1]; pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1)
db = sqlite3.connect(os.environ["E2E_DB"], timeout=10); db.row_factory = sqlite3.Row
def ok(m): print("PASS", m)
adm = httpx.Client(base_url=B, follow_redirects=True, timeout=60, headers={"Origin": B}); adm.post("/login", data={"username": "admin", "password": pw})
def clean():
    db.execute("DELETE FROM api_tokens WHERE client_id IN (SELECT client_id FROM api_clients WHERE name LIKE 'ar-%')"); db.execute("DELETE FROM api_clients WHERE name LIKE 'ar-%'")
    for t in ("changes", "tickets", "contracts"): db.execute(f"DELETE FROM {t} WHERE {'name' if t == 'contracts' else 'title'} LIKE 'AR-%'")
    db.execute("DELETE FROM sam_inventory WHERE software LIKE 'AR-%'"); db.execute("DELETE FROM budgets WHERE category LIKE 'AR-%'")
    db.execute("DELETE FROM org_members WHERE username LIKE 'ar_%'"); db.execute("DELETE FROM users WHERE username LIKE 'ar_%'")
    db.execute("DELETE FROM assets WHERE name LIKE 'AR-%'"); db.execute("DELETE FROM orgs WHERE name LIKE 'AR %'"); db.commit()
clean()
for n in ("A", "B"): adm.post("/orgs/new", data={"name": f"AR {n}"})
O = {n: db.execute("SELECT id FROM orgs WHERE name=?", (f"AR {n}",)).fetchone()[0] for n in ("A", "B")}
for n in ("A", "B"):
    a = db.execute("INSERT INTO assets(name,type,org_id,snmp_community) VALUES(?,?,?,?)", (f"AR-{n}-SRV", "Server", O[n], "arsecretcomm")).lastrowid
    for i in range(3): db.execute("INSERT INTO changes(title,change_type,risk,requester,start,end,status,org_id) VALUES(?,?,?,?,?,?,?,?)", (f"AR-{n}-chg{i}", "Normal", "Low", "admin", f"2026-11-0{i+1} 10:00", f"2026-11-0{i+1} 11:00", "Completed", O[n]))
    db.execute("INSERT INTO tickets(title,requester,status,priority,org_id,created) VALUES(?,?,?,?,?,?)", (f"AR-{n}-tkt", "admin", "Open", "P3", O[n], "2026-11-01 09:00:00"))
    db.execute("INSERT INTO contracts(name,vendor,cost,org_id) VALUES(?,?,?,?)", (f"AR-{n}-contract", "Acme", 100, O[n]))
    db.execute("INSERT INTO budgets(fy,category,amount,org_id) VALUES(?,?,?,?)", (2027, f"AR-{n}-cat", 1000, O[n]))
    db.execute("INSERT INTO sam_inventory(source,host,asset_id,software,version,seen) VALUES('e2e','h',?,?,'1.0','2026-11-01')", (a, f"AR-{n}-sw"))
db.commit()
adm.post("/users/save", data={"username": "ar_net", "password": "Ar-Api-Pass-31!", "name": "ar", "email": "ar@e2e.local", "groups": "Network"})
adm.post(f"/orgs/{O['A']}/member", data={"username": "ar_net", "role": "operator"})
db.execute("INSERT INTO audit(ts,who,action) VALUES('2026-11-02 08:00:00','ar_net','AR marker A')"); db.commit()
ALL = "licenses:read changes:read tickets:read finance:read software:read audit:read vulns:read edge:read pii:read"  # pii:read: the audit check reads "who" (personal details are hidden without it since 0.42)
r = adm.post("/orgs/clients/new", data={"name": "ar-a", "org_id": str(O["A"]), "scopes_all": ALL})
sec = re.search(r'<code id="secret">([^<]+)</code>', r.text).group(1); cid = db.execute("SELECT client_id FROM api_clients WHERE name='ar-a'").fetchone()[0]
assert set(db.execute("SELECT scopes FROM api_clients WHERE client_id=?", (cid,)).fetchone()[0].split()) == set(ALL.split()); ok("new scopes can be granted to an API client")
h = httpx.Client(base_url=B, timeout=30)
tok = lambda sc=None: h.post("/oauth/token", auth=(cid, sec), data={"grant_type": "client_credentials", **({"scope": sc} if sc else {})}).json()["access_token"]
T = {"Authorization": "Bearer " + tok()}
j = h.get("/api/v1/changes", headers=T).json(); t = [x["title"] for x in j["items"]]
assert "AR-A-chg0" in t and not any(x.startswith("AR-B") for x in t) and all("approvals" in x for x in j["items"]); ok("changes: own customer only, with approvals")
j = h.get("/api/v1/changes?limit=2", headers=T).json(); assert j["count"] == 2 and j["next_after_id"]
j2 = h.get(f"/api/v1/changes?limit=2&after_id={j['next_after_id']}", headers=T).json(); assert j2["items"][0]["id"] > j["next_after_id"]; ok("paging with limit/after_id")
assert [x["title"] for x in h.get("/api/v1/tickets", headers=T).json()["items"]] == ["AR-A-tkt"]; ok("tickets scoped")
f = h.get("/api/v1/finance", headers=T).json(); assert [c["name"] for c in f["contracts"]] == ["AR-A-contract"] and [b["category"] for b in f["budgets"]] == ["AR-A-cat"]; ok("finance scoped")
assert [x["software"] for x in h.get("/api/v1/software", headers=T).json()["items"]] == ["AR-A-sw"]; ok("software scoped")
db.execute("DELETE FROM sam_products WHERE name='AR-Prod'"); db.execute("INSERT INTO sam_products(name,publisher,match_re,metric) VALUES('AR-Prod','e2e','^AR-.-sw$','device')"); db.commit()
li = [x for x in h.get("/api/v1/licenses", headers=T).json()["items"] if x["product"] == "AR-Prod"]
assert li and li[0]["installs"] == 1 and li[0]["devices"] == 1 and "qty" not in li[0]; db.execute("DELETE FROM sam_products WHERE name='AR-Prod'"); db.commit(); ok("licenses: this customer's installs only, no shared pool numbers")
au = h.get("/api/v1/audit?since=2026-11-01", headers=T).json()["items"]
assert any(x["action"] == "AR marker A" for x in au) and all(x["who"] in ("ar_net", f"api:{cid}") for x in au) and all("hash" in x for x in au); ok("audit: only this customer's people (+ the client itself), with hash fields")
assert h.get("/api/v1/vulns", headers=T).status_code == 200 and h.get("/api/v1/edge-eos", headers=T).status_code == 200; ok("vulns and edge-eos endpoints")
blob = "".join(h.get(p, headers=T).text for p in ("/api/v1/changes", "/api/v1/tickets", "/api/v1/software", "/api/v1/edge-eos"))
assert "arsecretcomm" not in blob and "AR-B" not in blob; ok("no credentials, nothing from the other customer")
T2 = {"Authorization": "Bearer " + tok("tickets:read")}
assert h.get("/api/v1/changes", headers=T2).status_code == 403 and h.get("/api/v1/audit", headers=T2).status_code == 403; ok("token without the scope gets 403")
assert h.get("/api/v1/changes").status_code == 401; ok("no token -> 401")
assert db.execute("SELECT COUNT(*) FROM audit WHERE who=? AND action LIKE 'API read %'", (f"api:{cid}",)).fetchone()[0] >= 5; ok("every API read is audited")
spec = h.get("/api/v1/openapi.json", headers=T).json(); assert {"/api/v1/changes", "/api/v1/audit", "/api/v1/finance"} <= set(spec["paths"]) and "audit:read" in spec["components"]["securitySchemes"]["oauth2"]["flows"]["clientCredentials"]["scopes"]; ok("OpenAPI lists new paths and scopes")
clean(); print("API READ SCOPES ALL OK")
