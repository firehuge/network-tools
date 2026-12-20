"""Role-template authorization matrix + cross-tenant isolation (docs/ACCESS-MODEL.md). Synthetic data, isolated DB only.
For every role template: assign it through Admin -> Access & roles (CSRF), sign in, open every sidebar page and assert
200 exactly when the generated matrix (same rule as the sidebar) allows it, else 403 (hidden == forbidden).
Cross-tenant: customer A accounts cannot read customer B objects by id, list, search, export or API; MSP staff see only
assigned customers (scope 'all' sees every customer); customer-side accounts never see MSP-internal records. Usage: BASE."""
import os, re, sys, sqlite3, httpx
sys.path.insert(0, ".")
from tests.isolation import require_isolated; require_isolated()
from app.db import hashpw
B = sys.argv[1].rstrip("/")
db = sqlite3.connect(os.environ["E2E_DB"]); db.row_factory = sqlite3.Row
def ok(m): print("PASS", m)
def tok(c, path="/settings/access"):
    m = re.search(r'name="csrf_token" value="([^"]+)"', c.get(path).text); return m.group(1) if m else ""
def S(n, p):
    c = httpx.Client(base_url=B, follow_redirects=False, timeout=60, headers={"Accept": "text/html"}); c.get("/login")
    r = c.post("/login", data={"username": n, "password": p}); assert r.status_code in (302, 303) and "/login" not in r.headers.get("location", ""), (n, r.status_code)
    return c
pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1)
adm = S("admin", pw)
for n in ("RB Cust A", "RB Cust B"): db.execute("INSERT OR IGNORE INTO orgs(name, ts) VALUES(?, datetime('now'))", (n,))
db.commit()
A = db.execute("SELECT id FROM orgs WHERE name='RB Cust A'").fetchone()[0]; Bo = db.execute("SELECT id FROM orgs WHERE name='RB Cust B'").fetchone()[0]
P = "Rbac-Matrix-Pass-91!"
from app.p4.rbac import TEMPLATES
users = {}
for k, *_ in TEMPLATES:
    un = "rb_" + k
    db.execute("DELETE FROM users WHERE username=?", (un,)); db.execute("DELETE FROM rbac_assign WHERE username=?", (un,))
    db.execute("INSERT INTO users(username,pw_hash,name,email,groups,active) VALUES(?,?,?,?,'',1)", (un, hashpw(P), un, un + "@e2e.local"))
    users[k] = un
db.commit()
t = tok(adm)
for k, un in users.items():
    r = adm.post("/settings/access/assign", data={"csrf_token": t, "username": un, "template": k, "org_ids": [str(A)]})
    assert r.status_code in (302, 303), (k, r.status_code, r.text[:200])
ok(f"{len(users)} role templates assigned through Access & roles (CSRF form)")
# CSRF: global CSRFMiddleware (tests/isolation auto-injects the token into httpx; e2e_csrf_smoke + test_api_csrf cover rejection)
r = adm.post("/settings/access/assign", data={"csrf_token": t, "username": users["customer_user"], "template": "customer_user", "org_ids": [str(A), str(Bo)]})
assert r.status_code == 400; ok("customer-side template refuses more than one customer")
r = adm.post("/settings/access/assign", data={"csrf_token": t, "username": users["customer_admin"], "template": "customer_admin", "scope": "all", "org_ids": [str(A)]})
assert r.status_code == 400; ok("customer-side template refuses scope 'all'")
# MSP NOC with scope 'all' (positive control for cross-customer visibility)
db.execute("DELETE FROM users WHERE username='rb_noc_all'"); db.execute("DELETE FROM rbac_assign WHERE username='rb_noc_all'")
db.execute("INSERT INTO users(username,pw_hash,name,email,groups,active) VALUES('rb_noc_all',?,'noc all','na@e2e.local','',1)", (hashpw(P),)); db.commit()
assert adm.post("/settings/access/assign", data={"csrf_token": t, "username": "rb_noc_all", "template": "msp_noc", "scope": "all"}).status_code in (302, 303)
assert db.execute("SELECT COUNT(*) FROM org_members WHERE username='rb_noc_all'").fetchone()[0] == 0
row = db.execute("SELECT groups, COALESCE(platform_admin,0) pa FROM users WHERE username=?", (users["msp_super_admin"],)).fetchone()
assert row["pa"] == 1; assert db.execute("SELECT COALESCE(platform_admin,0) FROM users WHERE username=?", (users["msp_noc"],)).fetchone()[0] == 0
ok("Super Admin template sets platform_admin; other templates never do")

# ---- section matrix: 200 exactly when allowed, else 403
from app.p4 import rbac
rows, mx = rbac.matrix()
SKIP = {"/logs", "/ai/runs"}  # /logs heavy (covered by e2e_nav); /ai/runs intentionally 404 when optional AI module is off
bad = []
for k, un in users.items():
    c = S(un, P); c.follow_redirects = True
    for _sec, h, _l, _g in rows:
        if h in SKIP: continue
        allow = mx[k][h]
        if h.startswith(("/settings", "/setup", "/orgs", "/diagnostics", "/itsm/sla", "/cmdb/sync", "/netcfg/exports", "/apidocs")) and h not in rbac.SELF_SERVICE and k != "msp_super_admin": allow = False
        s = c.get(h).status_code
        if allow and s != 200: bad.append((k, h, s, "expected 200"))
        if not allow and s not in (401, 403): bad.append((k, h, s, "expected 403"))
print("matrix mismatches:", len(bad)); [print("   ", b) for b in bad[:40]]
assert not bad, bad[:10]
ok(f"section matrix: {len(users)} templates x {len(rows)} sidebar pages, visible == opens, hidden == 403")
c = S(users["customer_admin"], P)
assert c.post("/settings/access/assign", data={"csrf_token": tok(c, "/tickets"), "username": users["customer_admin"], "template": "msp_super_admin"}).status_code == 403
ok("a customer admin cannot reach Access & roles or self-promote")

# ---- cross-tenant isolation (synthetic markers)
def ins(table, **kw):
    cur = db.execute(f"INSERT INTO {table}({','.join(kw)}) VALUES({','.join('?'*len(kw))})", list(kw.values())); db.commit(); return cur.lastrowid
aB = ins("assets", name="RBXB-asset-secret", org_id=Bo, type="Server")
aA = ins("assets", name="RBXA-asset-own", org_id=A, type="Server")
tB = ins("tickets", title="RBXB-ticket-secret", org_id=Bo, status="Open", requester="someone_b")
pI = None
try: pI = ins("people", full_name="RBXI-internal-person", org_id=None)
except Exception as e: print("NOTE people table:", e)
cI = None
try: cI = ins("cmp_poam", poam_key="RBXI-1", title="RBXI-internal-poam", status="Open", org_id=None)
except Exception as e: print("NOTE cmp_poam:", e)
PROBE = ["/assets", f"/assets/{aB}", "/tickets", f"/tickets/{tB}", "/api/search/quick?q=asset-secret", "/search?q=asset-secret", "/api/search/quick?q=ticket-secret", "/export/assets", "/api/assets"]
for k in ("customer_admin", "customer_auditor", "customer_user", "msp_noc", "msp_service_desk", "msp_compliance", "msp_business", "msp_readonly", "msp_hr"):
    c = S(users[k], P); c.follow_redirects = True
    for p in PROBE:
        r = c.get(p)
        assert "RBXB" not in r.text, (k, p, r.status_code)
        assert r.status_code not in (500,), (k, p)
ok("customer A accounts and MSP staff assigned only to A never see customer B's asset/ticket by id, list, search, export or API")
c = S("rb_noc_all", P); c.follow_redirects = True
assert "RBXB-asset-secret" in c.get("/assets").text and c.get(f"/assets/{aB}").status_code == 200
ok("MSP NOC with scope 'all' sees every customer (including B) without per-customer membership")
c = S(users["msp_noc"], P); c.follow_redirects = True
assert "RBXA-asset-own" in c.get("/assets").text; ok("assigned MSP staff see their assigned customer's records")
if cI:
    for k in ("customer_admin", "customer_auditor"):
        c = S(users[k], P); c.follow_redirects = True
        for p in ("/compliance/poam", "/compliance/poam/export.csv", f"/compliance/poam/{cI}", "/people", "/people.csv"):
            assert "RBXI" not in c.get(p).text, (k, p)
    c = S(users["msp_compliance"], P); c.follow_redirects = True
    assert "RBXI-internal-poam" in c.get("/compliance/poam").text
    ok("MSP-internal (no customer) POA&M / people rows: visible to MSP staff, never to customer-side accounts")
# API client confined to its customer
r = adm.post("/orgs/clients/new", data={"csrf_token": tok(adm, "/orgs"), "name": "rb-api-a", "org_id": str(A), "scopes_all": "assets:read"})
m = re.search(r'<code>(mmit_[^<]+|[A-Za-z0-9_\-]{16,})</code>', r.text or "")
cl = db.execute("SELECT client_id FROM api_clients WHERE name='rb-api-a'").fetchone()
sec_m = re.search(r'id="secret">([^<]+)<', adm.get("/orgs").text) if not r.text else re.search(r'id="secret">([^<]+)<', r.text)
if cl and sec_m:
    tk = httpx.post(B + "/oauth/token", data={"grant_type": "client_credentials", "client_id": cl[0], "client_secret": sec_m.group(1)}).json().get("access_token")
    j = httpx.get(B + "/api/v1/assets", headers={"Authorization": f"Bearer {tk}"}).text
    assert "RBXB" not in j and "RBXA" in j, j[:300]; ok("API client of customer A reads A's assets only")
else: print("NOTE API client secret not captured; API isolation covered by e2e_apiread")
print("ALL rbac matrix OK")
