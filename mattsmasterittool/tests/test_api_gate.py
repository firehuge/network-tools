"""API gate (standing rule from 0.42): every /api/v1 route ships with its scope, its OpenAPI entry and its docs row, or the build fails.

Checks, against the real routes:
* every /api/v1 route is in apispec.PUBLIC (only the version guard may be INTERNAL);
* every authenticated route declares a scope that the server enforces (in tenancy.SCOPES), and the endpoint's own code calls
  authenticate / api_auth with exactly that scope literal (no other scope, no scope=None) - the one exception is GET /api/v1/token (any valid token);
* the committed docs/api/openapi-v1.json matches the routes and names the scope on every operation;
* docs/api/README.md has a row for every method + path and every scope, and its generated block is current;
* every collection pages (limit default 100, maximum 1000; checked in the document and at run time) and every answer has a field allow-list.
The same checker is run against a made-up route without a scope to prove the gate actually fails. Own temp DB, offline."""
import os, sys, tempfile, ast, inspect, json, textwrap, time
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT)
import app.main  # noqa: F401  (loads every module and route)
from app.p4 import apispec as S, tenancy as ten
def ok(m): print("PASS", m)

ANY_TOKEN = {("GET", "/api/v1/openapi.json"), ("GET", "/api/v1/token")}   # the document (also a signed-in session) and the calling token: any valid token
HR_SESSION_ROUTES = {
    ("GET", "/api/v1/compliance/hr-case-sla-hygiene-audit"),
    ("GET", "/api/v1/compliance/server-hr-activity-audit"),
    ("GET", "/api/v1/compliance/server-hr-case-open-it-ticket-linkage-audit"),
    ("GET", "/api/v1/compliance/server-hr-notes-audit"),
}
AUTH_FUNCS = {"authenticate", "api_auth"}

def scope_calls(fn):
    """Scope arguments of every authenticate()/api_auth() call in the endpoint's source ('<None>' / '<expr>' when not a string literal)."""
    tree = ast.parse(textwrap.dedent(inspect.getsource(fn))); out = []
    for n in ast.walk(tree):
        if isinstance(n, ast.Call):
            name = n.func.attr if isinstance(n.func, ast.Attribute) else getattr(n.func, "id", "")
            if name in AUTH_FUNCS:
                a = n.args[1] if len(n.args) > 1 else next((k.value for k in n.keywords if k.arg == "scope"), None)
                out.append(a.value if isinstance(a, ast.Constant) and isinstance(a.value, str) else ("<None>" if isinstance(a, ast.Constant) and a.value is None else "<expr>"))
    return out

def problems(routes, public, internal, scopes, spec_doc, readme):
    """routes: {(method, path): endpoint function}. Returns a list of problems (empty = the gate passes)."""
    bad = []
    for (m, p), fn in sorted(routes.items()):
        if not p.startswith("/api/v1"): continue
        if (m, p) in internal:
            if internal[(m, p)] != S.GUARD: bad.append(f"{m} {p}: /api/v1 routes are the integrator API and cannot be INTERNAL")
            continue
        e = public.get((m, p))
        if e is None: bad.append(f"{m} {p}: no apispec.PUBLIC entry (summary, scope, columns)"); continue
        authed = e.get("auth", True) and e["kind"] not in ("public", "oauth")
        if not authed: continue
        sc = e.get("scope"); calls = scope_calls(fn)
        if (m, p) in ANY_TOKEN:
            if calls != ["<None>"]: bad.append(f"{m} {p}: expected one authenticate(request, None) call, found {calls}")
        elif not sc:
            if not (e.get("hr_session") and (m, p) in HR_SESSION_ROUTES):
                bad.append(f"{m} {p}: no scope declared")
            else:
                op_hr = (spec_doc.get("paths", {}).get(p) or {}).get(m.lower()) or {}
                if op_hr.get("security") != [{"session": []}]:
                    bad.append(f"{m} {p}: HR session route must use only the session security scheme")
        else:
            if sc not in scopes: bad.append(f"{m} {p}: scope {sc} is not an enforced scope (tenancy.SCOPES)")
            if not calls: bad.append(f"{m} {p}: the endpoint never calls authenticate/api_auth")
            elif set(calls) != {sc}: bad.append(f"{m} {p}: documented scope {sc} but the code checks {sorted(set(calls))}")
        op = (spec_doc.get("paths", {}).get(p) or {}).get(m.lower())
        if not op: bad.append(f"{m} {p}: missing from docs/api/openapi-v1.json (python -m app.p4.apispec --write)")
        elif sc and sc not in json.dumps(op.get("security")): bad.append(f"{m} {p}: OpenAPI operation does not name scope {sc}")
        if f"\x60{m} {p}\x60" not in readme: bad.append(f"{m} {p}: no row in docs/api/README.md")
        # paging (ruling A5): every collection pages at 100 by default and 1000 at most; a non-paged answer must be one record or one listed document
        k = e["kind"]
        if k in S.PAGED:
            lim = next((x for x in ((op or {}).get("parameters") or []) if x.get("name") == "limit"), None)
            sch = (lim or {}).get("schema") or {}
            if not lim or sch.get("default") != 100 or sch.get("maximum") != 1000: bad.append(f"{m} {p}: list without paging (limit default 100, maximum 1000)")
        elif k not in S.SINGLE: bad.append(f"{m} {p}: unknown answer kind {k} (list kinds must page)")
        elif k == "object" and (m, p) not in S.SINGLE_OBJECTS: bad.append(f"{m} {p}: returns an object that is not a known single document; a collection must page")
        if (m, p) not in S.ALLOW: bad.append(f"{m} {p}: no field allow-list")
    for s_ in sorted(scopes):
        if f"\x60{s_}\x60" not in readme: bad.append(f"scope {s_}: not documented in docs/api/README.md")
        if not (scopes[s_] or "").strip(): bad.append(f"scope {s_}: no description")
    return bad

live = {k: r.endpoint for k, r in ((k, v.original_route if hasattr(v, "original_route") else v) for k, v in S.public_routes().items())}
static = json.load(open(os.path.join(ROOT, "docs", "api", "openapi-v1.json")))
readme = open(os.path.join(ROOT, "docs", "api", "README.md")).read()

bad = problems(live, S.PUBLIC, S.INTERNAL, ten.SCOPES, static, readme)
declared_hr = {(m, p) for (m, p), e in S.PUBLIC.items() if e.get("hr_session")}
if declared_hr != HR_SESSION_ROUTES:
    bad.append(f"HR session routes changed: {sorted(declared_hr ^ HR_SESSION_ROUTES)}")
assert not bad, "API gate:\n  " + "\n  ".join(bad)
n = sum(1 for (m, p) in live if p.startswith("/api/v1") and (m, p) in S.PUBLIC)
ok(f"all {n} /api/v1 routes declare an enforced scope, call authenticate with it, and have an OpenAPI entry and a README row")

assert static == S.spec(), "docs/api/openapi-v1.json is stale: python -m app.p4.apispec --write"; ok("the committed OpenAPI copy is current")
a, b = readme.index(S.DOC_START) + len(S.DOC_START), readme.index(S.DOC_END)
assert readme[a:b].strip() == S.endpoints_markdown().strip(), "docs/api/README.md scope/endpoint tables are stale: python -m app.p4.apispec --write"
ok("the README scope and endpoint tables are current")
listed = [ln.split("\x60")[1] for ln in readme[a:b].split("| Method and path")[0].splitlines() if ln.startswith("| \x60") and ":" in ln.split("\x60")[1] and " " not in ln.split("\x60")[1]]
assert listed == sorted(listed) and set(listed) == set(ten.SCOPES), listed; ok("scopes are listed alphabetically and the list is exactly the enforced set")
assert not S.check_routes(), S.check_routes(); ok("no route is undocumented and no table row is stale")

# the gate must fail on a feature that skipped the rule
def no_scope(request): return {"items": []}
def wrong_scope(request):
    from app.p4 import apiq; apiq.authenticate(request, "assets:read"); return {}
fake_pub = dict(S.PUBLIC); fake_pub[("GET", "/api/v1/widgets")] = dict(id="w", kind="list", summary="Widgets", scope="widgets:read", tag="X", cols=[])
fake_pub[("GET", "/api/v1/gadgets")] = dict(id="g", kind="list", summary="Gadgets", scope="tickets:read", tag="X", cols=[])
fake = {**live, ("GET", "/api/v1/widgets"): no_scope, ("GET", "/api/v1/gadgets"): wrong_scope, ("GET", "/api/v1/sprockets"): no_scope}
fb = problems(fake, fake_pub, S.INTERNAL, ten.SCOPES, static, readme)
assert any("widgets" in x and "not an enforced scope" in x for x in fb) and any("widgets" in x and "never calls authenticate" in x for x in fb), fb
assert any("gadgets" in x and "code checks ['assets:read']" in x for x in fb) and any("sprockets" in x and "no apispec.PUBLIC entry" in x for x in fb), fb
assert any("widgets" in x and "openapi" in x for x in fb) and any("widgets" in x and "README" in x for x in fb), fb
ok("the gate fails a route with no scope, an unknown scope, a mismatched scope, no spec entry or no docs row")

# the gate must fail on a list route without paging: an unpaged object, and a list whose limit has no default/maximum
def unpaged(request):
    from app.p4 import apiq; apiq.authenticate(request, "tickets:read"); return {"everything": []}
fake_pub = dict(S.PUBLIC); fake_pub[("GET", "/api/v1/everything")] = dict(id="e", kind="object", summary="Everything", scope="tickets:read", tag="X")
fake_spec = json.loads(json.dumps(static)); fake_spec["paths"]["/api/v1/everything"] = {"get": {"security": [{"oauth2": ["tickets:read"]}], "parameters": []}}
op = fake_spec["paths"]["/api/v1/tickets"]["get"]; op["parameters"] = [x for x in op["parameters"] if x["name"] != "limit"]
fb = problems({**live, ("GET", "/api/v1/everything"): unpaged}, fake_pub, S.INTERNAL, ten.SCOPES, fake_spec, readme + "\n| \x60GET /api/v1/everything\x60 |")
assert any("everything" in x and "not a known single document" in x for x in fb) and any("/api/v1/tickets" in x and "without paging" in x for x in fb), fb
ok("the gate fails a collection route without paging (an unpaged object, or a list whose limit lost its default and maximum)")

# and at run time: every paged GET answers 100 rows by default and at most 1000 (X-Page-Limit), with a key that has every scope
from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, hashpw, now
from app.p4 import apiq
with TestClient(app) as api:
    O = ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", ("Gate org", None, now()))
    allsc = " ".join(sorted(ten.SCOPES))
    ex("INSERT INTO api_clients(org_id,name,client_id,secret_hash,scopes,created_by,ts) VALUES(?,?,?,?,?,?,?)", (O, "gate", "mmit_gate", hashpw("x-gate-secret"), allsc, "gate", now()))
    tk = apiq.PAT_PREFIX + "gate-test-token-not-a-secret"
    ex("INSERT INTO api_tokens(token_hash,client_id,org_id,scopes,exp,kind,name,created_by,created,use_count,revoked) VALUES(?,?,?,?,?,?,?,?,?,0,0)",
       (apiq._hash(tk), "mmit_gate", O, allsc, time.time() + 3600, "pat", "gate", "gate", now()))
    paged = sorted(p for (m, p), e in S.PUBLIC.items() if m == "GET" and e["kind"] in S.PAGED and "{" not in p)
    for p in paged:
        r0 = api.get(p, headers={"Authorization": "Bearer " + tk}); r1 = api.get(p, params={"limit": "999999"}, headers={"Authorization": "Bearer " + tk})
        assert r0.status_code == 200 and r0.headers.get("x-page-limit") == "100", (p, r0.status_code, r0.headers.get("x-page-limit"), r0.text[:200])
        assert r1.status_code == 200 and r1.headers.get("x-page-limit") == "1000", (p, r1.status_code, r1.headers.get("x-page-limit"), r1.text[:300])
    ok(f"all {len(paged)} paged GET routes answer 100 rows by default and at most 1000 at run time")

# HR session routes: no token scope, and access is limited to a signed-in HR group member.
import hashlib, re
from fastapi.testclient import TestClient
from app.main import app
from app import db
from app.p4 import apiq

def _login(username, password):
    c = TestClient(app, raise_server_exceptions=False)
    page = c.get("/login").text
    m = re.search(r'name="csrf_token" value="([^"]+)"', page)
    c.post("/login", data={"username": username, "password": password, **({"csrf_token": m.group(1)} if m else {})})
    return c

PW = "Gate-Hr-Password-123!"
with db.conn() as c:
    oid = c.execute("SELECT id FROM orgs ORDER BY id LIMIT 1").fetchone()
    oid = oid[0] if oid else c.execute("INSERT INTO orgs(name,parent_id,ts) VALUES('Gate HR', NULL, datetime('now'))").lastrowid
    for un, groups in (("gate_hr", "HR"), ("gate_net", "Network"), ("gate_admin", "Admin")):
        c.execute("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)",
                  (un, db.hashpw(PW), un, un + "@example.invalid", groups, 1 if un == "gate_admin" else 0))
    c.execute("INSERT INTO api_clients(org_id,name,client_id,secret_hash,scopes,created_by) VALUES(?,?,?,?,?,?)",
              (oid, "gate hr", "gate-hr-client", "unused", "compliance:read", "gate_hr"))
    tokens = {}
    for name, scopes in (("compliance", "compliance:read"), ("broad", "compliance:read pii:read reports:read audit:read")):
        raw = "gate-hr-token-" + name
        tokens[name] = {"Authorization": "Bearer " + raw}
        c.execute("INSERT INTO api_tokens(token_hash,client_id,org_id,scopes,exp) VALUES(?,?,?,?,?)",
                  (hashlib.sha256(raw.encode()).hexdigest(), "gate-hr-client", oid, scopes, time.time() + 3600))

anon = TestClient(app, raise_server_exceptions=False)
hr_client = _login("gate_hr", PW)
net_client = _login("gate_net", PW)
admin_client = _login("gate_admin", PW)
for method, path in sorted(HR_SESSION_ROUTES):
    assert method == "GET"
    for label, headers in (("compliance:read", tokens["compliance"]), ("broad", tokens["broad"])):
        r = anon.get(path, headers=headers)
        assert r.status_code == 403, (path, label, r.status_code, r.text[:200])
    for label, client in (("network", net_client), ("admin", admin_client)):
        r = client.get(path)
        assert r.status_code in (403, 404), (path, label, r.status_code, r.text[:200])
    r = hr_client.get(path)
    assert r.status_code == 200, (path, "hr", r.status_code, r.text[:300])
ok("the four HR session routes refuse API tokens and signed-in non-HR users, and allow an HR group member")
print("API GATE ALL OK")
