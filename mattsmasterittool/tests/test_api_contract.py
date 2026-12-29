"""B-36 contract test: every /api and /oauth route is either documented in the API (apispec.PUBLIC) or listed as internal with a reason (apispec.INTERNAL);
nothing documented has lost its route; the committed docs/api/openapi-v1.json is the one the code generates; the document is complete for an integrator (scope,
errors, paging and filter parameters, idempotency header on creates); the examples are valid and use only documentation addresses. Fails on any undocumented route."""
import os, sys, tempfile, json, re
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT)
import app.main as M
from app.p4 import apispec as S, apiq, tenancy as ten
def ok(m): print("PASS", m)

assert S.check_routes() == [], S.check_routes(); ok("every /api and /oauth route is documented or listed as internal, and no table row is stale")
n_pub, n_int = len(S.PUBLIC), len(S.INTERNAL); assert n_pub >= 20 and n_int >= 30; ok(f"{n_pub} documented and {n_int} internal routes")
assert all(v and len(v) > 20 for v in S.INTERNAL.values()); ok("every internal route carries a reason")

# the test must be able to fail: add routes the tables do not know and watch the check name them
from fastapi import APIRouter
rt = APIRouter()
@rt.get("/api/v1/zz-undocumented")
def _a(): return {}
@rt.post("/api/zz-internal-looking")
def _b(): return {}
@rt.get("/oauth/zz")
def _c(): return {}
M.app.include_router(rt)
S._SPEC[0] = None
bad = S.check_routes(); assert sum("undocumented route" in b for b in bad) == 3 and any("/api/v1/zz-undocumented" in b for b in bad) and any("/api/zz-internal-looking" in b for b in bad) and any("/oauth/zz" in b for b in bad); ok("a new undocumented /api/v1, /api or /oauth route is reported")
for r in [r for r in M.app.routes if type(r).__name__ == "_IncludedRouter" and r.original_router is rt]: M.app.routes.remove(r)
M.app.router.routes[:] = [r for r in M.app.router.routes if getattr(r, "original_router", None) is not rt]
try: M.app.router._clear_effective_cache()
except Exception: pass
S._SPEC[0] = None; assert S.check_routes() == [], S.check_routes(); ok("and passes again once it is removed")
S.PUBLIC[("GET", "/api/v1/ghost")] = dict(id="ghost", kind="object", summary="x", scope="assets:read", tag="X")
try: assert any("stale entry" in b for b in S.check_routes())
finally: del S.PUBLIC[("GET", "/api/v1/ghost")]
ok("a documented route that no longer exists is reported")

# the committed document is current
gen = S.dumps(); path = os.path.join(ROOT, "docs", "api", "openapi-v1.json")
assert os.path.exists(path), "run: python -m app.p4.apispec --write"
assert open(path).read() == gen, "docs/api/openapi-v1.json is stale: run  python -m app.p4.apispec --write"; ok("docs/api/openapi-v1.json equals what the code generates")
assert S.dumps() == gen; ok("generation is deterministic")

s = json.loads(gen); ids = []

# the documented error envelope
_sch = s["components"]["schemas"]
assert "ErrorEnvelope" in _sch and "ErrorDetail" in _sch, "openapi-v1.json must define ErrorEnvelope and ErrorDetail"
assert {"detail", "error", "request_id"} <= set(_sch["ErrorEnvelope"]["required"]) and {"code", "message", "status", "request_id"} <= set(_sch["ErrorDetail"]["required"]); ok("ErrorEnvelope (detail + error + request_id) and ErrorDetail (code, message, status, request_id) are documented")
def _resolve(rr):
    ref = rr.get("$ref", "")
    return s["components"]["responses"][ref.rsplit("/", 1)[1]] if ref.startswith("#/components/responses/") else rr
_bad = [f"{m.upper()} {p} {c}" for p, ops in s["paths"].items() for m, o in ops.items() if p != "/oauth/token" for c, rr in o["responses"].items()
        if c.startswith(("4", "5")) and _resolve(rr).get("content", {}).get("application/json", {}).get("schema", {}).get("$ref") != "#/components/schemas/ErrorEnvelope"]
assert not _bad, "error responses not using ErrorEnvelope: " + ", ".join(_bad); ok("every documented /api/v1 error response uses the ErrorEnvelope schema")
assert {"X-API-Version", "X-Request-Id"} <= set(s["components"]["headers"]); ok("X-API-Version and X-Request-Id are documented response headers")
for p, ops in s["paths"].items():
    for m, o in ops.items():
        ids.append(o["operationId"]); assert o["summary"] and o["tags"] and "responses" in o and "security" in o, (m, p)
        auth = bool(o["security"])
        if auth:
            assert {"400", "401", "403", "429"} <= set(o["responses"]), (m, p)
            assert any(h in o["responses"].get("200", o["responses"].get("201", {})).get("headers", {}) for h in ("X-RateLimit-Limit",)), (m, p)
            hr_session_paths = {
                "/api/v1/compliance/hr-case-sla-hygiene-audit",
                "/api/v1/compliance/server-hr-case-open-it-ticket-linkage-audit",
                "/api/v1/compliance/server-hr-activity-audit",
                "/api/v1/compliance/server-hr-notes-audit",
            }
            if p in hr_session_paths:
                assert m == "get" and o["security"] == [{"session": []}], (m, p)
                scheme = s["components"]["securitySchemes"]["session"]
                assert scheme["type"] == "apiKey" and scheme["in"] == "cookie" and scheme["name"] == "session"
                sc = []
            else:
                sc = o["security"][0]["oauth2"]
            assert all(x in s["components"]["securitySchemes"]["oauth2"]["flows"]["clientCredentials"]["scopes"] for x in sc), (m, p)
        if m == "get" and auth and "200" in o["responses"] and "application/json" in o["responses"]["200"].get("content", {}) and "properties" in o["responses"]["200"]["content"]["application/json"]["schema"] and "items" in o["responses"]["200"]["content"]["application/json"]["schema"]["properties"] and "{" not in p:
            names = {x["name"] for x in o["parameters"]}
            if p != "/api/v1/audit": assert {"limit", "q" if "page" in names else "limit"} <= names, p
        if m == "post" and p != "/oauth/token": assert any(x["name"] == "Idempotency-Key" and x["required"] for x in o["parameters"]) and {"409", "422"} & set(o["responses"]), p
assert len(ids) == len(set(ids)); ok("every operation has an id, summary, tag, security, the standard error responses and rate-limit headers; creates require Idempotency-Key")
for p in ("/api/v1/tickets", "/api/v1/assets", "/api/v1/changes", "/api/v1/findings", "/api/v1/systems", "/api/v1/software", "/api/v1/vulns", "/api/v1/edge-eos"):
    ps = {x["name"] for x in s["paths"][p]["get"]["parameters"]}; assert {"q", "sort", "limit"} <= ps and any(n.startswith("f_") for n in ps), p
assert "f_priority" in {x["name"] for x in s["paths"]["/api/v1/tickets"]["get"]["parameters"]}; ok("every list documents the B-13 parameters and its filter columns")
for sc in ("assets:read", "tickets:read", "tickets:write", "assets:write", "audit:read"): assert sc in s["components"]["securitySchemes"]["oauth2"]["flows"]["clientCredentials"]["scopes"]
assert set(ten.SCOPES) == set(s["components"]["securitySchemes"]["oauth2"]["flows"]["clientCredentials"]["scopes"]); ok("the scope list in the document is the scope list the server enforces")
assert s["info"]["version"] == apiq.API_DOC_VERSION and s["info"]["x-api-major-version"] == "1"; ok("document and API major versions are stated")

# scope claimed by the document is the scope the code enforces: static check of the route source
import inspect
for (meth, path), m in S.PUBLIC.items():
    if m.get("scope") is None: continue
    ctx = S.public_routes()[(meth, path)]; src = inspect.getsource(ctx.original_route.endpoint)
    assert (f'"{m["scope"]}"' in src), f"{meth} {path}: endpoint source does not mention scope {m['scope']}"
for p in hr_session_paths:
    src = inspect.getsource(S.public_routes()[("GET", p)].original_route.endpoint)
    assert "_audit_user(request)" in src, p
ok("each documented scope appears in its endpoint's own source (document and enforcement agree)")

# examples
ex = os.path.join(ROOT, "docs", "api", "examples"); import py_compile; py_compile.compile(os.path.join(ex, "mmit_client.py"), doraise=True)
blob = "".join(open(os.path.join(ex, f)).read() for f in os.listdir(ex) if f.endswith((".py", ".sh"))) + open(os.path.join(ROOT, "docs", "api", "README.md")).read() + gen
assert not re.search(r"\b(?:10\.\d+\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+|192\.168\.\d+\.\d+)\b", blob) and "/workspace" not in blob; ok("examples and docs use documentation addresses only, no private ranges or local paths")
# B-87: API v1 contract stability freeze (tests/snapshots/api_v1_contract.json)
sys.path.insert(0, os.path.join(ROOT, "tests"))
import copy, api_contract_snapshot as ACS
if "--update-snapshot" in sys.argv or os.environ.get("MMIT_UPDATE_API_SNAPSHOT") == "1":
    ACS.write(ACS.current()); print("NOTE API v1 contract snapshot updated deliberately")
assert os.path.exists(ACS.SNAPSHOT), "tests/snapshots/api_v1_contract.json missing: run python tests/api_contract_snapshot.py --update-snapshot"
locked = ACS.load(); cur_contract = ACS.build(s)
assert ACS.dumps(ACS.current()) == ACS.dumps(cur_contract); ok("contract snapshot generation is deterministic")
breaking, additive = ACS.compare(locked, cur_contract)
assert not breaking, "API v1 breaking contract changes (deliberate versioned additions only: --update-snapshot): " + "; ".join(breaking)
ok(f"API v1 stability gate: {locked['route_count']} locked operations on {locked['path_count']} /api/v1 paths unchanged or additive only ({len(additive)} additions since the baseline)")

def _mutated(mut):
    m = copy.deepcopy(cur_contract); mut(m); return ACS.compare(locked, m)
def _drop_route(m):
    del m["routes"]["GET /api/v1/assets"]
def _rename_route(m):
    m["routes"]["GET /api/v1/asset-list"] = m["routes"].pop("GET /api/v1/assets")
def _scope(m):
    m["routes"]["GET /api/v1/tickets"]["scopes"] = ["assets:read"]
def _limit(m):
    r = m["routes"]["GET /api/v1/assets"]; del r["parameters"]["query:limit"]; r["pagination"].remove("limit")
def _field(m):
    r = m["routes"]["GET /api/v1/assets/{aid}"]["responses"]["200"]; r["hostname_v2"] = r.pop("hostname")
for name, mut in (("deleted route", _drop_route), ("renamed route", _rename_route), ("changed scope", _scope), ("lost limit pagination", _limit), ("renamed response field", _field)):
    b = _mutated(mut)[0]; assert b, name; ok(f"stability gate catches a {name}: {b[0]}")
def _add(m):
    m["routes"]["GET /api/v1/zz-additive"] = copy.deepcopy(m["routes"]["GET /api/v1/assets"])
    m["routes"]["GET /api/v1/assets"]["responses"]["200"]["items[].zz_new_optional"] = "string"
    m["routes"]["GET /api/v1/assets"]["parameters"]["query:zz_optional"] = {"required": False}
b, a = _mutated(_add)
assert not b and len(a) >= 3, (b, a); ok("stability gate passes purely additive routes, optional parameters and response fields")
print("ALL PASS")
