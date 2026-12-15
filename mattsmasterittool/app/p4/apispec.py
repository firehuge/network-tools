"""OpenAPI 3.1 for the MMIT integrator API, generated from the real FastAPI routes (B-36).

PUBLIC maps every documented (method, path) to its summary, scope and shape; INTERNAL lists every other /api or /oauth route with the reason it is not part of the
stable API. tests/test_api_contract.py fails when a route is in neither table, when a table row has no route, and when docs/api/openapi-v1.json is stale.
Regenerate the static copy with:  python -m app.p4.apispec --write"""
from __future__ import annotations
import copy, json, os, sys
from fastapi.routing import APIRoute
from .. import main as _main   # loads every module and route first (matters when this file is run as a script)
from . import tenancy as ten
from . import apiq

MACHINE = "machine endpoint with its own shared token (agents, collectors, device reports); not the integrator API"
UI = "browser JSON for MMIT's own pages (session sign-in, CSRF); not a stable integration surface"

def _L(id_, summary, scope, tag, cols, *, legacy=False, desc="", extra=()):
    return dict(id=id_, kind="list", summary=summary, scope=scope, tag=tag, cols=cols, legacy=legacy, desc=desc, extra=extra)
def _P(id_, summary, scope, tag, cols, desc=""): return dict(id=id_, kind="list_py", summary=summary, scope=scope, tag=tag, cols=cols, desc=desc)
def _I(id_, summary, scope, tag, cols, desc=""): return dict(id=id_, kind="item", summary=summary, scope=scope, tag=tag, cols=cols, desc=desc)
def _O(id_, summary, scope, tag, desc=""): return dict(id=id_, kind="object", summary=summary, scope=scope, tag=tag, desc=desc)

PUBLIC = {
    ("GET", "/api/v1/assets"): _L("listAssets", "List assets", "assets:read", "Assets", apiq.COLS_ASSETS, legacy=True),
    ("GET", "/api/v1/assets/{aid}"): _I("getAsset", "Get one asset", "assets:read", "Assets", apiq.COLS_ASSETS),
    ("POST", "/api/v1/assets"): dict(id="createAsset", kind="create", summary="Create an asset", scope="assets:write", tag="Assets", model="AssetIn", cols=apiq.COLS_ASSETS,
                                      desc="Creates an asset for the token's customer (or a customer below it). An asset with the same name in that customer is a 409. Requires Idempotency-Key."),
    ("GET", "/api/v1/findings"): _L("listFindings", "List findings", "findings:read", "Findings", apiq.COLS_FINDINGS, legacy=True, extra=("status",),
                                    desc="status is the older exact-match filter; f_status uses the list grammar."),
    ("GET", "/api/v1/systems"): _L("listSystems", "List RMF systems", "grc:read", "GRC", apiq.COLS_SYSTEMS, legacy=True),
    ("GET", "/api/v1/systems/{sid}/poam"): _O("getSystemPoam", "OSCAL POA&M for a system", "grc:read", "GRC", "An OSCAL plan-of-action-and-milestones document."),
    ("GET", "/api/v1/esign/verify"): _O("verifyEsign", "Verify the e-signature chain", "esign:read", "GRC"),
    ("GET", "/api/v1/changes"): _L("listChanges", "List changes with approvals", "changes:read", "Changes", apiq.COLS_CHANGES, extra=("since",), desc="Each change carries its approvals. since is the older filter for start >= date."),
    ("GET", "/api/v1/tickets"): _L("listTickets", "List tickets", "tickets:read", "Tickets", apiq.COLS_TICKETS, extra=("status",), desc="No notes or attachments. status is the older exact-match filter."),
    ("GET", "/api/v1/tickets/{tid}"): _I("getTicket", "Get one ticket", "tickets:read", "Tickets", apiq.COLS_TICKETS + [("description", "Description"), ("ticket_key", "Key")]),
    ("POST", "/api/v1/tickets"): dict(id="createTicket", kind="create", summary="Create a ticket", scope="tickets:write", tag="Tickets", model="TicketIn", cols=apiq.COLS_TICKETS,
                                       desc="Creates a ticket for the token's customer (or a customer below it) as the API client. Requires Idempotency-Key."),
    ("GET", "/api/v1/finance"): _O("getFinance", "Contracts and budgets", "finance:read", "Finance", "Object with contracts and budgets; bounded by the customer, not paged."),
    ("GET", "/api/v1/software"): _L("listSoftware", "Software inventory per device", "software:read", "Software", apiq.COLS_SOFTWARE),
    ("GET", "/api/v1/licenses"): _O("getLicenses", "License use per product", "licenses:read", "Software", "Items with installs and named users in this customer; bounded, not paged."),
    ("GET", "/api/v1/audit"): dict(id="listAudit", kind="keyset", summary="Audit log of this customer's people", scope="audit:read", tag="Audit", extra=("since", "until"),
                                    desc="Hash-chained audit entries by this customer's people and this API client. Pages with limit and after_id; since and until are dates."),
    ("GET", "/api/v1/vulns"): _P("listVulns", "Open CVEs with BOD 26-04 due dates", "vulns:read", "Vulnerabilities", apiq.COLS_VULNS),
    ("GET", "/api/v1/edge-eos"): _P("listEdgeEos", "BOD 26-02 end-of-support edge devices", "edge:read", "Vulnerabilities", apiq.COLS_EDGE),
    ("GET", "/api/v1/token"): dict(id="getToken", kind="whoami", summary="Describe the calling token", scope=None, tag="Auth", auth=True,
                                    desc="Any valid token. Shows the customer, scopes, expiry, allowed addresses and the rate limit."),
    ("GET", "/api/v1/openapi.json"): dict(id="getOpenapi", kind="public", summary="This document", scope=None, tag="Docs", auth=False),
    ("POST", "/oauth/token"): dict(id="issueToken", kind="oauth", summary="Exchange client credentials for a 1-hour bearer token", scope=None, tag="Auth", auth=False),
}

GUARD = "version guard: answers 404 unsupported_version (or not_found) with the error envelope; documents nothing"
_UI = lambda *p: {(m, x): UI for m, x in p}
_MC = lambda *p: {(m, x): MACHINE for m, x in p}
INTERNAL = {}
INTERNAL.update(_MC(("POST", "/api/agent/enroll"), ("POST", "/api/agent/ingest"), ("POST", "/api/agent/job-result"), ("GET", "/api/agent/script/{plat}"), ("GET", "/api/agent/script/{plat}/manifest"),
                    ("POST", "/api/snmp/ingest"), ("POST", "/api/backups/report"), ("POST", "/api/fim/report"), ("GET", "/api/fim/agent"), ("POST", "/api/oncall/trigger"), ("POST", "/api/topology/neighbors")))
INTERNAL.update(_UI(("GET", "/api/{name}"), ("GET", "/api/dcim/models"), ("GET", "/api/vulnscan/findings"), ("GET", "/api/flows/series"), ("GET", "/api/flows/top"), ("GET", "/api/fwrules/retrievals/{rid}"),
                    ("GET", "/api/sbom/summary"), ("GET", "/api/fim/events"), ("GET", "/api/assets/{aid}/interfaces"), ("GET", "/api/assets/{aid}/metrics"), ("GET", "/api/monitoring/thresholds"),
                    ("POST", "/api/monitoring/thresholds"), ("GET", "/api/monitoring/maintenance"), ("POST", "/api/monitoring/maintenance"), ("GET", "/api/views/list"), ("GET", "/api/alerts/routes"),
                    ("GET", "/api/licenses/position"), ("POST", "/api/ui/workspace"), ("GET", "/api/ui/pins"), ("POST", "/api/ui/pins"), ("GET", "/api/search/quick"), ("GET", "/api/activity/drawer"),
                    ("POST", "/api/activity/seen"), ("GET", "/api/audit/verify"), ("POST", "/api/audit/verify")))
INTERNAL.update({(m, "/api/v{ver:int}/{rest:path}"): GUARD for m in ("GET", "POST", "PUT", "PATCH", "DELETE")})

_TYPE = {"int": {"type": "integer"}, "num": {"type": "number"}, "money": {"type": "number"}, "bool": {"type": "boolean"}, "date": {"type": "string", "format": "date"},
         "datetime": {"type": "string"}, "enum": {"type": "string"}, "text": {"type": "string"}}
_ERR = {"400": ("BadRequest", "Malformed request or an unknown filter, sort or parameter (error.code invalid_query, invalid_filter, invalid_parameter, invalid_json)"),
        "401": ("Unauthorized", "Missing, invalid, expired or revoked token (error.code missing_token, invalid_token)"),
        "403": ("Forbidden", "Token lacks the scope, or the address is not allowed (error.code insufficient_scope, ip_not_allowed, org_not_allowed)"),
        "404": ("NotFound", "No such record in this token's customer"),
        "409": ("Conflict", "Conflict (already_exists, idempotency_in_progress)"),
        "422": ("Unprocessable", "Body failed validation (validation_error) or the Idempotency-Key was reused for a different request (idempotency_key_reuse)"),
        "429": ("RateLimited", "Rate limit exceeded; see Retry-After (error.code rate_limited)")}
_HDR = {"X-RateLimit-Limit": "Requests allowed per minute for this API client", "X-RateLimit-Remaining": "Requests left in this minute", "X-RateLimit-Reset": "Unix time the window resets",
        "X-API-Version": "API major version that answered", "X-Request-Id": "Request id; quote it when reporting a problem"}

def _props(cols):
    return {c[0]: dict(_TYPE.get(c[2] if len(c) > 2 else "text"), description=c[1]) for c in cols}

def _std_params(m):
    ps = []
    if m["kind"] in ("list", "keyset"):
        ps.append({"name": "limit", "in": "query", "schema": {"type": "integer", "minimum": 1, "maximum": apiq.MAX_PAGE, **({} if m.get("legacy") else {"default": 1000})},
                   "description": "Page size." + (" Omit to receive every row (v1 compatibility)." if m.get("legacy") else "")})
        ps.append({"name": "after_id", "in": "query", "schema": {"type": "integer", "minimum": 0}, "description": "Return rows with id greater than this (default order only). Use next_after_id from the previous page."})
    if m["kind"] == "list":
        ps.append({"name": "page", "in": "query", "schema": {"type": "integer", "minimum": 1}, "description": "1-based page; use with limit, required for a custom sort."})
    if m["kind"] == "list_py":
        ps.append({"name": "limit", "in": "query", "schema": {"type": "integer", "minimum": 1, "maximum": apiq.MAX_PAGE}, "description": "Page size. Omit to receive every row."})
        ps.append({"name": "page", "in": "query", "schema": {"type": "integer", "minimum": 1}, "description": "1-based page."})
    if m["kind"] in ("list", "list_py"):
        ps.append({"name": "q", "in": "query", "schema": {"type": "string"}, "description": 'Keywords across every column: words are ANDed, "quoted phrase", -word excludes.'})
        ps.append({"name": "sort", "in": "query", "schema": {"type": "string"}, "description": "Column, or -column for descending; up to 3, comma separated. Default id ascending."})
        for c in m["cols"]:
            t = c[2] if len(c) > 2 else "text"
            ps.append({"name": "f_" + c[0], "in": "query", "schema": {"type": "string"}, "description": f"Filter on {c[1]} ({t}). Grammar: abc contains, =abc equals, !=abc not equal, =a|b any of, ^abc starts, $abc ends"
                       + (", >n >=n <n <=n n..m ranges, :null :notnull" if t in ("int", "num", "money", "date", "datetime") else "") + (", :today :-7d :+30d relative dates" if t in ("date", "datetime") else "") + "."})
    return ps

def _resp(code):
    n, d = _ERR[code]; return {"$ref": "#/components/responses/" + n}

def _op(method, path, m, op):
    ps = [p for p in op.get("parameters", []) if p["name"] not in ("limit", "after_id", "page", "q", "sort")]
    for p in ps: p.pop("title", None); p.setdefault("schema", {}).pop("title", None)
    extra = {"status": "Exact match on status (older filter, kept for v1)", "since": "Only rows on or after this date (YYYY-MM-DD)", "until": "Only rows on or before this date (YYYY-MM-DD)"}
    have = {p["name"] for p in ps}
    for e in m.get("extra", ()):
        if e not in have: ps.append({"name": e, "in": "query", "schema": {"type": "string"}, "description": extra[e]})
    ps = [p for p in ps if not (m["kind"] != "keyset" and p["name"] in ("since", "until") and "since" not in m.get("extra", ()) and "until" not in m.get("extra", ()))]
    ps = [dict(p, schema={"type": "string"}, description=extra.get(p["name"], p.get("description", ""))) if p["name"] in extra and p["in"] == "query" else p for p in ps]
    ps += _std_params(m)
    hdr = {k: {"$ref": "#/components/headers/" + k} for k in ("X-RateLimit-Limit", "X-RateLimit-Remaining", "X-RateLimit-Reset", "X-API-Version", "X-Request-Id")}
    auth = m.get("auth", True) and m["kind"] not in ("public", "oauth")
    out = {"operationId": m["id"], "summary": m["summary"], "tags": [m["tag"]], "parameters": ps}
    if m.get("desc"): out["description"] = m["desc"]
    if auth: out["security"] = [{"oauth2": [m["scope"]] if m["scope"] else []}, {"bearer": []}]
    else: out["security"] = []
    k = m["kind"]; ok_hdr = dict(hdr, **({"ETag": {"$ref": "#/components/headers/ETag"}} if method == "GET" else {})) if auth else {"X-API-Version": hdr["X-API-Version"], "X-Request-Id": hdr["X-Request-Id"]}
    if k in ("list", "list_py", "keyset"):
        item = {"type": "object", "properties": _props(m["cols"])} if k != "keyset" else {"type": "object", "properties": {"id": {"type": "integer"}, "ts": {"type": "string"}, "who": {"type": "string"}, "action": {"type": "string"}, "prev_hash": {"type": "string"}, "hash": {"type": "string"}}}
        sch = {"type": "object", "required": ["items", "count"], "properties": {"items": {"type": "array", "items": item}, "count": {"type": "integer", "description": "Rows in this page"},
               "total": {"type": "integer", "description": "Rows matching the filters, all pages"}, "next_after_id": {"type": ["integer", "null"], "description": "Pass as after_id for the next page; null on the last page"},
               "next_page": {"type": ["integer", "null"], "description": "Pass as page for the next page; null on the last page"}}}
        out["responses"] = {"200": {"description": "A page of rows. The Link header (rel=next) carries the next page's URL.", "headers": dict(ok_hdr, **{"X-Total-Count": {"schema": {"type": "integer"}, "description": "Same as total"}, "Link": {"schema": {"type": "string"}, "description": "rel=next URL when more rows follow"}}), "content": {"application/json": {"schema": sch}}},
                            "304": {"description": "Not modified (If-None-Match matched ETag)"}}
    elif k == "item":
        out["responses"] = {"200": {"description": "The record", "headers": ok_hdr, "content": {"application/json": {"schema": {"type": "object", "properties": _props(m["cols"])}}}}, "304": {"description": "Not modified"}}
    elif k == "create":
        mod = {"TicketIn": apiq.TicketIn, "AssetIn": apiq.AssetIn}[m["model"]].model_json_schema()
        mod.pop("title", None)
        for v in mod.get("properties", {}).values(): v.pop("title", None)
        ps.append({"name": "Idempotency-Key", "in": "header", "required": True, "schema": {"type": "string", "minLength": 8, "maxLength": 128, "pattern": "^[A-Za-z0-9._:-]{8,128}$"},
                   "description": "Unique per create. Repeating the same request with the same key returns the first answer (Idempotent-Replayed: true) and creates nothing; keys last 24 hours."})
        out["requestBody"] = {"required": True, "content": {"application/json": {"schema": mod}}}
        out["responses"] = {"201": {"description": "Created. Location points at the new record.", "headers": dict(ok_hdr, Location={"schema": {"type": "string"}}, **{"Idempotent-Replayed": {"schema": {"type": "string", "enum": ["true", "false"]}, "description": "true when this is a stored answer for a repeated key"}}),
                                    "content": {"application/json": {"schema": {"type": "object", "properties": _props(m["cols"])}}}}}
    elif k == "whoami":
        out["responses"] = {"200": {"description": "Token details", "headers": ok_hdr, "content": {"application/json": {"schema": {"type": "object", "properties": {
            "kind": {"type": "string", "enum": ["oauth", "pat"]}, "name": {"type": ["string", "null"]}, "client_id": {"type": "string"}, "org_id": {"type": "integer"}, "scopes": {"type": "array", "items": {"type": "string"}},
            "expires_in": {"type": "integer", "description": "Seconds left"}, "allow_ips": {"type": "array", "items": {"type": "string"}}, "rate_limit_per_minute": {"type": "integer"}}}}}}}
    elif k == "oauth":
        out["requestBody"] = {"required": True, "content": {"application/x-www-form-urlencoded": {"schema": {"type": "object", "required": ["grant_type"], "properties": {
            "grant_type": {"type": "string", "enum": ["client_credentials"]}, "client_id": {"type": "string"}, "client_secret": {"type": "string"}, "scope": {"type": "string", "description": "Space separated; default is every scope of the client"}}}}}}
        out["description"] = "Client id and secret may also be sent as HTTP Basic. Errors keep the RFC 6749 body {\"error\": \"invalid_client\"}. For scripts, a personal access token (Authentication) avoids this step."
        out["responses"] = {"200": {"description": "Token", "headers": ok_hdr, "content": {"application/json": {"schema": {"type": "object", "properties": {"access_token": {"type": "string"}, "token_type": {"const": "Bearer"}, "expires_in": {"type": "integer"}, "scope": {"type": "string"}}}}}},
                            "400": {"description": "unsupported_grant_type or invalid_scope", "content": {"application/json": {"schema": {"$ref": "#/components/schemas/OAuthError"}}}},
                            "401": {"description": "invalid_client", "content": {"application/json": {"schema": {"$ref": "#/components/schemas/OAuthError"}}}},
                            "429": _resp("429")}
        return out
    else:
        out["responses"] = {"200": {"description": "OK", "headers": ok_hdr, "content": {"application/json": {"schema": {"type": "object"}}}}, **({"304": {"description": "Not modified"}} if method == "GET" else {})}
    codes = ["400", "401", "403", "429"] if auth else ["429"] if k == "oauth" else []
    if "{" in path or k == "object" and "{sid}" in path: codes.append("404")
    if k == "create": codes += ["409", "422"]
    for c in sorted(set(codes)): out["responses"][c] = _resp(c)
    return out

DESCRIPTION = """Integrator API for MMIT. Every request is limited to the customer (and the customers below it) that owns the token.

**Authentication.** Send `Authorization: Bearer <token>`. Get a token either from /oauth/token (client credentials, valid one hour) or as a personal access token created on the API tokens page (named, scoped, expiring, optional address allow-list; shown once). Tokens carry scopes; an endpoint needs the scope listed on it.

**Versioning.** The major version is in the URL (/api/v1). Inside v1 changes only add fields, endpoints, optional parameters and scopes. Removing or changing anything needs /api/v2; deprecated endpoints answer with Deprecation and Sunset headers for at least 6 months first. X-API-Version names the version that answered. See docs/api/README.md.

**Errors.** Every /api/v1 error has the status code, the older `detail` field and an `error` object with a stable code, a message, the status and a request_id (also in X-Request-Id). /oauth/token keeps the RFC 6749 body.

**Rate limits.** Per API client per minute. Every answer carries X-RateLimit-Limit, X-RateLimit-Remaining and X-RateLimit-Reset; a 429 adds Retry-After (seconds). Repeated failed sign-ins from one address are limited separately.

**Lists.** One envelope: items, count, total, next_after_id, next_page. Filter and sort with the same grammar as the web lists (q, f_<column>, sort). An unknown column or a filter the API cannot read is a 400, never ignored. Page with limit and after_id, or limit and page. Older clients that send no limit on assets, findings and systems still receive every row.

**Conditional requests.** Every GET returns an ETag; send it back as If-None-Match to get 304 with no body.

**Idempotency.** Create endpoints require an Idempotency-Key header. Repeating a request with the same key and body returns the first answer and creates nothing."""

_SPEC = [None]
def spec():
    if _SPEC[0] is None: _SPEC[0] = _build()
    return copy.deepcopy(_SPEC[0])

def _contexts():
    """Every real route, with include prefixes applied (newer FastAPI keeps included routers nested, older flattens them)."""
    from ..main import app
    from fastapi import routing
    if hasattr(routing, "iter_route_contexts"): return [c for c in routing.iter_route_contexts(app.routes) if isinstance(c.original_route, APIRoute)]
    return [r for r in app.routes if isinstance(r, APIRoute)]

def public_routes():
    out = {}
    for c in _contexts():
        path = c.path
        if not path or not (path.startswith("/api/") or path.startswith("/oauth/")): continue
        for m in (c.original_route.methods or set()) - {"HEAD", "OPTIONS"}: out[(m, path)] = c
    return out

def _build():
    from fastapi.openapi.utils import get_openapi
    routes = public_routes(); chosen = [r for k, r in routes.items() if k in PUBLIC]
    miss = [k for k in PUBLIC if k not in routes]
    if miss: raise KeyError(f"documented but not routed: {miss}")
    base = get_openapi(title="MMIT API", version=apiq.API_DOC_VERSION, openapi_version="3.1.0", description=DESCRIPTION, routes=chosen)
    paths = {}
    for p, ops in base["paths"].items():
        for method, op in ops.items():
            m = PUBLIC.get((method.upper(), p))
            if m: paths.setdefault(p, {})[method] = _op(method.upper(), p, m, op)
    scopes = dict(sorted(ten.SCOPES.items()))
    hdrs = {k: {"description": d, "schema": {"type": "string"}} for k, d in _HDR.items()}; hdrs["ETag"] = {"description": "Entity tag; send it as If-None-Match", "schema": {"type": "string"}}
    err_schema = {"type": "object", "required": ["detail", "error", "request_id"], "properties": {"detail": {"description": "Message (older field, kept for v1)"}, "request_id": {"type": "string"},
                  "error": {"type": "object", "required": ["code", "message", "status", "request_id"], "properties": {"code": {"type": "string", "description": "Stable machine-readable code"}, "message": {"type": "string"},
                            "status": {"type": "integer"}, "request_id": {"type": "string"}, "details": {"type": "array", "items": {"type": "object", "properties": {"loc": {"type": "array", "items": {}}, "msg": {"type": "string"}, "type": {"type": "string"}}}}}}}}
    resp = {n: {"description": d, "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Error"}}}} for n, d in _ERR.values()}
    resp["RateLimited"]["headers"] = {"Retry-After": {"description": "Seconds to wait", "schema": {"type": "integer"}}}
    return {"openapi": "3.1.0", "info": {"title": "MMIT API", "version": apiq.API_DOC_VERSION, "description": DESCRIPTION, "x-api-major-version": apiq.API_VERSION},
            "servers": [{"url": "/"}], "tags": [{"name": t} for t in sorted({m["tag"] for m in PUBLIC.values()})], "paths": dict(sorted(paths.items())),
            "components": {"securitySchemes": {"oauth2": {"type": "oauth2", "flows": {"clientCredentials": {"tokenUrl": "/oauth/token", "scopes": scopes}}},
                                               "bearer": {"type": "http", "scheme": "bearer", "description": "Personal access token (mmit_pat_...) from the API tokens page, or an OAuth access token"}},
                           "headers": hdrs, "responses": resp, "schemas": {"Error": err_schema, "OAuthError": {"type": "object", "properties": {"error": {"type": "string"}}}}}}

def dumps(s=None): return json.dumps(s or spec(), indent=2, sort_keys=True) + chr(10)

def check_routes():
    """Problems between the live routes and the two tables (empty list = contract holds)."""
    live = public_routes(); bad = []
    for k in sorted(live):
        if k in PUBLIC and k in INTERNAL: bad.append(f"{k} is in both PUBLIC and INTERNAL")
        elif k not in PUBLIC and k not in INTERNAL: bad.append(f"undocumented route {k[0]} {k[1]}: add it to PUBLIC (with scope and shape) or INTERNAL (with the reason)")
    for k in sorted(set(PUBLIC) | set(INTERNAL)):
        if k not in live: bad.append(f"stale entry {k[0]} {k[1]}: no such route")
    for k, m in PUBLIC.items():
        if m.get("scope") and m["scope"] not in ten.SCOPES: bad.append(f"{k} uses unknown scope {m['scope']}")
    return bad

if __name__ == "__main__":
    here = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))); dst = os.path.join(here, "docs", "api", "openapi-v1.json")
    if "--write" in sys.argv:
        os.makedirs(os.path.dirname(dst), exist_ok=True); open(dst, "w").write(dumps()); print("wrote", os.path.relpath(dst, here))
    else: sys.stdout.write(dumps())
