"""API quality (B-36): one place for what makes the integrator API safe to automate against.

* Errors: every /api/v1 failure keeps the old {"detail": ...} body and gains {"error": {code, message, status, request_id, details?}, "request_id"}.
  /oauth/token keeps its RFC 6749 body ({"error": "invalid_client"}).
* Rate limits per API client (fixed one-minute window) with X-RateLimit-* headers and Retry-After on 429; failed sign-ins per address are limited too.
* Lists share one envelope (items, count, total, next_after_id, next_page) and the B-13 grammar (q, f_<col>, sort) with limit / after_id / page paging.
  A filter or sort the API cannot apply is a 400, never silently ignored (automation must not act on a wrong list).
* ETag + If-None-Match on every GET, X-API-Version on every answer, a Deprecation/Sunset mechanism, and a clear 404 for versions that do not exist.
* Idempotency-Key on create endpoints (POST /api/v1/tickets, /api/v1/assets).
* Scoped, expiring personal access tokens (mmit_pat_...), optional IP allow-list, revocation, and a request log for the token-use report (/apitokens).
* OpenAPI 3.1 generated from the real routes (spec()); tests/test_api_contract.py fails on any /api or /oauth route that is neither documented here nor
  explicitly listed as internal, and on drift against docs/api/openapi-v1.json (python -m app.p4.apiq --write)."""
from __future__ import annotations
import copy, hashlib, ipaddress, json, os, re, secrets, sqlite3, threading, time, uuid
from urllib.parse import urlencode
from fastapi import APIRouter, Request, Form, Depends, HTTPException
from fastapi.responses import JSONResponse, HTMLResponse, RedirectResponse
from .. import db, listquery as lq
from ..db import q, ex, now
from ..main import app, user, render, audit
from ..main_p2 import go, setting, setset
from . import tenancy as ten

router = APIRouter()
API_VERSION = "1"                 # URL major version
API_DOC_VERSION = "1.2.0"         # document version: additive changes bump the minor
MAX_PAGE = 5000
DEFAULT_RATE = 600                # requests per minute per API client
FAIL_RATE = 30                    # failed sign-ins per minute per address
IDEM_TTL = 86400
PAT_PREFIX = "mmit_pat_"
KEY_RX = re.compile(r"^[A-Za-z0-9._:\-]{8,128}$")
ten.SCOPES.update({"tickets:write": "Create tickets", "assets:write": "Create assets"})

SCHEMA = """
CREATE TABLE IF NOT EXISTS api_idem(client_id TEXT, key TEXT, method TEXT, path TEXT, body_hash TEXT, status INTEGER, response TEXT, created REAL, PRIMARY KEY(client_id, key));
CREATE TABLE IF NOT EXISTS api_requests(id INTEGER PRIMARY KEY, ts TEXT, client_id TEXT, token_id TEXT, method TEXT, path TEXT, status INTEGER, ip TEXT, ms INTEGER, rid TEXT);
CREATE INDEX IF NOT EXISTS api_requests_ts ON api_requests(ts);
"""

def migrate():
    for col, decl in (("kind", "TEXT DEFAULT 'oauth'"), ("name", "TEXT"), ("created_by", "TEXT"), ("created", "TEXT"), ("last_used", "TEXT"), ("last_ip", "TEXT"),
                      ("use_count", "INTEGER DEFAULT 0"), ("allow_ips", "TEXT"), ("revoked", "INTEGER DEFAULT 0")):
        ten._ensure_col("api_tokens", col, decl)

# ---------------------------------------------------------------- errors
class ApiError(HTTPException):
    """HTTPException with a stable machine-readable code (the middleware moves it into the body)."""
    def __init__(self, status: int, code: str, message, headers: dict | None = None):
        super().__init__(status, message, headers={**(headers or {}), "X-MMIT-Error-Code": code})

_DEFAULT_CODES = {400: "bad_request", 401: "unauthorized", 403: "forbidden", 404: "not_found", 405: "method_not_allowed", 409: "conflict", 413: "payload_too_large",
                  415: "unsupported_media_type", 422: "validation_error", 429: "rate_limited"}

# ---------------------------------------------------------------- settings
_cfg_cache: dict = {}
def _cfg_int(key, env, default, lo, hi):
    t = time.time(); c = _cfg_cache.get(key)
    if c and t - c[0] < 15: return c[1]
    raw = setting(key) or os.environ.get(env, "")
    try: v = max(lo, min(hi, int(raw)))
    except ValueError: v = default
    _cfg_cache[key] = (t, v); return v
def rate_per_min(): return _cfg_int("api_rate_per_min", "MMIT_API_RATE_PER_MIN", DEFAULT_RATE, 10, 1000000)
def pat_max_days(): return _cfg_int("api_pat_max_days", "MMIT_API_PAT_MAX_DAYS", 365, 1, 3650)
def log_days(): return _cfg_int("api_log_days", "MMIT_API_LOG_DAYS", 90, 7, 3650)
def bust_cfg(): _cfg_cache.clear()

# ---------------------------------------------------------------- rate limiting (per process, fixed one-minute window)
_RL: dict = {}; _RL_LOCK = threading.Lock()
def _hit(key, limit, window=60):
    t = time.time(); w = int(t // window) * window
    with _RL_LOCK:
        if len(_RL) > 20000:
            for k in [k for k, v in _RL.items() if v[0] != w]: _RL.pop(k, None)
        e = _RL.get(key)
        if not e or e[0] != w: e = _RL[key] = [w, 0]
        e[1] += 1
        return e[1] <= limit, max(0, limit - e[1]), w + window, e[1]
def reset_limits(): _RL.clear()

def _rl_headers(limit, remaining, reset):
    return {"X-RateLimit-Limit": str(limit), "X-RateLimit-Remaining": str(remaining), "X-RateLimit-Reset": str(int(reset))}

def _fail_count(ip):
    e = _RL.get("fail:" + ip); w = int(time.time() // 60) * 60
    return e[1] if e and e[0] == w else 0
def note_fail(request):
    from .. import authguard; _hit("fail:" + authguard.client_ip(request), 10 ** 9)
def fail_guard(request):
    from .. import authguard; ip = authguard.client_ip(request)
    if _fail_count(ip) >= FAIL_RATE:
        wait = 60 - int(time.time() % 60)
        raise ApiError(429, "too_many_failures", f"Too many failed sign-in attempts from this address; retry in {wait}s", {"Retry-After": str(wait)})

# ---------------------------------------------------------------- authentication
def _hash(tok): return hashlib.sha256(tok.encode()).hexdigest()

def _ip_ok(ip, allow):
    if not allow: return True
    try: a = ipaddress.ip_address(ip)
    except ValueError: return False
    for c in re.split(r"[\s,]+", allow.strip()):
        if not c: continue
        try:
            if a in ipaddress.ip_network(c, strict=False): return True
        except ValueError: continue
    return False

def authenticate(request: Request, scope: str | None):
    """Bearer token (OAuth client-credentials token or personal access token). scope=None accepts any valid token."""
    from .. import authguard
    fail_guard(request); ip = authguard.client_ip(request)
    a = request.headers.get("authorization", "")
    if not a.lower().startswith("bearer "):
        note_fail(request); raise ApiError(401, "missing_token", "Bearer token required", {"WWW-Authenticate": "Bearer"})
    t = ten.q_raw("SELECT * FROM api_tokens WHERE token_hash=? AND exp>? AND COALESCE(revoked,0)=0", (_hash(a[7:].strip()), time.time()))
    if not t:
        note_fail(request); raise ApiError(401, "invalid_token", "Invalid or expired token", {"WWW-Authenticate": 'Bearer error="invalid_token"'})
    t = t[0]
    if scope is not None and scope not in (t["scopes"] or "").split():
        raise ApiError(403, "insufficient_scope", f"Token lacks scope {scope}", {"WWW-Authenticate": f'Bearer error="insufficient_scope" scope="{scope}"'})
    if not _ip_ok(ip, t.get("allow_ips")):
        raise ApiError(403, "ip_not_allowed", "This token may not be used from this address")
    oid = t["org_id"]
    if oid is None: raise ApiError(401, "no_org_scope", "Token has no org scope")
    limit = rate_per_min(); ok, remaining, reset, n = _hit("tok:" + t["client_id"], limit)
    st = request.scope.setdefault("state", {})
    st["api_rl"] = _rl_headers(limit, remaining, reset); st["api_tok"] = {"client_id": t["client_id"], "token_id": t["token_hash"][:12], "kind": t.get("kind") or "oauth"}
    if not ok:
        wait = max(1, int(reset - time.time()))
        raise ApiError(429, "rate_limited", f"Rate limit of {limit} requests per minute exceeded; retry in {wait}s", {"Retry-After": str(wait), **st["api_rl"]})
    st["api_scope"] = {"allowed": ten.subtree([oid]), "roles": {}, "admin_orgs": set(), "deny": False}
    _touch(t["token_hash"], ip)
    return t

_last_touch: dict = {}
def _touch(h, ip):
    t = time.time()
    if t - _last_touch.get(h, 0) < 30: return
    _last_touch[h] = t
    if len(_last_touch) > 5000: _last_touch.clear()
    try:
        with db.conn() as c: c.execute("UPDATE api_tokens SET last_used=?, last_ip=?, use_count=COALESCE(use_count,0)+1 WHERE token_hash=?", (now(), ip, h))
    except Exception: pass

def log_read(tok, what, n):
    try: ex("INSERT INTO audit(ts,who,action) VALUES(?,?,?)", (now(), f"api:{tok['client_id']}", f"API read {what} ({n} items)"))
    except Exception: pass

def log_write(tok, what):
    try: ex("INSERT INTO audit(ts,who,action) VALUES(?,?,?)", (now(), f"api:{tok['client_id']}", f"API {what} (token {tok['token_hash'][:12]})"))
    except Exception: pass

# ---------------------------------------------------------------- lists: envelope, B-13 filters, paging
def _int(p, name, default=None, lo=None, hi=None, clamp=True):
    v = p.get(name)
    if v in (None, ""): return default
    try: n = int(v)
    except ValueError: raise ApiError(400, "invalid_parameter", f"{name} must be a whole number")
    if lo is not None and n < lo:
        if not clamp: raise ApiError(400, "invalid_parameter", f"{name} must be at least {lo}")
        n = lo
    if hi is not None and n > hi: n = hi
    return n

def _check_grammar(p, cs):
    by = {c.key: c for c in cs}; bad = []
    for k in p:
        if k.startswith("f_") and k[2:] not in by: bad.append({"param": k, "problem": "unknown or non-filterable column"})
        elif k.startswith("f_") and not by[k[2:]].filterable: bad.append({"param": k, "problem": "column cannot be filtered"})
    for part in (p.get("sort") or "").split(","):
        part = part.strip().lstrip("-")
        if part and (part not in by or not by[part].sortable): bad.append({"param": "sort", "problem": f"cannot sort by {part[:40]}"})
    if bad: raise ApiError(400, "invalid_query", "Unknown filter or sort column: " + ", ".join(f"{b['param']} ({b['problem']})" for b in bad[:6]))

def _next_link(request, **change):
    qs = dict(request.query_params)
    for k, v in change.items():
        if v is None: qs.pop(k, None)
        else: qs[k] = str(v)
    return request.url.path + "?" + urlencode(qs)

def _envelope(request, tok, what, rows, total, lim, page, next_after, has_more, ignored_page_mode):
    body = {"items": rows, "count": len(rows), "total": total, "next_after_id": next_after if has_more else None,
            "next_page": (page + 1) if (has_more and lim) else None}
    h = {"X-Total-Count": str(total)}
    if has_more:
        h["Link"] = '<' + (_next_link(request, after_id=next_after, page=None) if next_after is not None and not ignored_page_mode else _next_link(request, page=page + 1, after_id=None)) + '>; rel="next"'
    log_read(tok, what, len(rows))
    return JSONResponse(body, headers=h)

def listing(request: Request, tok, what: str, base_sql: str, args: list, cols: list, *, legacy_unlimited: bool = False):
    """A list from SQL (base_sql must expose an 'id' column). Filters go through the B-13 grammar; paging is limit + after_id (default order) or limit + page."""
    cs = lq.cols_of(cols); p = dict(request.query_params); _check_grammar(p, cs)
    qy = lq.parse(p, cs, default_sort="id", default_dir="asc", me=f"api:{tok['client_id']}")
    if qy.ignored: raise ApiError(400, "invalid_filter", "Filter not understood: " + "; ".join(qy.ignored[:5]))
    lim = _int(p, "limit", None, 1, MAX_PAGE)
    if lim is None and not legacy_unlimited: lim = 1000
    page = _int(p, "page", 1, 1, 10 ** 6, clamp=False)
    after = _int(p, "after_id", None, 0, None)
    default_order = qy.sort == [("id", "asc")]
    if after is not None and (page > 1 or not default_order): raise ApiError(400, "invalid_parameter", "after_id cannot be combined with page or sort; use page for sorted lists")
    csql, ca = lq.to_sql(qy, base_sql, args, cs, count=True); total = q(csql, ca, one=True)["n"]
    b2, a2 = (f"SELECT * FROM ({base_sql}) WHERE id>?", list(args) + [after]) if after else (base_sql, list(args))
    sql, a = lq.to_sql(qy, b2, a2, cs, paged=False)
    if lim: sql += " LIMIT ? OFFSET ?"; a += [lim + 1, 0 if after else (page - 1) * lim]
    rows = q(sql, a); has_more = bool(lim and len(rows) > lim); rows = rows[:lim] if lim else rows
    return _envelope(request, tok, what, rows, total, lim, page, rows[-1]["id"] if rows else None, has_more, not default_order)

def listing_py(request: Request, tok, what: str, rows: list, cols: list, keep: tuple):
    """Same envelope and grammar for lists built in Python (vulns, edge devices). Paging is limit + page; unlimited unless limit is given (v1 compatible)."""
    cs = lq.cols_of(cols); p = dict(request.query_params); _check_grammar(p, cs)
    qy = lq.parse(p, cs, default_sort="", me=f"api:{tok['client_id']}")
    if qy.ignored: raise ApiError(400, "invalid_filter", "Filter not understood: " + "; ".join(qy.ignored[:5]))
    lim = _int(p, "limit", None, 1, MAX_PAGE); page = _int(p, "page", 1, 1, 10 ** 6, clamp=False)
    if p.get("after_id"): raise ApiError(400, "invalid_parameter", "after_id is not supported on this list; use page")
    out = lq.apply_py(qy, [{k: r.get(k) for k in keep} for r in rows], cs); total = len(out)
    if lim: win = out[(page - 1) * lim:(page - 1) * lim + lim]; has_more = total > page * lim
    else: win, has_more = out, False
    return _envelope(request, tok, what, win, total, lim, page, None, has_more, True)

# ---------------------------------------------------------------- idempotency
def idempotent(request: Request, tok, payload: dict, fn):
    """Run fn() once per (client, Idempotency-Key). fn returns (status, body dict, headers dict). Same key + same request replays the stored answer
    (Idempotent-Replayed: true); same key + a different request is 422; a failed attempt (4xx/5xx) is not stored so the caller can fix it and retry."""
    key = (request.headers.get("idempotency-key") or "").strip()
    if not key: raise ApiError(400, "idempotency_key_required", "Send an Idempotency-Key header (8-128 characters: letters, digits and . _ : -) with every create request")
    if not KEY_RX.match(key): raise ApiError(400, "invalid_idempotency_key", "Idempotency-Key must be 8-128 characters: letters, digits and . _ : -")
    cid = tok["client_id"]; t = time.time()
    bh = hashlib.sha256((request.method + " " + request.url.path + "\n" + json.dumps(payload, sort_keys=True, default=str)).encode()).hexdigest()
    try:
        with db.conn() as c: c.execute("INSERT INTO api_idem(client_id,key,method,path,body_hash,status,response,created) VALUES(?,?,?,?,?,NULL,NULL,?)", (cid, key, request.method, request.url.path, bh, t))
    except sqlite3.IntegrityError:
        row = ten.q_raw("SELECT * FROM api_idem WHERE client_id=? AND key=?", (cid, key))
        if not row: raise ApiError(409, "idempotency_in_progress", "Retry shortly", {"Retry-After": "1"})
        row = row[0]
        if row["body_hash"] != bh: raise ApiError(422, "idempotency_key_reuse", "This Idempotency-Key was already used for a different request")
        if row["status"] is not None:
            st = json.loads(row["response"]); return JSONResponse(st["b"], row["status"], headers={**st.get("h", {}), "Idempotent-Replayed": "true"})
        if t - row["created"] < 300: raise ApiError(409, "idempotency_in_progress", "The first request with this key is still running; retry shortly", {"Retry-After": "1"})
        with db.conn() as c: c.execute("UPDATE api_idem SET created=? WHERE client_id=? AND key=?", (t, cid, key))
    try:
        status, body, headers = fn()
    except BaseException:
        with db.conn() as c: c.execute("DELETE FROM api_idem WHERE client_id=? AND key=?", (cid, key))
        raise
    with db.conn() as c: c.execute("UPDATE api_idem SET status=?, response=? WHERE client_id=? AND key=?", (status, json.dumps({"b": body, "h": headers}, default=str), cid, key))
    return JSONResponse(body, status, headers={**headers, "Idempotent-Replayed": "false"})

async def _json_body(request):
    raw = await request.body()
    if len(raw) > 262144: raise ApiError(413, "payload_too_large", "Request body is limited to 256 KiB")
    try: d = json.loads(raw or b"")
    except ValueError: raise ApiError(400, "invalid_json", "Request body must be a JSON object")
    if not isinstance(d, dict): raise ApiError(400, "invalid_json", "Request body must be a JSON object")
    return d

def _validate(model, data):
    from pydantic import ValidationError
    try: return model.model_validate(data)
    except ValidationError as e:
        raise ApiError(422, "validation_error", [{"loc": list(x["loc"]), "msg": x["msg"], "type": x["type"]} for x in e.errors(include_url=False, include_context=False, include_input=False)])

def _org_for(tok, org_id):
    allowed = ten.subtree([tok["org_id"]]); oid = tok["org_id"] if org_id is None else org_id
    if oid not in allowed: raise ApiError(403, "org_not_allowed", "org_id is outside this token's customer")
    return oid

# ---------------------------------------------------------------- column definitions (shared by the endpoints and the OpenAPI document)
COLS_TICKETS = [("id", "ID", "int"), ("title", "Title"), ("requester", "Requester"), ("group_name", "Group"), ("assignee", "Assignee"), ("priority", "Priority"), ("status", "Status"),
                ("created", "Created", "datetime"), ("due", "Due", "datetime"), ("closed", "Closed", "datetime"), ("change_id", "Change", "int"), ("asset_id", "Asset", "int"), ("org_id", "Customer", "int")]
COLS_CHANGES = [("id", "ID", "int"), ("title", "Title"), ("change_type", "Type"), ("risk", "Risk"), ("requester", "Requester"), ("start", "Start", "datetime"), ("end", "End", "datetime"),
                ("status", "Status"), ("ticket_id", "Ticket", "int"), ("org_id", "Customer", "int")]
COLS_ASSETS = [("id", "ID", "int"), ("name", "Name"), ("type", "Type"), ("vendor", "Vendor"), ("model", "Model"), ("os_version", "OS version"), ("ip", "IP address"), ("site", "Site"),
               ("status", "Status"), ("last_seen", "Last seen", "datetime"), ("org_id", "Customer", "int")]
COLS_FINDINGS = [("id", "ID", "int"), ("asset_id", "Asset", "int"), ("asset", "Asset name"), ("title", "Title"), ("severity", "Severity"), ("status", "Status"),
                 ("first_seen", "First seen", "datetime"), ("disposition", "Disposition")]
COLS_SOFTWARE = [("id", "ID", "int"), ("asset_id", "Asset", "int"), ("asset", "Asset name"), ("software", "Software"), ("version", "Version"), ("source", "Source"), ("seen", "Seen", "datetime")]
COLS_SYSTEMS = [("id", "ID", "int"), ("name", "Name"), ("kind", "Kind"), ("baseline", "Baseline"), ("impact_c", "Confidentiality"), ("impact_i", "Integrity"), ("impact_a", "Availability"),
                ("emass_id", "eMASS ID"), ("org_id", "Customer", "int")]
COLS_VULNS = [("asset_id", "Asset", "int"), ("aname", "Asset name"), ("org_id", "Customer", "int"), ("cve_id", "CVE"), ("status", "Status"), ("public_exposed", "Public", "bool"), ("kev", "KEV", "bool"),
              ("kev_added", "KEV added", "date"), ("automatable", "Automatable"), ("tech_impact", "Technical impact"), ("first_seen", "First seen", "date"), ("bod_due", "BOD due", "date"),
              ("bod_rule", "BOD rule"), ("overdue", "Overdue", "bool")]
COLS_EDGE = [("id", "ID", "int"), ("name", "Name"), ("type", "Type"), ("vendor", "Vendor"), ("model", "Model"), ("os_version", "OS version"), ("org_id", "Customer", "int"), ("edge_why", "Why edge"),
             ("on_list", "On list", "bool"), ("eos", "End of support", "date"), ("state", "State"), ("deadline", "Deadline", "date"), ("rule", "Rule"), ("done", "Done", "bool")]

# ---------------------------------------------------------------- create endpoints
def _models():
    from pydantic import BaseModel, ConfigDict, Field
    from typing import Literal, Optional
    class TicketIn(BaseModel):
        model_config = ConfigDict(extra="forbid")
        title: str = Field(min_length=1, max_length=150, description="Short description")
        description: str = Field("", max_length=20000)
        priority: Literal["P1", "P2", "P3", "P4"] = "P3"
        group_name: Optional[str] = Field(None, max_length=40, description="Resolver group; defaults to the asset's owner group, else Network")
        asset_id: Optional[int] = Field(None, ge=1)
        org_id: Optional[int] = Field(None, ge=1, description="Customer; defaults to the token's customer")
        ticket_type: Literal["Incident", "Service Request"] = "Incident"
        impact: Optional[Literal["High", "Medium", "Low"]] = None
        urgency: Optional[Literal["High", "Medium", "Low"]] = None
    class AssetIn(BaseModel):
        model_config = ConfigDict(extra="forbid")
        name: str = Field(min_length=1, max_length=120)
        type: Optional[str] = Field(None, max_length=60); vendor: Optional[str] = Field(None, max_length=80); model: Optional[str] = Field(None, max_length=80)
        os_version: Optional[str] = Field(None, max_length=80); serial: Optional[str] = Field(None, max_length=80)
        ip: Optional[str] = Field(None, max_length=45, description="IPv4 or IPv6 address"); site: Optional[str] = Field(None, max_length=80)
        owner_group: Optional[str] = Field(None, max_length=40)
        org_id: Optional[int] = Field(None, ge=1, description="Customer; defaults to the token's customer")
    return TicketIn, AssetIn
TicketIn, AssetIn = _models()

def _create_ticket(tok, b):
    from .. import alerts
    from ..main_p2 import _new_ticket
    from . import itsm
    oid = _org_for(tok, b.org_id)
    a = None
    if b.asset_id:
        a = q("SELECT id, owner_group, org_id FROM assets WHERE id=?", (b.asset_id,), one=True)
        if not a or (a["org_id"] is not None and a["org_id"] != oid and a["org_id"] not in ten.subtree([tok["org_id"]])): raise ApiError(422, "asset_not_found", "asset_id does not exist or is not visible to this token")
    if b.group_name and (b.group_name not in db.GROUPS or b.group_name in ("Admin", "Customer", "HR")): raise ApiError(422, "invalid_group", "group_name is not a resolver group")
    grp = b.group_name or ((a or {}).get("owner_group") or "Network"); who = f"api:{tok['client_id']}"
    tid = _new_ticket(b.title.strip(), b.description.strip(), b.priority, grp, who, a["id"] if a else None, None, org_id=oid)
    itsm.after_create(tid, ticket_type=b.ticket_type, impact=b.impact, urgency=b.urgency, source="api", who=who)
    row = q("SELECT id, ticket_key, title, priority, status, created, due, group_name, org_id FROM tickets WHERE id=?", (tid,), one=True)
    if row["priority"] == "P1": alerts.fire("P1", "critical", f"P1 ticket #{tid}: {row['title'][:120]}", org_id=oid)
    key = itsm.key(row); log_write(tok, f"create ticket {tid} {key}")
    body = {"id": tid, "key": key, **{k: row[k] for k in ("title", "priority", "status", "created", "due", "group_name", "org_id")}}
    return 201, body, {"Location": f"/api/v1/tickets/{tid}"}

def _create_asset(tok, b):
    import ipaddress as _ip
    oid = _org_for(tok, b.org_id)
    if b.ip:
        try: _ip.ip_address(b.ip.strip())
        except ValueError: raise ApiError(422, "validation_error", [{"loc": ["body", "ip"], "msg": "not an IPv4 or IPv6 address", "type": "value_error"}])
    if b.owner_group and (b.owner_group not in db.GROUPS or b.owner_group in ("Customer", "HR")): raise ApiError(422, "invalid_group", "owner_group is not a resolver group")
    if q("SELECT id FROM assets WHERE LOWER(name)=LOWER(?) AND org_id=?", (b.name.strip(), oid), one=True): raise ApiError(409, "already_exists", "An asset with this name already exists for this customer")
    aid = ex("INSERT INTO assets(name,type,vendor,model,os_version,serial,ip,site,owner_group,agent_token,org_id) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
             (b.name.strip(), b.type, b.vendor, b.model, b.os_version, b.serial, (b.ip or "").strip() or None, b.site, b.owner_group, secrets.token_hex(16), oid))
    log_write(tok, f"create asset {aid} {b.name.strip()[:60]}")
    row = q("SELECT id, name, type, vendor, model, os_version, ip, site, status, last_seen, org_id FROM assets WHERE id=?", (aid,), one=True)
    return 201, row, {"Location": f"/api/v1/assets/{aid}"}

@router.post("/api/v1/tickets", status_code=201)
async def api_ticket_create(request: Request):
    tok = authenticate(request, "tickets:write"); b = _validate(TicketIn, await _json_body(request))
    return idempotent(request, tok, b.model_dump(), lambda: _create_ticket(tok, b))

@router.post("/api/v1/assets", status_code=201)
async def api_asset_create(request: Request):
    tok = authenticate(request, "assets:write"); b = _validate(AssetIn, await _json_body(request))
    return idempotent(request, tok, b.model_dump(), lambda: _create_asset(tok, b))

@router.get("/api/v1/tickets/{tid}")
def api_ticket_get(tid: int, request: Request):
    tok = authenticate(request, "tickets:read")
    r = q("SELECT id, ticket_key, title, description, requester, group_name, assignee, priority, status, created, due, closed, change_id, asset_id, org_id FROM tickets WHERE id=? AND COALESCE(demo,0)=0", (tid,), one=True)
    if not r: raise ApiError(404, "not_found", "No such ticket")
    log_read(tok, f"ticket {tid}", 1); return r

@router.get("/api/v1/assets/{aid}")
def api_asset_get(aid: int, request: Request):
    tok = authenticate(request, "assets:read")
    r = q("SELECT id, name, type, vendor, model, os_version, ip, site, status, last_seen, org_id FROM assets WHERE id=?", (aid,), one=True)
    if not r: raise ApiError(404, "not_found", "No such asset")
    log_read(tok, f"asset {aid}", 1); return r

@router.get("/api/v1/token")
def api_token_info(request: Request):
    t = authenticate(request, None)
    return {"kind": t.get("kind") or "oauth", "name": t.get("name"), "client_id": t["client_id"], "org_id": t["org_id"], "scopes": sorted((t["scopes"] or "").split()),
            "expires_in": max(0, int(t["exp"] - time.time())), "allow_ips": [x for x in re.split(r"[\s,]+", t.get("allow_ips") or "") if x],
            "rate_limit_per_minute": rate_per_min()}

@router.api_route("/api/v{ver:int}/{rest:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"], include_in_schema=False)
def api_unknown(ver: int, rest: str):
    if ver != int(API_VERSION): raise ApiError(404, "unsupported_version", f"API version v{ver} does not exist; this server speaks v{API_VERSION}", {"X-API-Supported-Versions": API_VERSION})
    raise ApiError(404, "not_found", "No such endpoint")

# ---------------------------------------------------------------- middleware: request id, version, rate-limit headers, error envelope, ETag, request log
DEPRECATED: dict = {}      # path prefix -> {"sunset": "Wed, 01 Jul 2027 00:00:00 GMT", "link": "/docs/api#..."}; documented in docs/api/README.md
_RID_RX = re.compile(r"^[A-Za-z0-9._\-]{8,64}$")

def _is_api(path): return path.startswith("/api/v") or path == "/oauth/token"

class ApiQualityMiddleware:
    def __init__(self, app_): self.app = app_
    async def __call__(self, scope, receive, send):
        path = scope.get("path") or ""
        if scope["type"] != "http" or not _is_api(path):
            await self.app(scope, receive, send); return
        hdrs = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope["headers"]}
        rid = hdrs.get("x-request-id", ""); rid = rid if _RID_RX.match(rid) else uuid.uuid4().hex[:16]
        st = scope.setdefault("state", {}); st["api_rid"] = rid; t0 = time.time(); start = []; chunks = []
        async def cap(m):
            if m["type"] == "http.response.start": start.append(m); return
            chunks.append(m.get("body", b""))
            if m.get("more_body"): return
            await self._finish(scope, send, start[0], b"".join(chunks), rid, hdrs, t0)
        await self.app(scope, receive, cap)

    async def _finish(self, scope, send, start, body, rid, req_hdrs, t0):
        status = start["status"]; path = scope["path"]; method = scope["method"]; st = scope.get("state", {})
        h = [(k, v) for k, v in start["headers"] if k.lower() not in (b"content-length", b"x-mmit-error-code")]
        names = {k.lower() for k, _ in h}; code = None
        for k, v in start["headers"]:
            if k.lower() == b"x-mmit-error-code": code = v.decode("latin-1")
        ctype = next((v.decode("latin-1") for k, v in h if k.lower() == b"content-type"), "")
        def put(k, v): h.append((k.encode(), str(v).encode("latin-1", "replace")))
        put("X-API-Version", API_VERSION); put("X-Request-Id", rid)
        for k, v in (st.get("api_rl") or {}).items():
            if k.lower().encode() not in names: put(k, v)
        for pre, d in DEPRECATED.items():
            if path.startswith(pre):
                put("Deprecation", "true"); put("Sunset", d["sunset"])
                if d.get("link"): put("Link", f'<{d["link"]}>; rel="deprecation"')
        if status >= 400 and path != "/oauth/token" and "json" in ctype:
            try: d = json.loads(body)
            except ValueError: d = None
            if isinstance(d, dict) and "detail" in d and not isinstance(d.get("error"), dict):
                det = d["detail"]; msg = det if isinstance(det, str) else "Request validation failed"
                err = {"code": code or _DEFAULT_CODES.get(status) or ("server_error" if status >= 500 else "error"), "message": msg, "status": status, "request_id": rid}
                if isinstance(det, list): err["details"] = [{"loc": x.get("loc"), "msg": x.get("msg"), "type": x.get("type")} if isinstance(x, dict) else x for x in det]
                d["error"] = err; d["request_id"] = rid; body = json.dumps(d, separators=(",", ":")).encode()
        if method == "GET" and status == 200 and "json" in ctype and path != "/oauth/token":
            et = '"' + hashlib.sha256(body).hexdigest()[:32] + '"'; put("ETag", et)
            inm = req_hdrs.get("if-none-match", "")
            if inm and (inm.strip() == "*" or et in [x.strip()[2:] if x.strip().startswith("W/") else x.strip() for x in inm.split(",")]):
                keep = [(k, v) for k, v in h if k.lower() not in (b"content-type",)]
                await send({"type": "http.response.start", "status": 304, "headers": keep}); await send({"type": "http.response.body", "body": b""})
                self._log(scope, 304, t0, rid); return
        h.append((b"content-length", str(len(body)).encode()))
        await send({"type": "http.response.start", "status": status, "headers": h}); await send({"type": "http.response.body", "body": body})
        self._log(scope, status, t0, rid)

    def _log(self, scope, status, t0, rid):
        tk = (scope.get("state") or {}).get("api_tok")
        if not tk and status not in (401, 403, 429): return
        try:
            from .. import authguard
            ip = ((scope.get("client") or ("",))[0] or "unknown")[:64]
            with db.conn() as c: c.execute("INSERT INTO api_requests(ts,client_id,token_id,method,path,status,ip,ms,rid) VALUES(?,?,?,?,?,?,?,?,?)",
                                           (now(), (tk or {}).get("client_id"), (tk or {}).get("token_id"), scope["method"], scope["path"][:200], status, ip, int((time.time() - t0) * 1000), rid))
        except Exception: pass

app.add_middleware(ApiQualityMiddleware)

_last_prune = [0.0]
def tick():
    if time.time() - _last_prune[0] < 600: return
    _last_prune[0] = time.time()
    try:
        with db.conn() as c:
            c.execute("DELETE FROM api_requests WHERE ts<?", ((__import__("datetime").datetime.now() - __import__("datetime").timedelta(days=log_days())).isoformat(sep=" ")[:19],))
            c.execute("DELETE FROM api_idem WHERE created<?", (time.time() - IDEM_TTL,))
            c.execute("DELETE FROM api_tokens WHERE exp<?", (time.time() - 30 * 86400,))
    except Exception: pass

# ---------------------------------------------------------------- personal access tokens + token-use report (/apitokens)
def _my_clients(u):
    ao = ten.admin_orgs(u)
    return [c for c in ten.q_raw("SELECT id, org_id, name, client_id, scopes, disabled FROM api_clients ORDER BY name") if c["org_id"] in ao]

def _parse_ips(s):
    out = []
    for p in re.split(r"[\s,]+", (s or "").strip()):
        if not p: continue
        try: out.append(str(ipaddress.ip_network(p, strict=False)))
        except ValueError: raise ValueError(f"{p[:40]} is not an IP address or network")
    if len(out) > 20: raise ValueError("At most 20 addresses or networks")
    return out

@router.get("/apitokens", response_class=HTMLResponse)
def tokens_page(request: Request, msg: str = "", u=Depends(user)):
    cl = _my_clients(u); ids = [c["client_id"] for c in cl]; mark = ",".join("?" * len(ids)) or "''"
    toks = ten.q_raw(f"SELECT token_hash, client_id, name, scopes, exp, created, created_by, last_used, last_ip, use_count, allow_ips, revoked FROM api_tokens WHERE kind='pat' AND client_id IN ({mark}) ORDER BY created DESC", tuple(ids)) if ids else []
    act = ten.q_raw(f"SELECT ts, client_id, token_id, method, path, status, ip, ms FROM api_requests WHERE client_id IN ({mark}) ORDER BY id DESC LIMIT 100", tuple(ids)) if ids else []
    t = time.time()
    for x in toks: x["tid"] = x["token_hash"][:12]; x["state"] = "revoked" if x["revoked"] else ("expired" if x["exp"] <= t else "active"); x["expires"] = time.strftime("%Y-%m-%d", time.localtime(x["exp"]))
    return render(request, "apitokens.html", u, clients=[c for c in cl if not c["disabled"]], toks=toks, reqs=act, msg=msg, max_days=pat_max_days(), rate=rate_per_min(), log_days=log_days(),
                  new_secret=request.session.pop("new_secret", None), platform=bool(u.get("is_platform_admin")), SCOPES=ten.SCOPES)

@router.post("/apitokens/new")
async def token_new(request: Request, u=Depends(user)):
    f = await request.form(); cid = str(f.get("client") or "")
    c = next((c for c in _my_clients(u) if str(c["id"]) == cid and not c["disabled"]), None)
    if not c: raise HTTPException(403, "Not allowed for that API client")
    name = (f.get("name") or "").strip()[:80]
    if not name: return go("/apitokens", "Give the token a name")
    try: days = int(f.get("days") or 90)
    except ValueError: return go("/apitokens", "Days must be a number")
    if not 1 <= days <= pat_max_days(): return go("/apitokens", f"Expiry must be 1 to {pat_max_days()} days")
    have = set(c["scopes"].split()); want = [s for s in f.getlist("scopes") if s in have] or sorted(have)
    try: ips = _parse_ips(f.get("allow_ips") or "")
    except ValueError as e: return go("/apitokens", str(e))
    tok = PAT_PREFIX + secrets.token_urlsafe(32)
    with db.conn() as k:
        k.execute("INSERT INTO api_tokens(token_hash,client_id,org_id,scopes,exp,kind,name,created_by,created,allow_ips,use_count,revoked) VALUES(?,?,?,?,?,?,?,?,?,?,0,0)",
                  (_hash(tok), c["client_id"], c["org_id"], " ".join(sorted(want)), time.time() + days * 86400, "pat", name, u["username"], now(), ",".join(ips) or None))
    audit(u, f"API token {_hash(tok)[:12]} created for client {c['client_id']} (org {c['org_id']}, scopes {' '.join(sorted(want))}, {days} days{', ips ' + ','.join(ips) if ips else ''})")
    request.session["new_secret"] = {"what": f"API token '{name}'", "id": _hash(tok)[:12], "secret": tok}
    return go("/apitokens", "Token created: copy it now, it is shown once")

@router.post("/apitokens/{tid}/revoke")
def token_revoke(tid: str, u=Depends(user)):
    if not re.fullmatch(r"[0-9a-f]{12}", tid): raise HTTPException(404)
    r = ten.q_raw("SELECT token_hash, client_id, org_id FROM api_tokens WHERE token_hash LIKE ? AND kind='pat'", (tid + "%",))
    if not r or r[0]["org_id"] not in ten.admin_orgs(u): raise HTTPException(404)
    with db.conn() as c: c.execute("UPDATE api_tokens SET revoked=1 WHERE token_hash=?", (r[0]["token_hash"],))
    audit(u, f"API token {tid} revoked (client {r[0]['client_id']})"); return go("/apitokens", "Token revoked")

@router.post("/apitokens/limits")
def token_limits(u=Depends(user), rate: str = Form(""), max_days: str = Form(""), log_days_: str = Form("", alias="log_days")):
    if not u.get("is_platform_admin"): raise HTTPException(403, "Only a global administrator can change API limits")
    try:
        r, d, l = int(rate), int(max_days), int(log_days_)
        if not (10 <= r <= 1000000 and 1 <= d <= 3650 and 7 <= l <= 3650): raise ValueError
    except ValueError: return go("/apitokens", "Rate 10-1000000 per minute, token life 1-3650 days, request log 7-3650 days")
    setset("api_rate_per_min", str(r)); setset("api_pat_max_days", str(d)); setset("api_log_days", str(l)); bust_cfg()
    audit(u, f"API limits: {r}/min per client, tokens up to {d} days, request log {l} days"); return go("/apitokens", "Limits saved")
